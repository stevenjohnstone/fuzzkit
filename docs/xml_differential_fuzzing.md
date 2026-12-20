# Star-Topology XML Differential Fuzzing & Hybrid Bytecode Islands

Comparing two parsers directly (`A` vs. `B`) is a classic fuzzing technique, but it hits three walls quickly:

1. **No automatic blame**: When `Ox` and `Nokogiri` disagree, you still have to manually determine whether `Ox` is wrong, `Nokogiri` is wrong, or both are wrong.
2. **$O(N^2)$ comparison explosion**: Adding a third parser (`REXML`) requires writing and maintaining pairwise normalizers for every combination.
3. **Brittle DOM adapters**: Every parser represents namespaces, CDATA, whitespace, comments, and entity references slightly differently in its Ruby object model. Hand-writing a canonicalizer across three DOM APIs inevitably hides real bugs or generates false positives.

[`campaigns/xml.rb`](../campaigns/xml.rb) and [`campaigns/xml_hybrid.rb`](../campaigns/xml_hybrid.rb) solve all three with **star-topology differential fuzzing against a neutral C oracle (`libexpat`)** paired with **round-trip oracle re-parsing** and **hybrid bytecode-to-raw AFL++ islands**.

---

## 1. Star-Topology Oracle (`libexpat`)

Instead of comparing Ruby parsers against each other, every target parser is checked independently against a neutral, strict XML 1.0 C reference parser—**`libexpat`**—packaged as a standard C extension in [`oracles/expat/`](../oracles/expat/):

```mermaid
flowchart LR
    Input["XML Input"] --> Expat["libexpat Oracle\n(oracles/expat)"]
    Input --> Ox["Ox\n(C ext)"]
    Input --> Noko["Nokogiri\n(libxml2)"]
    Input --> REXML["REXML\n(pure Ruby)"]

    Ox -- "serialize DOM" --> Expat2["libexpat Re-Parse"]
    Noko -- "serialize DOM" --> Expat2
    REXML -- "serialize DOM" --> Expat2

    Expat --> Diff["Compare Canonical\nlibexpat Trees"]
    Expat2 --> Diff
```

### Why This Works So Well

- **$O(N)$ scaling**: Adding a fourth Ruby XML parser only requires calling its parse/serialize methods and comparing against `libexpat`.
- **Automatic per-parser blame**: Every invariant names the exact parser at fault:
  - `libexpat` **rejects** the input, Parser $X$ **accepts** it → permissive-accept / XML-smuggling candidate blamed directly on Parser $X$.
  - `libexpat` **accepts** the input, Parser $X$ **rejects** it → spec-compliance / parser-DoS bug blamed directly on Parser $X$.
- **Zero ad-hoc DOM canonicalizers**: When both `libexpat` and Parser $X$ accept the input, the harness serializes Parser $X$'s parsed DOM back to XML and re-parses *that* output with `libexpat`. Both trees are now produced by the **same parser** (`libexpat`), so structural mismatches—dropped attributes, altered text nodes, corrupted tag names, root-element confusion, or invalid emitted XML—surface immediately without writing custom tree-comparison adapters for each gem.
- **Clean entity/DTD handling**: [`expat_oracle.c`](../oracles/expat/ext/expat_oracle/expat_oracle.c) registers `XML_SetSkippedEntityHandler` to record when `libexpat` skipped an unexpanded external/DTD entity. This lets the harness distinguish intentional non-validating behavior from genuine parser bugs while still fuzzing DTD and entity-declaration parsers (e.g., `REXML::Entity`, `Ox`, and `libxml2`).

### What Else the Harness Exercises

Beyond strict DOM round-trips, [`harnesses/ox/harness.rb`](../harnesses/ox/harness.rb) also drives:
- **Ox** SAX streaming (`Ox.sax_parse` with chunked IO and value callbacks), `Ox.load` (`:generic`, `:hash`, `:hash_no_attrs`, `:limited`), `Ox.dump`, and `Ox::Builder`.
- **Nokogiri** strict `Nokogiri::XML::Document.parse` with `STRICT | NONET`.
- **REXML** `REXML::Document.new` + `Document#to_s` round-trips, with Prism AST edge coverage injected directly into `rexml`'s pure-Ruby parser files (`baseparser.rb`, `treeparser.rb`, `document.rb`, `element.rb`, `entity.rb`, `doctype.rb`, `text.rb`, `attlistdecl.rb`).
- **Memory safety**: All C extensions (`ox`, `nokogiri`/`libxml2`, `expat_oracle`) run under ASan, UBSan, `VM_CHECK_MODE`, CmpLog, and IJON in the same persistent binary.

---

## 2. Hybrid Bytecode-to-Raw Islands (`campaigns/xml_hybrid.rb`)

Raw byte-level fuzzing is great at triggering edge-case syntax errors (unclosed quotes, invalid UTF-8, truncated tags, weird escape sequences), but it struggles to synthesize deeply nested, well-formed XML with matching start/end tags, namespaces, attributes, CDATA, processing instructions, and DOCTYPE declarations. Conversely, a pure structure-aware generator produces valid documents but rarely injects the subtle byte-level corruptions that trigger memory-safety and parser-smuggling bugs.

[`campaigns/xml_hybrid.rb`](../campaigns/xml_hybrid.rb) gets the best of both worlds by running two cooperating AFL++ sync groups in one container connected by the Campaign DSL's `bridge` primitive:

```mermaid
flowchart LR
    subgraph GenIsland["Sync Group: gen (4 workers)"]
        G1["gen-main (fast + CmpLog)"]
        G2["gen-havoc"]
        G3["gen-ijon"]
        G4["gen-asan"]
    end

    Bridge["gen-bridge\n(runtime/bytecode_bridge.rb)"]

    subgraph RawIsland["Sync Group: afl (12 workers)"]
        R1["ox-main (fast + CmpLog)\nAFL++ -F foreign sync"]
        R2["ox-fast / ox-havoc"]
        R3["ox-ijon-1..2"]
        R4["ox-ubsan-1..3"]
        R5["ox-asan-1..4"]
    end

    GenIsland -- "new bytecode queue entries" --> Bridge
    Bridge -- "materialized & deduplicated XML\n(gen-exported/)" --> R1
    R1 <--> R2
    R1 <--> R3
    R1 <--> R4
    R1 <--> R5
```

1. **Generator island (`gen`, 4 workers)**: Mutates compact bytecode programs (up to 512 bytes) decoded by [`harnesses/ox_gen/xml_gen.rb`](../harnesses/ox_gen/xml_gen.rb) into balanced XML documents covering tags, namespaces, entities, CDATA, comments, processing instructions, DOCTYPEs, and Ox `:limited` object tags.
2. **Continuous bridge (`bridge :ox_gen_bridge`)**: Watches the `gen` island's queues using [`runtime/bytecode_bridge.rb`](../runtime/bytecode_bridge.rb), materializes each new bytecode input into raw XML, deduplicates by SHA-256, and writes it to `tmp/fuzz-xml-hybrid/gen-exported/`.
3. **Raw-byte island (`afl`, 12 workers)**: `ox-main` continuously imports the exported XML documents via AFL++'s `-F` foreign-sync flag and unleashes raw byte mutations, `dict/ox.dict`, CmpLog, IJON, UBSan, and ASan on structurally rich documents that raw fuzzing could never build from scratch.

In `campaigns/xml_hybrid.rb`, wiring the bridge takes ten lines of DSL:

```ruby
bridge :ox_gen_bridge,
       from: "gen",
       generator: "harnesses/ox_gen/xml_gen.rb",
       source: :cruby,
       fuzzer: "fuzz.ox_gen.fast",
       seeds_dir: "tmp/fuzz-xml-hybrid/gen-exported",
       worker_id: :"gen-bridge",
       max_input_size: max_xml_input,
       prefix: "xml"
```

---

## 3. Running & Inspecting the XML Campaigns

```bash
# Build the fuzzing container once (if not already built)
./campaigns/xml_hybrid.rb docker-build

# Validate, build, and run the 17-worker hybrid campaign (or ./campaigns/xml.rb for raw-only)
./campaigns/xml_hybrid.rb validate
./campaigns/xml_hybrid.rb run --duration 2h

# Observe a detached run
./campaigns/xml_hybrid.rb run -d
./campaigns/xml_hybrid.rb attach
./campaigns/xml_hybrid.rb stats

# Generate triage clusters, HTML report, and progressive C + Ruby LLVM coverage
./campaigns/xml_hybrid.rb report
./campaigns/xml_hybrid.rb inspect -- --samples 1
```

Because the `gen` island works on bytecode inputs, `campaigns/xml_hybrid.rb` registers `input_formatter: "harnesses/ox_gen/input_formatter.rb"` so `triage`, `inspect`, and the HTML report automatically display the materialized XML document alongside the raw bytecode seed.
