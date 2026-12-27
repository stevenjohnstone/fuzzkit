# Star-Topology XML Differential Fuzzing & Hybrid C `gen_render` Plugins

Comparing two parsers directly (`A` vs. `B`) is a classic fuzzing technique, but it hits three walls quickly:

1. **No automatic blame**: When `Ox` and `Nokogiri` disagree, you still have to manually determine whether `Ox` is wrong, `Nokogiri` is wrong, or both are wrong.
2. **$O(N^2)$ comparison explosion**: Adding a third parser (`REXML`) requires writing and maintaining pairwise normalizers for every combination.
3. **Brittle DOM adapters**: Every parser represents namespaces, CDATA, whitespace, comments, and entity references slightly differently in its Ruby object model. Hand-writing a canonicalizer across three DOM APIs inevitably hides real bugs or generates false positives.

[`campaigns/xml.rb`](../campaigns/xml.rb) and [`campaigns/xml_hybrid.rb`](../campaigns/xml_hybrid.rb) solve all three with **star-topology differential fuzzing against a neutral C oracle (`libexpat`)** paired with **round-trip oracle re-parsing** and **in-process C `gen_render` plugins over LLMP**.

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

## 2. Hybrid C `gen_render` Plugin + LLMP (`campaigns/xml_hybrid.rb`)

Raw byte-level fuzzing is great at triggering edge-case syntax errors (unclosed quotes, invalid UTF-8, truncated tags, weird escape sequences), but it struggles to synthesize deeply nested, well-formed XML with matching start/end tags, namespaces, attributes, CDATA, processing instructions, and DOCTYPE declarations. Conversely, a pure structure-aware generator produces valid documents but rarely injects the subtle byte-level corruptions that trigger memory-safety and parser-smuggling bugs.

[`campaigns/xml_hybrid.rb`](../campaigns/xml_hybrid.rb) gets the best of both worlds in a **single `fuzzkit-libafl` LLMP sync group** with **zero bridge process** and **no separate `afl-gen` sync group**:

```mermaid
flowchart LR
    subgraph GenWorkers["Plugin Workers (4 workers, libxmlgen.so)"]
        G1["gen-main (fast)"]
        G2["gen-havoc (fast)"]
        G3["gen-ijon"]
        G4["gen-asan"]
    end

    LLMP["Zero-Copy LLMP Shared Memory\n(Rendered XML + BytecodeMeta)"]

    subgraph RawWorkers["Raw-Byte Workers (12 workers)"]
        R1["ox-main (fast + CmpLog)"]
        R2["ox-fast / ox-havoc"]
        R3["ox-ijon-1..2"]
        R4["ox-ubsan-1..3"]
        R5["ox-asan-1..4"]
    end

    GenWorkers <--> LLMP
    LLMP <--> RawWorkers
```

1. **In-process C plugin workers (`gen-*`, 4 workers)**: `fuzzkit-libafl`'s `BytecodePluginMutator` mutates compact `BytecodeMeta` opcode streams in Rust, invokes `dlopen`'d `libxmlgen.so` (auto-built from [`harnesses/ox_gen/xml_gen_plugin.c`](../harnesses/ox_gen/xml_gen_plugin.c) by `bin/topology.rb build`) to render balanced XML documents (tags, namespaces, entities, CDATA, comments, processing instructions, DOCTYPEs, and Ox `:limited` object tags) at native C speed, executes `fuzz.ox.*` directly, and broadcasts both the rendered XML and `BytecodeMeta` over LLMP.
2. **Raw-byte workers (`ox-*`, 12 workers)**: Receive LLMP-broadcast XML documents in microseconds with zero filesystem polling, and unleash raw byte mutations, `dict/ox.dict`, CmpLog, IJON, UBSan, and ASan on structurally rich documents that raw fuzzing could never build from scratch.

In `campaigns/xml_hybrid.rb`, wiring the plugin is a single `gen_plugin` declaration on the generator workers:

```ruby
worker :"gen-main", fuzzer: "fuzz.ox.fast", sync_group: "afl" do
  schedule "explore"
  seeds from: :corpus_ox_raw, filter: :self_pass
  dict "dict/ox.dict"
  gen_plugin "libxmlgen.so"
  max_input_size max_xml_input
  mem_limit :none
end
```

In a 21-minute Ruby 4.1.0 benchmark, `xml_hybrid` reached **79.4M execs (62,981 exec/s)** and **5,063 edges (+147 edges and +2.92% Ruby line coverage over raw `xml`)**, storing all deduplicated inputs in a single SQLite WAL `corpus.db` (see [`docs/performance.md`](performance.md)).

---

## 3. Running & Inspecting the XML Campaigns

```bash
# Build the fuzzing container once (if not already built)
./campaigns/xml_hybrid.rb docker-build

# Validate, build (including libxmlgen.so), and run the 16-worker hybrid campaign (or ./campaigns/xml.rb for raw-only)
./campaigns/xml_hybrid.rb validate
./campaigns/xml_hybrid.rb run --duration 2h

# Observe a detached run
./campaigns/xml_hybrid.rb run -d
./campaigns/xml_hybrid.rb attach
./campaigns/xml_hybrid.rb monitor
./campaigns/xml_hybrid.rb stats

# Generate triage clusters, HTML report, and progressive C + Ruby LLVM coverage
./campaigns/xml_hybrid.rb report
./campaigns/xml_hybrid.rb inspect -- --samples 1
```

Because `BytecodePluginMutator` renders XML before executing `fuzz.ox.*` and saving to `corpus.db`, every corpus entry and crash reproducer is already a standalone XML document ready for `triage`, `inspect`, and upstream bug reports.
