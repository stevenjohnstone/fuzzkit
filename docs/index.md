---
title: "fuzzkit :: Guided, Structure-Aware & Differential Fuzzing for Ruby"
banner: "fuzzkit  ::  Guided, Structure-Aware, and Differential Fuzzing for Ruby"
repo: "https://github.com/stevenjohnstone/fuzzkit"
repo_label: "github.com/stevenjohnstone/fuzzkit"
stack: "AFL++, Prism, ASan/UBSan, custom AST mutators, differential oracles"
---

## 0x01 - Motivation & Public Findings Ledger {#s01}

Unit tests only check inputs anticipated ahead of time; guided fuzzing explores millions of inputs per minute, steering itself toward untested code paths and edge cases automatically. Beneath Ruby's syntax sits a lot of C and Rust: hand-written parsers, bytecode compilers, garbage collectors, regex engines, and native extensions for XML, YAML, JSON, HTTP, and ZIP. A single unchecked corner case in any of those layers can mean a crash, a hang, or two parsers quietly disagreeing on the same payload.

`fuzzkit` pairs **[AFL++](https://aflplus.plus/)** ([Fioraldi et al., WOOT 2020](https://www.usenix.org/conference/woot20/presentation/fioraldi)) with **[Prism](https://github.com/ruby/prism)** and **differential oracles** to exercise Ruby gems, C extensions, and the Ruby language toolchain. During development it turned up **258 distinct publicly reported bugs (200 fixed)** across 13 projects (often batched into grouped upstream issues to avoid tracker spam):

```ledger
TARGET                                       BUGS    FIXED   RESOLUTION
----------------------------------------------------------------------------
ruby/prism         (default Ruby parser)       141     141   [##########] 100%
CRuby              (parse.y, compiler, VM)      35      27   [########..]  77%
mruby/mruby        (embedded Ruby VM)           26      26   [##########] 100%
ruby/psych         (YAML parser/emitter)        20       2   [#.........]  10%
tenderlove/zruby   (Zig Ruby 4.1 VM)            18       0   [..........]   0%
ecosystem gems     (rubyzip, nokogiri, uri,     18       4   [##........]  22%
                    json, rack, ox)
----------------------------------------------------------------------------
TOTAL PUBLIC                                   258     200   [########..]  78%
```

```ledger
BUG CLASS                                                    COUNT   SHARE
----------------------------------------------------------------------------
Parser, compiler & serialization differentials                 121    47%
Assertions, aborts & unhandled exceptions                       55    21%
Memory safety (UAF, OOB, double-free, SIGSEGV, type conf.)      47    18%
Undefined behavior & integer overflow (UBSan / Zig traps)       22     9%
Denial of service (infinite loops, hangs, O(2^n) blowup)        13     5%
----------------------------------------------------------------------------
TOTAL PUBLIC (includes 6 published security advisories)        258   100%
```

Full public list: [bugs/INDEX.md](https://github.com/stevenjohnstone/fuzzkit/blob/main/bugs/INDEX.md).

Ruby has historically had very little tooling here. A quick look at [Google's OSS-Fuzz](https://github.com/google/oss-fuzz) shows the gap clearly:

```diagram
OSS-FUZZ PROJECT   WHAT IT ACTUALLY FUZZES                              RUBY VM?
--------------------------------------------------------------------------------
projects/ruby      10 C/C++ libFuzzer harnesses (C APIs, raw-byte       no
                   parsing, ISeq binary load only; no VM/JIT/GC exec)
projects/mruby     mruby_fuzzer.c + protobuf fuzzer (embedded mruby)    mruby only
projects/nokogiri  vendored C gumbo-parser only (no Ruby/libxml2 glue)  no
projects/ox-ruby   single-gem ruzzy harnesses (no differential oracle)  no
psych, uri, rack,  not in OSS-Fuzz (only C deps like libyaml/libxml2    no
rubyzip, oj, ...   fuzzed at raw C APIs, missing Ruby bindings)
```

Outside OSS-Fuzz, generic grammar engines such as AFL++'s [Grammar-Mutator](https://github.com/AFLplusplus/Grammar-Mutator) ship only a minimal toy Ruby grammar that cannot capture Ruby's context-sensitive syntax or parse arbitrary real-world seeds. For Ruby libraries, Trail of Bits' [ruzzy](https://github.com/trailofbits/ruzzy) pioneered coverage-guided fuzzing via libFuzzer and Ruby's `Coverage` API. It is a useful starting point, but limited in practice. Our hope is to close these gaps with an easy-to-use gem (`fuzzkit`, [0x08](#s08)) and a streamlined pathway to OSS-Fuzz onboarding ([0x09](#s09)).

There are really **two distinct fuzzing problems** happening here, and they call for different techniques:

```diagram
1. Testing Ruby implementations  (Prism, CRuby, mruby, ZRuby)
   input   : Ruby source code
   problem : random bytes die as SyntaxError before reaching compiler/VM/GC
   tools   : libprismmutator ([0x03](#s03)), compiler/VM diffs ([0x04](#s04)), auto-triage ([0x07](#s07))

2. Testing Ruby gems & C exts    (json, psych, nokogiri, ox, rubyzip, uri, ...)
   input   : data formats (JSON, XML, YAML, ZIP, HTTP, URI, MIME, HTML)
   problem : need coverage across BOTH Ruby + C code, plus valid structure
   tools   : :ruby_afl shared map, differential oracles ([0x04](#s04)), BytecodeVM ([0x05](#s05)),
             hybrid gen->raw islands via the Campaign DSL ([0x06](#s06))
```

## 0x02 - How Guided Fuzzing Escapes Brute Force {#s02}

Blind random fuzzing hits an exponential wall almost immediately: guessing a single 5-byte string at random takes `256^5 ≈ 1.1 × 10^12` tries. Modern fuzzers collapse that search space with three layers of feedback:

**[Act 1] Branch coverage:** Every branch flips a bit in a shared coverage map. The instant a mutation reaches a new line, the fuzzer keeps it in the queue and mutates *from* that winner, climbing one byte at a time instead of guessing all five together.

**[Act 2] CmpLog operand interception:** Coverage alone stalls when a single `==` or `memcmp` hides 64 bits behind two edges (true/false). [AFL++ CmpLog](https://github.com/AFLplusplus/AFLplusplus/blob/stable/instrumentation/README.cmplog.md), built on **REDQUEEN** ([Aschermann et al., NDSS 2019](https://www.ndss-symposium.org/ndss-paper/redqueen-fuzzing-with-input-to-state-correspondence/)), hooks comparisons, records both operands, and splices the expected value straight into the input.

**[Act 3] IJON state feedback:** Inside a loop whose branches are already 100% covered (such as a maze interpreter, state machine, or timing oracle), **IJON** ([Aschermann et al., IEEE S&P 2020](https://ieeexplore.ieee.org/document/9152719)) lets a one-line annotation (`FuzzKit.ijon_set(x, y)`) expose new *data states* directly to AFL++ as coverage feedback.

{{widget: animations/fuzzer_guidance.html | [FIG 01] coverage vs. cmplog vs. ijon | interactive · switch acts inside | 470}}

Those three mechanisms carry you a long way on small binary formats, but the state space of a Ruby program is, for our purposes, **practically infinite**. Starting from random bytes and getting through the parser as syntactically valid Ruby is challenging enough; getting code to compile and actually execute deep inside the VM is even harder and requires a **structure-aware mutator**. **[Prism](https://github.com/ruby/prism)** is what unlocks that for us in [0x03](#s03).

## 0x03 - Generating Nasty Valid Ruby with Prism {#s03}

Branch coverage alone is not enough when the target is a Ruby compiler or VM: roughly **95% of raw byte mutations produce a `SyntaxError`**. The parser rejects them on byte 1, so the compiler, bytecode VM, and garbage collector barely get exercised.

`libprismmutator` embeds Ruby's C parser (**Prism**) directly inside AFL++ as a custom mutator. It parses the input into an indexed AST, picks a node or token span, and applies a syntax-preserving rewrite: flipping operators, toggling matched delimiters, chaining type-matched stdlib calls, splicing subtrees from donor inputs, injecting `GC.start` torture calls, or shrinking redundant subtrees.

You might wonder why we did not simply reuse OSS-Fuzz's existing structured fuzzer for `mruby` ([ruby.proto](https://github.com/mruby/mruby/blob/master/oss-fuzz/ruby.proto) + [proto_to_ruby.cpp](https://github.com/mruby/mruby/blob/master/oss-fuzz/proto_to_ruby.cpp)). Inspecting `ruby.proto` shows the problem with hand-written language grammars: it covers only **5 statement kinds** and **4 hardcoded classes** (`Array`, `Math`, `Time`, `ObjectSpace.count_objects`), strips all non-alphanumeric characters from strings, cannot express `def`, `class`, `super`, blocks/`yield`, `rescue`/`ensure`, loops, `Regexp`, heredocs, or `GC`, and cannot ingest real `.rb` seeds at all. None of the 26 `mruby` bugs we found (including the 5 published security advisories) can even be represented in `ruby.proto`.

Below is a single 6-line Ruby seed stepping through 20 consecutive AST mutations in `libprismmutator` (every intermediate state parses cleanly in Prism). Switch to **[2] prism ast + havoc** to watch error-tolerant Prism heal havoc-broken spans and keep mutating, **[3] byte havoc** to see AFL++'s standard byte mutator break the same seed on step 1, or **[4] mruby proto** to see the narrow subset a hand-written protobuf grammar can reach.

{{widget: animations/prism_mutator.html | [FIG 02] prism ast / prism ast + havoc / byte havoc / mruby proto | [1-4]: mode · space: pause · ←/→: step | 525}}

> **[ERROR-TOLERANT REPAIR]** A huge amount of work (with huge thanks to [Kevin Newton](https://github.com/kddnewton) and the Prism maintainers) went into making Prism rock-solid on arbitrary malformed byte streams, including the 141 bugs fixed in [0x01](#s01). Because Prism is error-tolerant and still produces an AST plus exact error spans on broken syntax, `libprismmutator` can safely parse an input that byte havoc just mangled, heal the broken spans, and keep mutating valid subtrees from there.

## 0x04 - Finding Logic Bugs Without Crashes {#s04}

AFL and its successors famously uncovered huge swathes of memory-safety bugs in C and C++ programs. Those get most of the attention because a crash under [ASan](https://clang.llvm.org/docs/AddressSanitizer.html) or [UBSan](https://clang.llvm.org/docs/UndefinedBehaviorSanitizer.html) is an obvious security bug and gives the fuzzer a built-in signal that something went wrong.

Yet entire categories of serious bugs require **no memory-safety issue at all**: a parser quietly drops an XML attribute, misparses a URI host, accepts an HTTP header another proxy rejects, or silently corrupts data on serialization. Nothing segfaults, and sanitizers stay completely quiet. **Differential fuzzing** turns those silent disagreements into hard failures by checking invariants across two or more paths.

### 4.1 · Cross-Implementation (Star-Topology Oracles)

Feed the same input to multiple Ruby parsers and compare each against a neutral C reference implementation: `Ox` / `Nokogiri` / `REXML` vs. `libexpat`; `URI` / `Addressable` vs. `uriparser`; `Net::HTTP` vs. `llhttp`; `Prism` vs. CRuby's `parse.y`. A neutral center assigns blame automatically when one parser drifts.

```diagram
                 +--> Ox       --\
  input (x) -----+--> Nokogiri ---+--> compare vs. libexpat (neutral oracle)
                 +--> REXML    --/
```

**Examples:** [ruby/uri#288](https://github.com/ruby/uri/pull/288) (invalid authority fallback vs. `uriparser`), [ohler55/ox#566](https://github.com/ohler55/ox/issues/566) (XML PI `?>` divergence vs. `libexpat`/`libxml2`/`REXML`), [ruby/prism#4380](https://github.com/ruby/prism/issues/4380) & [ruby/prism#4480](https://github.com/ruby/prism/issues/4480) (47 Prism vs. `parse.y` divergences).

### 4.2 · Round-Trip Equivalence

Parse a document (JSON, YAML, XML, ZIP, or Ruby AST), serialize it back out, and parse it a second time. Any mismatch catches silent data loss, broken escaping, or non-canonical encoding without needing a second implementation.

```diagram
  x  --> parse(x) --> dump(...) --> parse(...)  ==  parse(x) ?
```

**Examples:** [ruby/uri#287](https://github.com/ruby/uri/pull/287) (`URI.parse("////host/path").to_s` dropping empty authority on round-trip), [ruby/psych#861](https://github.com/ruby/psych/issues/861) (`Psych.dump` emitting YAML rejected by its own parser, and `Symbol` round-tripping back as `String`).

### 4.3 · Streaming vs. One-Shot

Split the exact same byte stream across arbitrary chunk boundaries (1 byte, 3 bytes, mid-UTF-8 codepoint, mid-header) and feed it to a streaming/SAX parser. Its output must match the one-shot parser, surfacing stateful buffer-boundary bugs that normal tests miss.

```diagram
  chunks(x) = [x[0..0], x[1..3], x[4..]]  --> stream(chunks)  ==  parse(x) ?
```

**Examples:** [ruby/psych#861](https://github.com/ruby/psych/issues/861) (double UTF-8 BOM and odd-byte UTF-16BE inputs producing different results on `String`/`StringIO` vs. streaming `File`/`IO.pipe`).

### 4.4 · Same Engine, Different Modes

Run the same generated Ruby program under two configurations of the same VM (interpreter vs. JIT, different optimization passes, or different GC modes) and assert that observable return values and exceptions agree.

```diagram
  prog  --> eval(mode_a)  ==  eval(mode_b) ?
```

**Examples:** [ruby/prism#4444](https://github.com/ruby/prism/issues/4444) (SWAR fast path diverging from NEON on the exact same input), [ruby/json#1175](https://github.com/ruby/json/issues/1175) (extreme negative exponent overflowing to `Infinity` across parser paths).

> **[NOTE]** Because AFL++ shares one coverage map across the harness and every participating parser, whenever one implementation enters an obscure error-recovery branch that the oracle rejects, coverage steers the fuzzer straight into the input family where they diverge.

## 0x05 - Structure-Aware BytecodeVM {#s05}

When fuzzing a format parser directly (XML, HTML/DOM, JSON, CBOR, ZIP, or tar archives), AFL++ only knows how to apply raw byte mutations (bitflips, arithmetic, havoc, splicing). Flipping bytes directly inside an XML document breaks closing tags almost every time, trapping the fuzzer in early syntax errors.

`BytecodeVM` flips the problem around. Instead of mutating the XML text, AFL++ mutates a compact **stream of VM opcodes**. The harness decodes each byte pair into structured builder operations (`OPEN_TAG`, `ADD_ATTR`, `PI_NODE`, `CDATA`, `ENTITY`, `CLOSE_TAG`) and auto-closes any open stack frames at EOF. A single 1-byte flip in AFL++ now transforms one valid, deeply nested document into another, so every standard AFL++ mutation strategy produces 100% well-formed adversarial inputs.

{{widget: animations/bytecode_vm.html | [FIG 03] BytecodeVM :: raw AFL++ bytes → valid XML | [m]: toggle 1-byte flip · space: pause | 410}}

**Prior art:** Mapping raw fuzzer bytes to structured builders builds on a strong lineage: LLVM's [FuzzedDataProvider](https://github.com/llvm/llvm-project/blob/main/compiler-rt/include/fuzzer/FuzzedDataProvider.h), Hypothesis's Conjecture choice-sequence engine ([MacIver & Donaldson, ECOOP 2020](https://drops.dagstuhl.de/entities/document/10.4230/LIPIcs.ECOOP.2020.13)), Rust's `arbitrary` / [wasm-smith](https://github.com/bytecodealliance/wasm-tools/tree/main/crates/wasm-smith), and Google's [libprotobuf-mutator](https://github.com/google/libprotobuf-mutator).

> **[WHAT'S NEW HERE]** Three pieces make this pattern especially effective in `ruby-fuzzer`: (1) the Ruby `BytecodeVM` and the target C extension share a single AFL++ coverage map, so C parser branches steer the opcode stream directly; (2) AFL++ FrameShift keeps opcode framing intact when bytes are inserted or deleted; and (3) a live bridge ([0x06](#s06)) feeds materialized documents into a raw-byte AFL++ island, combining deep valid structure with raw framing and encoding corruption in the same run.

## 0x06 - The Campaign DSL {#s06}

Running a serious fuzzing fleet by hand quickly turns into a pile of brittle shell scripts: building multiple sanitizer/CmpLog/IJON binaries, generating and filtering seed corpora, launching a dozen AFL++ workers with different power schedules, bridging generator queues into raw-byte workers, and collecting triage reports afterwards.

`ruby-fuzzer` replaces that glue with a declarative Ruby **Campaign DSL**. Each campaign is a single executable script that compiles into a validated Topology IR and drives the entire lifecycle (`validate`, `build`, `run`, `attach`, `stats`, `report`, `inspect`). A campaign declares five things:

**1. Sources & Fuzzer Matrix (`ruby`, `gem_source`, `fuzzer`):** Pin target repos/commits and declare the binary variants you want compiled: fast unsanitized, CmpLog, IJON, ASan, UBSan, or alternate C paths (e.g. SIMD vs. scalar).

**2. Seed Generators (`corpus_generator`):** Run a Ruby seed script inside the container and filter seeds with `:self_pass` so every worker starts from inputs that cleanly pass its own harness.

**3. Sync-Group Islands (`sync_group`):** Partition workers into separate AFL++ sync directories when they speak different input formats (e.g. BytecodeVM opcodes vs. raw JSON) or different size caps (`<= 256 B` fast exploration vs. `<= 8 KiB` sanitized runs).

**4. Bridges & Funnels (`bridge`, `foreign_sync`, `peer_import`):** Connect islands explicitly. A `bridge` worker materializes and deduplicates bytecode queue items into raw documents exported to an AFL++ `-F` foreign-sync directory; `peer_import` funnels small winners one-way into a deeper island without backflow.

**5. Workers & Post-Run Hooks (`worker`, `after_run`):** Assign each worker a binary, AFL++ role/schedule, dictionary, memory limit, and environment, then trigger automated crash triage, minimization, and HTML reporting when the run ends.

```ruby
# Example: hybrid BytecodeVM + raw-byte JSON campaign (condensed)
FuzzKit.campaign "json_hybrid" do
  after_run { report }

  ruby       :cruby, dir: "/opt/ruby"
  gem_source :json,  repo: "https://github.com/ruby/json.git"

  fuzzer "fuzz.json_gen.fast", harness: "harnesses/json_gen/harness.rb"
  fuzzer "fuzz.json.fast",     harness: "harnesses/json/harness.rb"
  fuzzer "fuzz.json.cmplog",   harness: "harnesses/json/harness.rb", afl: :cmplog
  fuzzer "fuzz.json.asan",     harness: "harnesses/json/harness.rb", sanitizers: %i[asan ubsan]

  sync_group "gen", dir: "afl-gen"
  sync_group "afl", dir: "afl", primary: true

  bridge :json_gen_bridge, from: "gen", generator: "harnesses/json_gen/json_gen.rb"

  worker :"gen-main",  fuzzer: "fuzz.json_gen.fast", sync_group: "gen", afl_role: :main
  worker :"simd-main", fuzzer: "fuzz.json.fast",     sync_group: "afl", afl_role: :main do
    cmplog       "fuzz.json.cmplog"
    foreign_sync :json_gen_bridge
  end
  worker :"simd-asan", fuzzer: "fuzz.json.asan",     sync_group: "afl"
end
```

```diagram
  +---------------------------+        +--------------------------+
  |  sync_group "gen"         |        |  sync_group "afl"        |
  |  (BytecodeVM opcodes)     |        |  (raw JSON bytes)        |
  |                           |        |                          |
  |  [gen-main]  [gen-ijon]   |        |  [simd-main] <-- cmplog  |
  |  [gen-havoc] [gen-nosimd] |        |  [simd-ijon] [simd-ubsan]|
  +-------------+-------------+        |  [simd-asan] [nosimd-*]  |
                |                      +------------+-------------+
                | afl-gen/queue                     ^
                v                                   | -F foreign_sync
       +--------+------------------+                |
       |  bridge: json_gen_bridge  |----------------+
       |  materialize + dedup JSON |  gen-exported/
       +---------------------------+
                                                    | crashes
                                                    v
                                       +------------+-------------+
                                       |  after_run { report }    |
                                       |  triage -> ddmin -> HTML |
                                       +--------------------------+
```

## 0x07 - Automatic Triage: Data Science for Crashes {#s07}

Because the space of Ruby inputs (and nested data formats) is practically infinite, there are essentially infinite trivial variations of the same bug: changing a variable name, adding whitespace, or wrapping an expression in an unused block all trigger the exact same root cause. An overnight run can easily save **thousands of raw crash files** that actually represent only a handful of distinct bugs.

Dumping 5,000 raw crash files on a maintainer is worse than useless. `ruby-fuzzer` treats crash triage as a data-science pipeline, turning raw crash piles into a small, deduplicated set of minimal reproducers while the campaign is still running (`live_triage.rb`) and again after it stops:

```diagram
  5,000 raw crashes
         |
         v  1. Sanitizer replay & signature normalization
            ASan / UBSan / panic frames -> strip addrs & paths -> bucket key
         |
         v  2. Minimization (Prism AST shrink + afl-tmin / halfempty / ddmin)
            prune whole Ruby AST subtrees, then shrink bytes -> ~20-80B repros
         |
         v  3. Clustering (UPGMA over coverage edges + stack frames)
            merge different top frames that hit the same underlying root cause
         |
         v  4. Automated git bisect
            pinpoint the exact commit that introduced each cluster
         |
         v
  ~12 distinct, minimized bug reports
```

**Signature bucketing** catches the obvious duplicates immediately by normalizing stack frames, assertion locations, and sanitizer reports.

**Structure-aware minimization** comes next. Raw crash inputs are often cluttered with hundreds of bytes of irrelevant syntax accumulated over dozens of mutations. Just as raw byte mutation struggles with Ruby syntax, raw byte minimizers (`afl-tmin`, `halfempty`) waste most of their executions deleting half a `def...end` block or mid-expression token and hitting `SyntaxError`. For Ruby testcases, we shrink at the **Prism AST level** first: pruning whole statements, blocks, `rescue`/`ensure` clauses, and method chains while replaying against the crash oracle, reverting any cut that stops reproducing the bug (and using delta-debugging `ddmin` for multi-input persistent-mode sequences). Watch the 13-line program from [0x03](#s03) shrink from 246 bytes down to a 21-byte reproducer in 6 valid replays:

{{widget: animations/ast_minimizer.html | [FIG 04] prism ast minimization vs. raw byte tmin | [1/2]: mode · space: pause · →: step | 425}}

Finally, **hierarchical clustering (UPGMA)** compares both stack-frame similarity and the LLVM coverage edges each minimized reproducer hits, collapsing subtle duplicates whose call stacks only differ by inlining or entry point, before automated `git bisect` pinpoints the introducing commit.

## 0x08 - Developer Experience: Gem & Container Packaging {#s08}

Plenty of great fuzzers are rarely used simply because they are painful to set up. Compiling AFL++, LLVM 20, ASan/UBSan-instrumented CRuby, QEMU for 32-bit targets, `halfempty`, and custom C mutators by hand takes hours, and breaks the next time a host compiler updates.

To make fuzzing something a Ruby maintainer will actually run on a Tuesday afternoon, we packaged the entire stack into two pieces:

**1. One prebuilt container image + hermetic `ext4` volumes:** All toolchains, sanitizers, and prebuilt Ruby binaries ship inside `ghcr.io/stevenjohnstone/fuzzkit`. The CLI auto-detects **Apple `container`** (`Virtualization.framework`), **Docker**, or **Podman**. Passing `--hermetic` runs the fleet inside an isolated per-run `ext4` volume with zero host bind mounts: **33.6× faster** queue churn than Docker Desktop bind mounts on Apple Silicon.

**2. The `fuzzkit` gem:** Install `gem install fuzzkit` and fuzz your own gem or C extension directly inside your own repository, with no clone of `ruby-fuzzer` required. Drop in a short `fuzz/harness.rb` and `fuzz/campaign.rb`, and one command gives you the full fleet, live `tmux` dashboard, built-in HTTP monitor (`--monitor-port 8080`), automatic triage, and a self-contained HTML report with progressive LLVM coverage and Sankey sync-yield graphs.

```shell
$ gem install fuzzkit
$ fuzzkit campaign fuzz/campaign.rb --duration 10m --detach --monitor-port 8080
$ fuzzkit campaign fuzz/campaign.rb attach     # live tmux fleet dashboard
$ fuzzkit campaign fuzz/campaign.rb stats      # exec/s, coverage & crashes
$ fuzzkit campaign fuzz/campaign.rb stop       # triage + HTML report
```

## 0x09 - A Pathway to OSS-Fuzz for Every Gem {#s09}

Local fuzzing finds the first wave of bugs; continuous fuzzing on [Google's OSS-Fuzz](https://github.com/google/oss-fuzz) catches regressions on every future commit. As we saw in [0x01](#s01), almost no Ruby gems are onboarded today, and the few C dependencies that are (`libxml2`, `libyaml`, `gumbo-parser`) leave the Ruby `TypedData` wrappers, GC marking, and encoding glue completely untested.

`ruby-fuzzer` is designed as a fast local workbench with a repeatable **3-stage graduation path** onto OSS-Fuzz (full guide in [docs/oss_fuzz.md](https://github.com/stevenjohnstone/fuzzkit/blob/main/docs/oss_fuzz.md), plus a ready-to-use AI agent skill in [skills/oss-fuzz-ruby/SKILL.md](https://github.com/stevenjohnstone/fuzzkit/blob/main/skills/oss-fuzz-ruby/SKILL.md)):

```diagram
  Stage 1: Local harness (fuzzkit)
           Write one small, deterministic harness in your gem repo.
                 |
                 v
  Stage 2: Harvest seeds & dictionary locally
           Run a hybrid BytecodeVM + raw-byte campaign, minimize with
           afl-cmin, and export *_seed_corpus.zip + Prism-extracted .dict
           so OSS-Fuzz starts deep inside your parser on day 1.
                 |
                 v
  Stage 3: Drop into oss-fuzz/templates/ruby_gem/
           Fill in project.yaml, Dockerfile, and build.sh (preserving
           $CC/$CFLAGS through mkmf for C extensions) and verify with
           infra/helper.py check_build before opening the PR.
```

Whether a gem is pure Ruby, a C extension, or a wrapper around a vendored C library, the goal is the same: make going from zero fuzzing to continuous OSS-Fuzz coverage a single afternoon's work rather than a research project.

> **[NEXT]** Ready to try `fuzzkit` on a gem, onboard a project to OSS-Fuzz, or browse the 49 built-in ecosystem campaigns? Head to [github.com/stevenjohnstone/fuzzkit](https://github.com/stevenjohnstone/fuzzkit). If you use `fuzzkit` to uncover a public bug, please open a PR adding it to [bugs/INDEX.md](https://github.com/stevenjohnstone/fuzzkit/blob/main/bugs/INDEX.md) so we can learn what worked and keep improving the fuzzer.
