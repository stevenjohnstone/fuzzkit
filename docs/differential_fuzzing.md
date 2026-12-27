# Differential Fuzzing Ruby Parsers (`Prism` vs. CRuby `parse.y`)

Differential fuzzing compares two implementations of the same specification on identical inputs and flags disagreements. In theory, comparing [Prism](https://github.com/ruby/prism) against CRuby's legacy `parse.y` is an ideal oracle: Ruby's grammar is notoriously context-sensitive, and any disagreement points to a potential bug.

In practice, building a high-throughput, low-noise differential fuzzer for Ruby parsers runs into a set of deep technical challenges. This document explains those challenges—most of which `fuzzkit-libafl` actively exploits—and how `fuzzkit` mitigates each one across [`harnesses/prism/diff.c`](../harnesses/prism/diff.c), [`harnesses/prism/diff/`](../harnesses/prism/diff/), and [`triage/`](../triage/).

---

## 1. Completely Different AST Representations

Prism and `parse.y` (`RubyVM::AbstractSyntaxTree`) do not share an AST schema, node taxonomy, or memory layout:

- Prism produces a C arena-allocated tree of `pm_node_t` structs designed for lossless syntax tooling (`PM_CALL_NODE`, `PM_STATEMENTS_NODE`, `PM_EMBEDDED_STATEMENTS_NODE`, etc.).
- CRuby's `parse.y` produces internal `NODE` structs exposed to Ruby via `RubyVM::AbstractSyntaxTree::Node` (`CALL`, `OPCALL`, `FCALL`, `VCALL`, `BLOCK`, `LIST`, `ZLIST`, `DSTR`, `EVSTR`, etc.), with synthetic parameter-table entries (`*`, `**`, `&`, `...`, `<it>`) and different desugarings (for example, `parse.y` lowers integer flip-flop endpoints `n` to `n == $.` and unspaced `not()` to `(OPCALL (NIL) :! nil)`).

**Mitigation**: Both parsers are lowered into a shared canonical token stream (`diff_summary_t` in [`harnesses/prism/diff/summary.h`](../harnesses/prism/diff/summary.h)) by paired walkers ([`prism_walker.c`](../harnesses/prism/diff/prism_walker.c) and [`cruby_walker.c`](../harnesses/prism/diff/cruby_walker.c)) that compare lexical scope kinds, local variable tables, method/def names, block ownership, and normalized AST structure.

---

## 2. Divergent Design Goals: Lossless Tooling AST vs. Opportunistic Folding

Prism is designed to serve the entire Ruby ecosystem—LSPs, linters, formatters, type checkers, and compilers—so it preserves a **lossless, source-faithful AST**. CRuby's `parse.y` was historically coupled directly to CRuby's compiler and performs opportunistic AST-level optimizations during parsing:

| Ruby Input | `parse.y` AST | Prism AST | Compiled Bytecode |
| :--- | :--- | :--- | :--- |
| `l (2 or I) \|\| L` | Constant-folds `(2 or I)` → `INT:2` | Preserves `OrNode` | Identical (`iseq=match`) |
| `a += [*a]` | Wraps/flattens single-element splat `ARRAY` | Preserves `SplatNode` | Identical (`iseq=match`) |
| `unless 3; begin end; nil end` | Drops empty `begin end` / `nil` | Preserves `BeginNode`/`NilNode` | Identical (`iseq=match`) |
| `a = *%i[o], *b` | Keeps `SPLAT` node around `*%i[o]` | Unfolds static `%i[o]` inline | Identical (`iseq=match`) |
| `/#{begin; "" end}/` | Keeps `DREGX` | Folds to static `REGX` | Identical (`iseq=match`) |

Without filtering, these benign representation differences flood `corpus.db` `crashes` with false positives that look like bugs to anyone inspecting raw fuzzer output.

**Mitigation**:
- Common normalizations live on the fast path in `prism_walker.c` / `cruby_walker.c` so they never slow down the hot loop.
- On the rare (~0.01%) slow path right before `ast_tree_mismatch` aborts, [`diff.c`](../harnesses/prism/diff.c) compiles the input with both `InstructionSequence.compile_prism` and `InstructionSequence.compile_parsey` and compares normalized bytecode disassembly (`diff_iseq_disasm_matches` in [`cruby_vm.c`](../harnesses/prism/diff/cruby_vm.c)). If the compiled bytecode is identical, the abort is suppressed (`FUZZ_DIFF_STRICT_AST=1` restores strict AST-only aborts).
- Any `diff_parse_y` finding that still reaches triage with matching ISeqs is labeled **`quirk`** in [`triage/inspect.rb`](../triage/inspect.rb) and the HTML report rather than presented as a confirmed bug.

---

## 3. Split Validation Boundary (`parse.y` + `compile.c` vs. Prism)

Prism validates syntax, encodings, jump targets (`break`/`next`/`redo`/`retry`/`yield`), and constant-folded interpolated regexps eagerly **at parse time**. CRuby splits validation across `parse.y` (parser), `compile.c` (bytecode compiler), and runtime:

- `RubyVM::AbstractSyntaxTree.parse` runs only `parse.y` and skips `compile.c` checks entirely.
- Even when `compile.c` runs (`InstructionSequence.compile_parsey`), `compile.c` **dead-code-eliminates** unused subexpressions in `defined?(...)`, `if false` / `if nil`, and void-context statements (`/#{"*"}/; []`).
- Consequently, `defined? /#{"*"}/` or `/#{"\xcd"}/; []` is accepted as `Syntax OK` by `parse.y` + `compile.c` (while static `defined? /\xcd/` is rejected by `parse.y`!), whereas Prism rejects both consistently at parse time. `defined?` effectively acts as a permanent parser-fingerprinting oracle.
- `fuzzkit-libafl` is extraordinarily effective at discovering this boundary: within seconds of startup, it wraps invalid regexps or jumps in `defined?(...)`, `if nil`, or trailing `\n[]` to smuggle them past `compile.c`.

**Mitigation**:
- On `!prism_ok && cruby_ok`, [`diff.c`](../harnesses/prism/diff.c) runs `diff_run_cruby_compile()` (`InstructionSequence.compile`) on the slow path so non-void `compile.c` rejections match Prism with zero blind spots.
- We deliberately avoid a blanket ignore on `regexp_parse_error` in C (which would hide real Prism bugs where Prism rejects *valid* regexps, such as `/#{"\xcd"}/n` or `/\u{\n_H\ne}/`). Instead, dead-branch / void-context `NODE_DREGX` cases are cataloged in [`triage/known_issues.yml`](../triage/known_issues.yml) (`prism-void-dregx-compile-check`), grouping them cleanly into a single `known` cluster that can be hidden with `--hide-known`.

---

## 4. Different Compiler Backends (`compile.c` vs. `prism_compile.c`)

Even when Prism and `parse.y` agree completely on syntax and runtime semantics, CRuby has two separate bytecode compilers (`compile.c` for `parse.y` and `prism_compile.c` for Prism). Minor, semantically equivalent codegen differences appear in `ISeq#disasm`:

- `putobject ""` vs. `dupchilledstring ""`
- `newhash` vs. `duphash` / `pushtoarray` vs. `pushtoarraykwsplat`
- Local variable table flags (`?@0<AmbiguousArg>` vs. `?@0<Arg>` in `for` loops)
- Slight jump-offset or `branchif`/`branchunless` layout differences

These mean `disasm` equality is a **sufficient** condition for equivalence (if `disasm` matches, the AST difference is definitely benign), but `disasm` inequality does **not** automatically prove a semantic bug.

**Mitigation — ZJIT SSA HIR Equivalence Checking (`hir=equiv`, [`triage/lib/hir_equiv.rb`](../triage/lib/hir_equiv.rb))**:
To bridge the gap between syntactic `ISeq#disasm` diffs and true semantic divergences without paying full SMT/solver complexity on every input, triage runs a batched SSA equivalence pass on `disasm_diff` buckets using CRuby's own **ZJIT** high-level IR (`--zjit-dump-hir-init`):

1. **Non-executing safe compilation**: Each `disasm_diff` bucket is wrapped in a guarded method (preserving leading `# coding:` / `# frozen_string_literal:` magic comments) and called with `true`:
   ```ruby
   def __hir_0(__zjit_hir_skip_guard__)
     return if __zjit_hir_skip_guard__;
     <fuzzed snippet>
   end
   __hir_0(true)
   ```
   Because `__zjit_hir_skip_guard__` is an unknown parameter at compile time, ZJIT lowers the entire method body to SSA HIR before executing instruction 0, where `return if __zjit_hir_skip_guard__;` exits immediately without executing any fuzzed code. As defense-in-depth against `end`-breakout payloads (e.g. `end; system(...); def x`), the worker compiles the raw input standalone *and* verifies via `Prism.parse(wrapped)` that the wrapped top-level AST consists solely of `[DefNode(__hir_i), CallNode(__hir_i)]` starting with the skip-guard `IfNode` before calling `iseq.eval`.
2. **Sound SSA normalizations**: On the lowered `Initial HIR`, `HirEquiv.normalize_hir` strips ZJIT-internal `PatchPoint NoEPEscape(...)` annotations, merges single-predecessor unconditional `Jump` blocks (collapsing dead branches like `parse.y`'s 45-byte unreachable `NoMatchingPatternError` block on `a|=[*a]=>a`), eliminates dead pure `Const`/`RefineType` definitions and unused block parameters, applies sound local algebraic rewrites (`StringConcat(v)` → `StringCopy(v)` for 1-arg `concatstrings`; fresh `NewArray + GuardNoBitsSet(RUBY_FL_FREEZE) + ArrayPush` → `NewArray`), and canonically alpha-renames `bbN`/`vN`.
3. **Conservative soundness guardrails**: Equivalence is **refused** (returning `side_exit`, `diff`, or `unsupported`) whenever either side emits a `SideExit`, passes an unlowered child block ISeq pointer (`Send ..., 0x..., :m`), or contains `VALUE(0x...)` heap-literal pointers whose ordered literal operands in YARV disassembly do not match.
4. **Cluster-wide completeness & representative promotion**: Because UPGMA clustering is approximate, `HirEquiv` runs **per bucket** in [`digest_enricher.rb`](../triage/lib/digest_enricher.rb) (batching ~80 buckets in ~0.3s across two parallel `parse.y`/`prism` processes). A cluster only receives the `hir=equiv` badge in [`inspect.rb`](../triage/inspect.rb) and the HTML report when **100% of its `disasm_diff` buckets** prove `equiv`. If a cluster is mixed (e.g. 39 `equiv` and 1 `diff`), [`cluster/formatter.rb`](../triage/lib/cluster/formatter.rb) automatically promotes a non-`equiv` bucket to be the cluster representative so a real bug is never buried behind a benign leader.

Any bucket that remains `hir=diff` (for example, genuine misparses like `w\\\n=begin\n=end\n<<"_H"` where `parse.y` emits `Send :w, v12` and Prism emits `Send :w; Send :<<, v14; Send :_H`) is surfaced cleanly for human inspection or `--eval` comparison via [`triage/explain.rb`](../triage/explain.rb).

---

## 5. Volatile Source-Location Metadata in `ISeq#disasm`

Even when two compilations emit the **exact same YARV instructions**, `ISeq#disasm` embeds source-location metadata that differs on trivial whitespace or leading newlines:

- Top-level and nested child ISeq headers include start line and `(row,col)-(row,col)` spans:
  ```text
  -== disasm: #<ISeq:<compiled>@(compare):1 (1,0)-(2,7)>
  +== disasm: #<ISeq:<compiled>@(compare):2 (2,0)-(2,7)>
  -| == disasm: #<ISeq:rescue in <compiled>@(compare):1 (1,2)-(1,16)>
  +| == disasm: #<ISeq:rescue in <compiled>@(compare):1 (1,0)-(1,16)>
  ```
- Individual instructions carry trailing source line numbers `( 1)` and trace flags `[Li]` / `[Cr]`.

`fuzzkit-libafl` routinely discovers that prepending a single leading `\n` or wrapping an expression in `"" rescue ...` shifts `:1` to `:2` or `(1,0)` to `(1,2)` and defeats naive string equality.

**Mitigation**: `diff_normalize_disasm()` in [`harnesses/prism/diff/cruby_vm.c`](../harnesses/prism/diff/cruby_vm.c) strips `:LINE (r1,c1)-(r2,c2)` from both top-level (`== disasm: `) and arbitrarily nested (`| == disasm: `) ISeq headers, as well as trailing `( N)` line numbers and `[Li]`/`[Cr]` trace tags on instruction lines, before comparing disassembly.

---

## 6. The "Who Is Right?" Oracle Problem

A differential mismatch only proves that Prism and `parse.y` disagree—not which parser has the bug. During fuzzing we regularly uncover genuine bugs and historical limitations in CRuby's legacy `parse.y`:

- Missing `Invalid break`/`next`/`redo`/`retry` checks inside `for` collections, endless `def`, or `class << t` nested inside `while`/`->` ([Ruby #22620](https://bugs.ruby-lang.org/issues/22620), [#22621](https://bugs.ruby-lang.org/issues/22621)).
- 64-bit `cond_stack` bitstack overflow rejecting `while [[...66 brackets...]] do end`.
- `regx_options()` failing to clear `kcode` when `/n` overrides `/s` or `/e` ([Ruby #22705](https://bugs.ruby-lang.org/issues/22705)).
- Spurious `keyword arg given in index assignment` on `0[5, *[**{}]] = 8` ([Ruby #22706](https://bugs.ruby-lang.org/issues/22706)).
- `RubyVM::AbstractSyntaxTree.parse` (`ast.c`) failing with `get_nd_args: unexpected node` on valid `NODE_ITER(NODE_DASGN)`.
- Genuine language-design ambiguities awaiting Ruby-core rulings (e.g., [Ruby #21029](https://bugs.ruby-lang.org/issues/21029) on `defined?`, [Ruby #22663](https://bugs.ruby-lang.org/issues/22663) on non-ASCII hash-pattern shorthand keys).

**Mitigation**: Known `parse.y` bugs, pending Ruby-core rulings, and documented quirks are tracked declaratively in [`triage/known_issues.yml`](../triage/known_issues.yml). [`triage/cluster.rb`](../triage/cluster.rb) groups matching buckets into dedicated `known:<id>` clusters with clickable upstream links and sorts them *after* unknown findings so net-new bugs always surface at `cluster-01` (and `--hide-known` filters them out completely).

---

## 7. Encodings, NUL Bytes, and `__END__`

Ruby supports ~100 source encodings (`Windows-31J`, `IBM737`, `ISO-8859-*`, `UTF-16`, `ASCII-8BIT`, etc.), magic encoding comments, BOMs, and `__END__` data sections. CRuby's `parse.y` treats embedded NUL bytes (`\0`) as EOF during lexing and truncates C strings in magic-comment and error helpers, making NUL-containing inputs non-comparable (skipped via `diff_has_nul()` in [`diff.c`](../harnesses/prism/diff.c)). Encoding and `__END__` `data_loc` parity are checked explicitly via `keep_script_lines: true`.

---

## 8. Embedding CRuby Inside an AFL++ Persistent-Mode Loop

Running `parse.y` (and slow-path `InstructionSequence` compilers) inside AFL++ persistent mode (`__AFL_LOOP`, driven by `fuzzkit-libafl`) at tens of thousands of execs/s requires careful VM hygiene ([`harnesses/prism/diff/cruby_vm.c`](../harnesses/prism/diff/cruby_vm.c)):

- Boot `ruby_setup()` and `ruby_options("--disable=gems", "--parser=parse.y", "-e", "")` **once** in the parent before `__AFL_INIT()` so every forked worker inherits a warm VM with pre-resolved `VALUE`s and `ID`s.
- Stop CRuby's background timer thread (`rb_thread_stop_timer_thread()`) so it doesn't interfere with forkserver children.
- Snapshot and restore AFL++ / sanitizer signal handlers around `ruby_options()`, and override `Warning.warn` to a no-op so Ruby warnings don't pollute `stderr` or split crash signatures.
- Keep `InstructionSequence` compilation strictly on the slow path: besides being ~5–10× slower than parsing, CRuby's compiler has its own bugs (such as the `iseq_peephole_optimize` infinite loop in [Ruby #22533](https://bugs.ruby-lang.org/issues/22533)).
