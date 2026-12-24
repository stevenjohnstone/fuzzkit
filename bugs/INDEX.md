# Public Fuzzing Finds (`bugs/INDEX.md`)

Index of publicly disclosed bugs found by fuzzing `ruby/prism`, CRuby (`parse.y`, `compile.c`, runtime/JIT), `mruby`, `tenderlove/zruby`, `ruby/psych`, and core/ecosystem Ruby gems (`uri`, `json`, `nokogiri`, `rubyzip`, `rack`, `ox`).

## Summary

| Target | Distinct Bugs | Closed / Fixed | Open | Tracker |
| --- | ---: | ---: | ---: | --- |
| **ruby/prism** (standalone + mega sub-issues) | **141** | 141 | 0 | [ruby/prism](https://github.com/ruby/prism/issues?q=is%3Aissue+author%3Astevenjohnstone) |
| **CRuby `parse.y`** | **16** | 16 | 0 | [bugs.ruby-lang.org](https://bugs.ruby-lang.org/issues?author_id=65750&set_filter=1&status_id=%2A) |
| **CRuby `compile.c` / `prism_compile.c`** | **13** | 13 | 0 | [bugs.ruby-lang.org](https://bugs.ruby-lang.org/issues?author_id=65750&set_filter=1&status_id=%2A) |
| **CRuby Runtime / JIT** | **6** | 1 | 5 | [bugs.ruby-lang.org](https://bugs.ruby-lang.org/issues?author_id=65750&set_filter=1&status_id=%2A) |
| **mruby/mruby** | **26** | 26 | 0 | [mruby/mruby](https://github.com/mruby/mruby/issues?q=is%3Aissue+author%3Astevenjohnstone) |
| **ruby/psych** | **20** | 2 | 18 | [ruby/psych](https://github.com/ruby/psych/issues?q=is%3Aissue+author%3Astevenjohnstone) |
| **ruby/uri** | **2** | 2 | 0 | [ruby/uri](https://github.com/ruby/uri/pulls) |
| **ruby/json** | **1** | 1 | 0 | [ruby/json](https://github.com/ruby/json/issues?q=is%3Aissue+author%3Astevenjohnstone) |
| **sparklemotion/nokogiri** | **5** | 0 | 5 | [sparklemotion/nokogiri](https://github.com/sparklemotion/nokogiri/issues?q=is%3Aissue+author%3Astevenjohnstone) |
| **rubyzip/rubyzip** | **8** | 0 | 8 | [rubyzip/rubyzip](https://github.com/rubyzip/rubyzip/issues?q=is%3Aissue+author%3Astevenjohnstone) |
| **rack/rack** | **1** | 0 | 1 | [rack/rack](https://github.com/rack/rack/issues?q=is%3Aissue+author%3Astevenjohnstone) |
| **ohler55/ox** | **1** | 1 | 0 | [ohler55/ox](https://github.com/ohler55/ox/issues?q=is%3Aissue+author%3Astevenjohnstone) |
| **tenderlove/zruby** | **18** | 6 | 12 | [tenderlove/zruby](https://github.com/tenderlove/zruby/issues?q=is%3Aissue+author%3Astevenjohnstone) |
| **Total Public** | **258** | **209** | **49** | |

> Note: excludes `ruby/prism` [#3730](https://github.com/ruby/prism/issues/3730) (*Fuzzer is broken*, build/tooling issue rather than a parser bug).

## 1. `ruby/prism`

### Mega-Issues & Sub-Issues (2026 Differential Fuzzing)

#### [ruby/prism#4526](https://github.com/ruby/prism/issues/4526) — Fuzzing finds (`CLOSED`, 2026-12-02, 9 items) — 7 fixed in Prism, `#6` pending [Ruby #22663](https://bugs.ruby-lang.org/issues/22663), `#9` fixed in CRuby [PR #20313](https://github.com/ruby/ruby/pull/20313)

| Item | State | Title |
| --- | --- | --- |
| 1 | `CLOSED` | Heredoc concatenated with string literal skips mixed-encoding check and produces corrupted bytes |
| 2 | `CLOSED` | Mixed string encodings inside interpolated concatenated string literal accepted at parse time, fails at runtime (`Encoding::CompatibilityError`) |
| 3 | `CLOSED` | `defined?(class B; yield; end)` and `defined?(module B; yield; end)` rejected with `Invalid yield` |
| 4 | `CLOSED` | `e case a; in d; else if d; else t m (){} do end end end` rejected (`unexpected 'do'`; regressed in `55d9f0e027`) |
| 5 | `CLOSED` | Newline after keyword parameter label inside `def` in `case ... in ... if` guard rejected (regressed in `d8d9908a14`) |
| 6 | `CLOSED` | Non-ASCII byte-escaped hash-pattern shorthand key (`{"\xcd":}`) rejected under `# coding: US-ASCII` |
| 7 | `CLOSED` | `# shareable_constant_value: literal` allows `and`/`or` after bare splat constant assignment (`X = *b and X`) |
| 8 | `CLOSED` | Heredoc followed on same line by multiline quoted hash label key fails to parse |
| 9 | `CLOSED` | `for j in (break if nil); end` rejected with `Invalid break` |

#### [ruby/prism#4516](https://github.com/ruby/prism/issues/4516) — Differential fuzzing finds (`CLOSED`, 2026-11-30, 11 items)

| Item | State | Title |
| --- | --- | --- |
| 1 | `CLOSED` | Named regexp capture in `p (/(?<a>)/)=~("a")` fails to bind local `a` |
| 2 | `CLOSED` | Escaped quoted hash-pattern shorthand key (`{"\d":}`) rejected as invalid local variable |
| 3 | `CLOSED` | Invalid UTF-8 quoted symbol spanning a pending heredoc accepted at parse time, fails at runtime (`EncodingError`) |
| 4 | `CLOSED` | `while module B b do end end; end` rejected (`do` inside `module` body mis-lexed as `while` `do`) |
| 5 | `CLOSED` | Outer command-call `cmdarg` state leaks into `while` endless `def` |
| 6 | `CLOSED` | `module A (b,)=()end` and `class A (b,)=()end` accepted without separator |
| 7 | `CLOSED` | False `cannot define singleton method for literals` rejections (`[*b]`, `begin 1; rescue; end`) |
| 8 | `CLOSED` | Quoted non-ASCII octal symbol rejected inside `US-ASCII` heredoc interpolation |
| 9 | `CLOSED` | Mixed UTF-8 escape + raw non-ASCII byte accepted in `Windows-31J` heredoc |
| 10 | `CLOSED` | Adjacent string literal concatenation accepts mixed `UTF-8` + `ASCII-8BIT` encodings |
| 11 | `CLOSED` | Regexp `\u{...}` spanning a newline with a pending heredoc rejected |

#### [ruby/prism#4481](https://github.com/ruby/prism/issues/4481) — More differential fuzzing bugs: 2 (`CLOSED`, 2026-11-26, 11 sub-issues) — all 11 sub-issues fixed by [PR #4510](https://github.com/ruby/prism/pull/4510)

| Sub-Issue | State | Title |
| --- | --- | --- |
| [#4482](https://github.com/ruby/prism/issues/4482) | `CLOSED` | `PRISM_ASSERT` abort in `parse_write` on `self=&->.self=self=` |
| [#4483](https://github.com/ruby/prism/issues/4483) | `CLOSED` | Encoding mismatch on `#\x03:"coding:Windows-31J\\` at EOF |
| [#4484](https://github.com/ruby/prism/issues/4484) | `CLOSED` | Heredoc followed by line continuation (`\\\n`) misparses RHS of `[]\|=` |
| [#4485](https://github.com/ruby/prism/issues/4485) | `CLOSED` | Named regexp capture in `CESU-8` creates a local variable in Prism but not in `parse.y` |
| [#4486](https://github.com/ruby/prism/issues/4486) | `CLOSED` | Literal `\u{\n}` inside string in `CP1257` encoding accepted by Prism |
| [#4487](https://github.com/ruby/prism/issues/4487) | `CLOSED` | `#coding:IBM850\na'\x8A':?\u3042 ` rejected by Prism as `invalid_symbol` |
| [#4488](https://github.com/ruby/prism/issues/4488) | `CLOSED` | `#coding:iso8859-1\nx=?\xa0^()` accepted by Prism |
| [#4489](https://github.com/ruby/prism/issues/4489) | `CLOSED` | `alias<<\`` at EOF accepted by Prism |
| [#4490](https://github.com/ruby/prism/issues/4490) | `CLOSED` | `def f(*)rescue*,();end` rejected by Prism |
| [#4491](https://github.com/ruby/prism/issues/4491) | `CLOSED` | Heredoc followed by line continuation (`\\\n`) in modifier `rescue` hides unterminated heredoc |
| [#4492](https://github.com/ruby/prism/issues/4492) | `CLOSED` | Wrong operator precedence on `4-C::F!do end&.()` |

#### [ruby/prism#4480](https://github.com/ruby/prism/issues/4480) — More differential fuzzing bugs (`CLOSED`, 2026-11-25, 17 sub-issues) — fixed by [PR #4510](https://github.com/ruby/prism/pull/4510) & [PR #4511](https://github.com/ruby/prism/pull/4511)

| Sub-Issue | State | Title |
| --- | --- | --- |
| [#4493](https://github.com/ruby/prism/issues/4493) | `CLOSED` | Unsigned length underflow in `pm_lambda_node_create` inside deeply nested unterminated heredocs |
| [#4494](https://github.com/ruby/prism/issues/4494) | `CLOSED` | Interpolated regexp parse-time validation & `/n` encoding option mismatch |
| [#4495](https://github.com/ruby/prism/issues/4495) | `CLOSED` | Encoding / shebang mismatch on `#!\n!#coding:ASCII-8BIT` |
| [#4496](https://github.com/ruby/prism/issues/4496) | `CLOSED` | Magic-comment discrepancy on `#\|:"coding:\` |
| [#4497](https://github.com/ruby/prism/issues/4497) | `CLOSED` | Invalid multibyte byte accepted after `\` in non-UTF-8 encodings (`CESU-8` `%w[\\\x8d]`, `Windows-31J` `'\\\xff'`) |
| [#4498](https://github.com/ruby/prism/issues/4498) | `CLOSED` | Missing `void value expression` error on `o(return r z do end.t)` |
| [#4499](https://github.com/ruby/prism/issues/4499) | `CLOSED` | Dangling quoted label `"":` accepted in pattern matching (`o=>1,"":`) |
| [#4500](https://github.com/ruby/prism/issues/4500) | `CLOSED` | Fluent dot rejected after `\r\r\n` (`r\r\r\n.O`) |
| [#4501](https://github.com/ruby/prism/issues/4501) | `CLOSED` | `C::F!do end.()` rejected |
| [#4502](https://github.com/ruby/prism/issues/4502) | `CLOSED` | `undef:f while:c` rejected |
| [#4503](https://github.com/ruby/prism/issues/4503) | `CLOSED` | `c class<<t;rescue o do end;end` rejected |
| [#4504](https://github.com/ruby/prism/issues/4504) | `CLOSED` | Nested `def` with forwarding `...` as default parameter value (`def o b=def f...\nend\nend`) rejected |
| [#4505](https://github.com/ruby/prism/issues/4505) | `CLOSED` | Heredoc followed by `%w[` across newline (`<<A+%w[\nA\n ]`) rejected |
| [#4506](https://github.com/ruby/prism/issues/4506) | `CLOSED` | Squiggly heredoc (`<<~`) silently strips `\r` and `\f` (`0x0c`) as indentation |
| [#4507](https://github.com/ruby/prism/issues/4507) | `CLOSED` | Squiggly heredoc (`<<~`) preserves leading spaces on whitespace-only lines |
| [#4508](https://github.com/ruby/prism/issues/4508) | `CLOSED` | Regexp `\u{...}` escape silently strips `\r` in `\r\n` |
| [#4509](https://github.com/ruby/prism/issues/4509) | `CLOSED` | `%s\r\\\r\r` silently preserves literal backslash in symbol literal |

#### [ruby/prism#4380](https://github.com/ruby/prism/issues/4380) — Differential fuzzer findings (`CLOSED`, 2026-11-17, 30 sub-issues)

| Sub-Issue | State | Title |
| --- | --- | --- |
| [#4383](https://github.com/ruby/prism/issues/4383) | `CLOSED` | `NUL` bytes inside magic comment values cause prefix false matches |
| [#4384](https://github.com/ruby/prism/issues/4384) | `CLOSED` | Invalid encoding magic comments with trailing punctuation fall back and accept prefixes |
| [#4385](https://github.com/ruby/prism/issues/4385) | `CLOSED` | Fallback `"coding"` magic comment scan matches mid-word and allows `=` |
| [#4386](https://github.com/ruby/prism/issues/4386) | `CLOSED` | `%I[...]` symbol arrays skip `invalid_symbol` encoding validation |
| [#4387](https://github.com/ruby/prism/issues/4387) | `CLOSED` | Single-quoted heredocs reject raw bytes accepted by `parse.y` |
| [#4388](https://github.com/ruby/prism/issues/4388) | `CLOSED` | Mixed-encoding errors report wrong offsets and 0-length Unicode spans |
| [#4389](https://github.com/ruby/prism/issues/4389) | `CLOSED` | Shebang without `"ruby"` breaks magic encoding comments |
| [#4390](https://github.com/ruby/prism/issues/4390) | `CLOSED` | `=begin` followed by `\x1a` (`^Z`) or `\x04` (`^D`) diverges from `parse.y` |
| [#4391](https://github.com/ruby/prism/issues/4391) | `CLOSED` | `Emacs-Mule` / `stateless-ISO-2022-JP` multibyte identifiers lex as calls instead of constants |
| [#4392](https://github.com/ruby/prism/issues/4392) | `CLOSED` | UTF-8 BOM prevents `=begin` and `__END__` recognition on line 1 |
| [#4393](https://github.com/ruby/prism/issues/4393) | `CLOSED` | Destructured parameters recurse without a nesting depth limit |
| [#4394](https://github.com/ruby/prism/issues/4394) | `CLOSED` | Signed `int32_t` overflow when formatting errors with extreme `line:` offsets |
| [#4396](https://github.com/ruby/prism/issues/4396) | `CLOSED` | Newline continuation splits leading `&&=` and `\|\|=` into logical op + `=` |
| [#4397](https://github.com/ruby/prism/issues/4397) | `CLOSED` | Dangling `#@` / `#$` in regexp LHS of `=~` binds capture locals |
| [#4398](https://github.com/ruby/prism/issues/4398) | `CLOSED` | Regexp multibyte and `US-ASCII` encoding validation gaps |
| [#4399](https://github.com/ruby/prism/issues/4399) | `CLOSED` | Unclosed regexp named capture groups emit zero syntax errors |
| [#4400](https://github.com/ruby/prism/issues/4400) | `CLOSED` | Unescaped leading `]` in regexp character classes is rejected |
| [#4401](https://github.com/ruby/prism/issues/4401) | `CLOSED` | Regexp `\M-x` validation ignores the escaped character byte |
| [#4402](https://github.com/ruby/prism/issues/4402) | `CLOSED` | Unrecognized backslash escapes in regexps split multibyte characters and skip `US-ASCII` checks |
| [#4403](https://github.com/ruby/prism/issues/4403) | `CLOSED` | Regexp comments, named captures, and conditionals skip non-ASCII tracking |
| [#4404](https://github.com/ruby/prism/issues/4404) | `CLOSED` | Regexp option groups silently ignore invalid option characters |
| [#4405](https://github.com/ruby/prism/issues/4405) | `CLOSED` | Invalid `\u{...}` inside `%r{...}` prematurely closes on `}` |
| [#4406](https://github.com/ruby/prism/issues/4406) | `CLOSED` | Regexp `\M-`, `\xNN`, or `\u` bypasses modifier and `US-ASCII` checks on literal bytes |
| [#4407](https://github.com/ruby/prism/issues/4407) | `CLOSED` | Regexp `/x` and `(?#...)` comments reject `\u{...}` escapes with >6 hex digits |
| [#4408](https://github.com/ruby/prism/issues/4408) | `CLOSED` | Regexp comments reject invalid inner `\C`/`\M`/`\x` escapes inside `\u{...}` |
| [#4417](https://github.com/ruby/prism/issues/4417) | `CLOSED` | Symbol arrays duplicate first element's start offset onto second element |
| [#4419](https://github.com/ruby/prism/issues/4419) | `CLOSED` | Colon-delimited `%s::` is misidentified as a hash label |
| [#4420](https://github.com/ruby/prism/issues/4420) | `CLOSED` | Uppercase shorthand hash labels allow trailing `?` or `!` |
| [#4421](https://github.com/ruby/prism/issues/4421) | `CLOSED` | Leading `\nand:` / `\nor:` forces logical keyword instead of label |
| [#4422](https://github.com/ruby/prism/issues/4422) | `CLOSED` | Nested beginless unary ranges (`.....2`) are rejected in argument lists |

### 2026 Standalone Issues (17)

| Issue | Date | State | Title |
| --- | --- | --- | --- |
| [#4518](https://github.com/ruby/prism/issues/4518) | 2026-11-30 | `CLOSED` | `pm_arena_block_t::data` is only 4-byte aligned on 32-bit targets, causing misaligned 8-byte AST node allocations (UBSan / SIGBUS) |
| [#4477](https://github.com/ruby/prism/issues/4477) | 2026-11-25 | `CLOSED` | Backtick heredoc parsed as a static literal when `frozen_string_literal: true` |
| [#4444](https://github.com/ruby/prism/issues/4444) | 2026-11-19 | `CLOSED` | Parsing with SWAR enabled (incorrectly) diverges from NEON |
| [#4375](https://github.com/ruby/prism/issues/4375) | 2026-11-13 | `CLOSED` | pm_encoding_char_width returns 1 at EOF (`n <= 0`) for single-byte encodings, causing out-of-bounds read and diagnostic location overflow on "$-" |
| [#4374](https://github.com/ruby/prism/issues/4374) | 2026-11-12 | `CLOSED` | Undefined behaviour (signed integer overflow) getting line and column of offset with line option set to INT32_MAX |
| [#4373](https://github.com/ruby/prism/issues/4373) | 2026-11-12 | `CLOSED` | Undefined behaviour (signed integer overflow) when indent mismatch with line option set to INT32_MAX. |
| [#4367](https://github.com/ruby/prism/issues/4367) | 2026-11-11 | `CLOSED` | Heredoc and outer-context recovery at recursion depth / stack budget limit causes location underflow |
| [#4365](https://github.com/ruby/prism/issues/4365) | 2026-11-10 | `CLOSED` | Unterminated =begin in heredoc interpolation causes trailing short-line read, lex mode leak, and location underflow |
| [#4364](https://github.com/ruby/prism/issues/4364) | 2026-11-10 | `CLOSED` | InterpolatedSymbolNode start location is overwritten on subsequent interpolations in `%I` symbol arrays |
| [#4362](https://github.com/ruby/prism/issues/4362) | 2026-11-10 | `CLOSED` | Unparsed heredocs during string and list interpolation error recovery strand PM_LEX_HEREDOC |
| [#4361](https://github.com/ruby/prism/issues/4361) | 2026-11-10 | `CLOSED` | Discarding PM_TOKEN_HEREDOC_START in hash pattern key recovery strands PM_LEX_HEREDOC on the lex mode stack |
| [#4359](https://github.com/ruby/prism/issues/4359) | 2026-11-10 | `CLOSED` | Stale parser->previous after parse_heredoc causes unsigned location length underflow on declaration line |
| [#4358](https://github.com/ruby/prism/issues/4358) | 2026-11-10 | `CLOSED` | Unconsumed lookahead token used for ErrorRecoveryNode causes unsigned location length underflow |
| [#4357](https://github.com/ruby/prism/issues/4357) | 2026-11-10 | `CLOSED` | Heredoc rewind inside unclosed interpolation causes unsigned location length underflow (~4 GB out-of-bounds read) |
| [#4347](https://github.com/ruby/prism/issues/4347) | 2026-11-09 | `CLOSED` | Line offset list monotonicity assertion is only checked on the resize slow path |
| [#4346](https://github.com/ruby/prism/issues/4346) | 2026-11-09 | `CLOSED` | Unflushed heredoc_end in newline-consuming escape sequences causes Θ(2^n) exponential time and memory blowup |
| [#4345](https://github.com/ruby/prism/issues/4345) | 2026-11-09 | `CLOSED` | Memory corruption after failed xrealloc_sized in pm_buffer_append_length |

### 2025 Standalone Issues (22)

| Issue | Date | State | Title |
| --- | --- | --- | --- |
| [#3807](https://github.com/ruby/prism/issues/3807) | 2025-12-13 | `CLOSED` | Assertion failure with fragment "yield &next" |
| [#3806](https://github.com/ruby/prism/issues/3806) | 2025-12-13 | `CLOSED` | Assertion failed: (location->start <= location->end), function pm_serialize_location, file serialize.c, line 36. |
| [#3805](https://github.com/ruby/prism/issues/3805) | 2025-12-13 | `CLOSED` | Assertion failure in pm_ptrdifft_to_u32 |
| [#3793](https://github.com/ruby/prism/issues/3793) | 2025-12-06 | `CLOSED` | Assertion failure (location->start <= location->end) in pm_serialize_location |
| [#3792](https://github.com/ruby/prism/issues/3792) | 2025-12-06 | `CLOSED` | Assertion failure in pm_serialize_location |
| [#3790](https://github.com/ruby/prism/issues/3790) | 2025-12-06 | `CLOSED` | Couple of out-of-bounds reads |
| [#3788](https://github.com/ruby/prism/issues/3788) | 2025-12-05 | `CLOSED` | Assertion failure in pm_ptrdifft_to_u32 |
| [#3786](https://github.com/ruby/prism/issues/3786) | 2025-12-05 | `CLOSED` | Undefined behaviour in pm_serialize_content |
| [#3784](https://github.com/ruby/prism/issues/3784) | 2025-12-05 | `CLOSED` | Various out-of-bounds reads in src/encoding.c |
| [#3783](https://github.com/ruby/prism/issues/3783) | 2025-12-05 | `CLOSED` | Use-after-free/assertion failure in flush_block_exits |
| [#3782](https://github.com/ruby/prism/issues/3782) | 2025-12-05 | `CLOSED` | Assertion failure in pm_newline_list_append |
| [#3756](https://github.com/ruby/prism/issues/3756) | 2025-11-25 | `CLOSED` | Out-of-bounds read in parser_lex_magic_comment |
| [#3755](https://github.com/ruby/prism/issues/3755) | 2025-11-25 | `CLOSED` | Out-of-bounds read after utf-8 BOM |
| [#3754](https://github.com/ruby/prism/issues/3754) | 2025-11-25 | `CLOSED` | Use-after-free (read) in pm_loop_modifier_block_exits |
| [#3753](https://github.com/ruby/prism/issues/3753) | 2025-11-25 | `CLOSED` | Assertion failed in pm_newline_list_append |
| [#3752](https://github.com/ruby/prism/issues/3752) | 2025-11-25 | `CLOSED` | Use after free/assertion in parse_blocklike_parameters |
| [#3751](https://github.com/ruby/prism/issues/3751) | 2025-11-25 | `CLOSED` | Assertion failure in pm_interpolated_string_node_append |
| [#3750](https://github.com/ruby/prism/issues/3750) | 2025-11-25 | `CLOSED` | Use after free/assertion in flush_block_exits |
| [#3749](https://github.com/ruby/prism/issues/3749) | 2025-11-25 | `CLOSED` | Segfault in pm_constant_pool_hash |
| [#3738](https://github.com/ruby/prism/issues/3738) | 2025-11-20 | `CLOSED` | pm_strnstr out-of-bounds reads |
| [#3736](https://github.com/ruby/prism/issues/3736) | 2025-11-20 | `CLOSED` | Memcpy with pointers to overlapping memory |
| [#3729](https://github.com/ruby/prism/issues/3729) | 2025-11-18 | `CLOSED` | Infinite loop/memory exhaustion parsing a rexexp named capture with a malformed unicode escape |

### 2023 Standalone Issues (YARP era) (24)

| Issue | Date | State | Title |
| --- | --- | --- | --- |
| [#1612](https://github.com/ruby/prism/issues/1612) | 2023-09-29 | `CLOSED` | Invalid memory comparisons |
| [#1130](https://github.com/ruby/prism/issues/1130) | 2023-07-05 | `CLOSED` | Memory leak |
| [#1114](https://github.com/ruby/prism/issues/1114) | 2023-07-03 | `CLOSED` | strncmp/strncasecmp reading beyond the source input |
| [#1113](https://github.com/ruby/prism/issues/1113) | 2023-07-03 | `CLOSED` | Memory leaks |
| [#1109](https://github.com/ruby/prism/issues/1109) | 2023-06-30 | `CLOSED` | Infinite loop with memory exhaustion |
| [#1096](https://github.com/ruby/prism/issues/1096) | 2023-06-29 | `CLOSED` | Stack overflow with short input |
| [#1094](https://github.com/ruby/prism/issues/1094) | 2023-06-29 | `CLOSED` | Use after free |
| [#1090](https://github.com/ruby/prism/issues/1090) | 2023-06-28 | `CLOSED` | char_is_ascii_printable incorrect for negative inputs (maybe for backslash) |
| [#1075](https://github.com/ruby/prism/issues/1075) | 2023-06-26 | `CLOSED` | Hang parsing malformed heredoc |
| [#1073](https://github.com/ruby/prism/issues/1073) | 2023-06-26 | `CLOSED` | memchr reads out of bounds |
| [#1071](https://github.com/ruby/prism/issues/1071) | 2023-06-26 | `CLOSED` | Memory leak parsing "a=>X(X())" |
| [#1057](https://github.com/ruby/prism/issues/1057) | 2023-06-23 | `CLOSED` | Buffer overflows in yp_snprintf |
| [#1056](https://github.com/ruby/prism/issues/1056) | 2023-06-23 | `CLOSED` | Infinite loop parsing regexp |
| [#1052](https://github.com/ruby/prism/issues/1052) | 2023-06-23 | `CLOSED` | Out of bounds reads when parsing regexp |
| [#1040](https://github.com/ruby/prism/issues/1040) | 2023-06-22 | `CLOSED` | Stack corruption parsing regexp |
| [#1033](https://github.com/ruby/prism/issues/1033) | 2023-06-21 | `CLOSED` | Assertions |
| [#1026](https://github.com/ruby/prism/issues/1026) | 2023-06-21 | `CLOSED` | Various node leaks |
| [#1025](https://github.com/ruby/prism/issues/1025) | 2023-06-21 | `CLOSED` | Memory leak: lex modes |
| [#1016](https://github.com/ruby/prism/issues/1016) | 2023-06-20 | `CLOSED` | Magic encoding comment false positive |
| [#1010](https://github.com/ruby/prism/issues/1010) | 2023-06-20 | `CLOSED` | Heap overflow unescaping a label |
| [#1009](https://github.com/ruby/prism/issues/1009) | 2023-06-20 | `CLOSED` | Use-after-free parsing program fragment |
| [#1008](https://github.com/ruby/prism/issues/1008) | 2023-06-20 | `CLOSED` | Segfault parsing program fragment |
| [#1007](https://github.com/ruby/prism/issues/1007) | 2023-06-20 | `CLOSED` | Double-free parsing program fragment |
| [#1006](https://github.com/ruby/prism/issues/1006) | 2023-06-20 | `CLOSED` | Infinite loop/memory exhaustion parsing program fragment '!"#' |

## 2. CRuby (`bugs.ruby-lang.org`)

### Runtime / JIT (6)

| Issue | Date | Status | Title |
| --- | --- | --- | --- |
| [#22765](https://bugs.ruby-lang.org/issues/22765) | 2026-12-13 | `Open` | `Ruby::Box`: `VM_ASSERT(RBASIC_CLASS(iclass) == klass)` failure in `rb_class_duplicate_classext` when `Kernel` has a refinement |
| [#22764](https://bugs.ruby-lang.org/issues/22764) | 2026-12-13 | `Open` | `Ruby::Box#eval`: Segmentation fault at `0x08` when `Object#respond_to?` returns `false` |
| [#22763](https://bugs.ruby-lang.org/issues/22763) | 2026-12-13 | `Open` | `Ruby::Box`: `Ruby::Box.clone.new` and `Class.new(Ruby::Box).new` leak loaded constants into the main box |
| [#22762](https://bugs.ruby-lang.org/issues/22762) | 2026-12-13 | `Open` | YJIT + `Ruby::Box`: `[BUG] try to mark T_NONE object` on `Module.new { begin; break; ensure; redo; end }` |
| [#22761](https://bugs.ruby-lang.org/issues/22761) | 2026-12-13 | `Open` | ZJIT: panic in codegen (`Option::unwrap()` on `None`) for `FixnumLShift` / `FixnumRShift` on `1<<(* =1)` / `1>>(* =1)` |
| [#22760](https://bugs.ruby-lang.org/issues/22760) | 2026-12-13 | `Closed` | ZJIT: Segmentation fault at 0x0 in `profile_invokesuper` when `super` is called outside a method |

### `compile.c` / `prism_compile.c` (Bytecode Compiler) (13)

| Issue | Date | Status | Title |
| --- | --- | --- | --- |
| [#22770](https://bugs.ruby-lang.org/issues/22770) | 2026-12-13 | `Closed` | `redo` inside `class` inside lambda default argument bypasses `rescue Exception` (uncaught `unexpected redo`) |
| [#22769](https://bugs.ruby-lang.org/issues/22769) | 2026-12-13 | `Closed` | `compile.c`: flip-flop + `case..in` triggers `argument stack underflow (-1)` and `SIGSEGV at 0x04` with `%r{...}o` |
| [#22768](https://bugs.ruby-lang.org/issues/22768) | 2026-12-13 | `Closed` | `prism_compile.c`: `binding.eval` leaks outer local across `module` boundary (OOB read / `SIGSEGV at 0xffffffffffffffe8`) |
| [#22767](https://bugs.ruby-lang.org/issues/22767) | 2026-12-13 | `Closed` | `prism_compile.c`: `defined?(!x.b = 1)` segfaults (`Segmentation fault at 0x0`) or VM stack consistency error |
| [#22766](https://bugs.ruby-lang.org/issues/22766) | 2026-12-13 | `Closed` | `compile.c`: `return ... rescue` inside expression corrupts VM stack (`Segmentation fault at 0x10`) |
| [#22658](https://bugs.ruby-lang.org/issues/22658) | 2026-11-30 | `Closed` | `iseq_set_sequence: adjust bug 0 < 1` compiling `case when f; while _ && break; end; end` |
| [#22647](https://bugs.ruby-lang.org/issues/22647) | 2026-11-26 | `Closed` | `argument stack underflow (-1)` Compiling `redo` Inside `for` Loop Target Index Expression |
| [#22646](https://bugs.ruby-lang.org/issues/22646) | 2026-11-26 | `Closed` | parse.y: `argument stack underflow (-1)` on Braceless Hash Under `# shareable_constant_value: experimental_copy` |
| [#22645](https://bugs.ruby-lang.org/issues/22645) | 2026-11-26 | `Closed` | Heap corruption (and potential hang) |
| [#22644](https://bugs.ruby-lang.org/issues/22644) | 2026-11-26 | `Closed` | `argument stack underflow (-1)` and `iseq_set_sequence: adjust bug` on `return` inside `begin ... ensure` |
| [#22643](https://bugs.ruby-lang.org/issues/22643) | 2026-11-26 | `Closed` | Null pointer dereference compiling with parse.y |
| [#22642](https://bugs.ruby-lang.org/issues/22642) | 2026-11-26 | `Closed` | Segmentation fault (stack use after return?) when compiling with parse.y |
| [#22637](https://bugs.ruby-lang.org/issues/22637) | 2026-11-25 | `Closed` | compilation segfault when using parse.y |

### `parse.y` (Legacy Parser) (16)

| Issue | Date | Status | Title |
| --- | --- | --- | --- |
| [#22706](https://bugs.ruby-lang.org/issues/22706) | 2026-12-02 | `Closed` | `parse.y`: `o[5, *[**{}]] = 8` spuriously rejected as `keyword arg given in index assignment` |
| [#22705](https://bugs.ruby-lang.org/issues/22705) | 2026-12-02 | `Closed` | `parse.y`: `regx_options` fails to clear `kcode` when `n` overrides an earlier encoding option (`/sn`) |
| [#22662](https://bugs.ruby-lang.org/issues/22662) | 2026-11-30 | `Closed` | `parse.y`: `retry` inside `begin ... rescue ... end` nested in `class << (...)` inside a `rescue` clause rejected |
| [#22661](https://bugs.ruby-lang.org/issues/22661) | 2026-11-30 | `Closed` | `parse.y`: reserved numbered parameters `_1`/`_9` accepted in nested lambda regexp named capture or destructured parameter |
| [#22660](https://bugs.ruby-lang.org/issues/22660) | 2026-11-30 | `Closed` | `parse.y`: `(redo) while (def f = 1)` rejected as `Invalid redo` |
| [#22659](https://bugs.ruby-lang.org/issues/22659) | 2026-11-30 | `Closed` | `parse.y`: numbered parameter `_2` allowed after `it` when a nested `do..end` intervenes |
| [#22603](https://bugs.ruby-lang.org/issues/22603) | 2026-11-18 | `Closed` | parse.y off-by-one (len < MAX_WORD_LENGTH) fails to skip __ENCODING__ in regexp named-capture local assignment |
| [#22602](https://bugs.ruby-lang.org/issues/22602) | 2026-11-18 | `Closed` | parse.y rejects `build 10 do end.transform () {}` |
| [#22601](https://bugs.ruby-lang.org/issues/22601) | 2026-11-18 | `Closed` | parse.y fails to skip a bare 3-byte UTF-8 BOM |
| [#22600](https://bugs.ruby-lang.org/issues/22600) | 2026-11-18 | `Closed` | parse.y corrupts line-1 heredoc delimiter/resume offset by 3 bytes after a UTF-8 BOM |
| [#22599](https://bugs.ruby-lang.org/issues/22599) | 2026-11-18 | `Closed` | parse.y rejects valid retry after a class / class << self definition inside rescue (`Invalid retry after ensure`) |
| [#22561](https://bugs.ruby-lang.org/issues/22561) | 2026-11-17 | `Closed` | parse.y rejects empty heredocs terminated by `\r\n` (`<<""\r\n\r\n`) |
| [#22560](https://bugs.ruby-lang.org/issues/22560) | 2026-11-17 | `Closed` | parse.y hits UNREACHABLE_RETURN(0) after compile_error in rb_parser_enc_cr_str_buf_cat |
| [#22559](https://bugs.ruby-lang.org/issues/22559) | 2026-11-17 | `Closed` | `parse.y` segfault on `.digit` error inside `alias`/`undef` |
| [#22558](https://bugs.ruby-lang.org/issues/22558) | 2026-11-17 | `Closed` | parse.y dereferences NULL in evstr2dstr when `%I`/`%W` word concatenation fails on mixed encodings |
| [#22557](https://bugs.ruby-lang.org/issues/22557) | 2026-11-17 | `Closed` | parse.y segmentation fault parsing malformed nested case |

## 3. `mruby/mruby` (26)

### Security Advisories (5)

| Advisory | Date | State | Title |
| --- | --- | --- | --- |
| [GHSA-g9fp-jq6h-wh72](https://github.com/mruby/mruby/security/advisories/GHSA-g9fp-jq6h-wh72) (1/4) | 2026-12-01 | `PUBLISHED` | Controlled-value heap-use-after-free WRITE & `ci` underflow via `cipop()` OOM on `CINFO_SKIP` (`src/vm.c`) |
| [GHSA-g9fp-jq6h-wh72](https://github.com/mruby/mruby/security/advisories/GHSA-g9fp-jq6h-wh72) (2/4) | 2026-12-01 | `PUBLISHED` | Zero-OOM method-cache use-after-free / stale `RProc *` dispatch via `BasicObject` `super` (`src/class.c`) |
| [GHSA-g9fp-jq6h-wh72](https://github.com/mruby/mruby/security/advisories/GHSA-g9fp-jq6h-wh72) (3/4) | 2026-12-01 | `PUBLISHED` | Zero-OOM `Regexp` / `MatchData` constant-reassignment type confusion → arbitrary `RData *` dereference (`mrbgems/mruby-regexp/src/regexp.c`) |
| [GHSA-g9fp-jq6h-wh72](https://github.com/mruby/mruby/security/advisories/GHSA-g9fp-jq6h-wh72) (4/4) | 2026-12-01 | `PUBLISHED` | Zero-OOM GC use-after-free of unrooted `self` in `mrb_funcall_with_block()` (`src/vm.c`) |
| [GHSA-99cp-mp6h-4f38](https://github.com/mruby/mruby/security/advisories/GHSA-99cp-mp6h-4f38) | 2026-11-29 | `PUBLISHED` | Type confusion / arbitrary `RArray *` dereference via `__ENCODING__` in void context (`mrbgems/mruby-compiler/src/codegen.c`) |

### Public Issues (21)

| Issue | Date | State | Title |
| --- | --- | --- | --- |
| [#7913](https://github.com/mruby/mruby/issues/7913) | 2026-12-03 | `CLOSED` | `mruby-io`: `IO.popen("-")` / `` `-` `` leaks pipe write FD and deadlocks (`mrbgems/mruby-io/src/io.c:486`) |
| [#7909](https://github.com/mruby/mruby/issues/7909) | 2026-12-01 | `CLOSED` | `heap-use-after-free` / double-free in `str_replace()` → `str_decref()` on OOM (`src/string.c`) |
| [#7908](https://github.com/mruby/mruby/issues/7908) | 2026-12-01 | `CLOSED` | NULL `mrb->c->ci` dereference (`SIGSEGV`) in `fiber_terminate()` on OOM (`src/vm.c`) |
| [#7907](https://github.com/mruby/mruby/issues/7907) | 2026-12-01 | `CLOSED` | Orphaned `CINFO_SKIP` frame → `siglongjmp(NULL)` `SIGSEGV` in `mrb_vm_exec` on OOM (`src/vm.c`) |
| [#7906](https://github.com/mruby/mruby/issues/7906) | 2026-12-01 | `CLOSED` | NULL `iv_tbl` dereference in `iv_put()` after OOM in `giv_tbl()` (`src/variable.c`) |
| [#7905](https://github.com/mruby/mruby/issues/7905) | 2026-12-01 | `CLOSED` | Non-`volatile` `int i` across `setjmp`/`longjmp` in `mrb_protect_atexit()` → infinite loop in `mrb_close()` (`src/error.c`) |
| [#7903](https://github.com/mruby/mruby/issues/7903) | 2026-12-01 | `CLOSED` | C heap memory leaks on `NoMemoryError` in `mruby-bigint` (`dc_scratch_init`, `ulshift`/`udiv`, `mpz_pow`, `mpz_mul_balance`, `mrb_bint_new_str`) |
| [#7902](https://github.com/mruby/mruby/issues/7902) | 2026-12-01 | `CLOSED` | Collection of Undefined Behavior (UBSan) Bugs in mruby 4.x (5 items: `sprintf` width overflow, `bigint` `-INT32_MIN`, `incremental_gc_step` overflow, `String.allocate` NULL `mem*`/offset, `dump.c`/`load.c` `memcpy(NULL, 0)`) |
| [#7901](https://github.com/mruby/mruby/issues/7901) | 2026-12-01 | `CLOSED` | 32-bit-only `SIGSEGV` in `mrb_unboxed_type()` on `true`/`false`/`undef` (`include/mruby/boxing_word.h`) |
| [#7900](https://github.com/mruby/mruby/issues/7900) | 2026-12-01 | `CLOSED` | `Hash#compact` leaves stale index buckets → leaks `MRB_TT_UNDEF` into Ruby → NULL-dereference `SIGSEGV` (`src/hash.c`) |
| [#7899](https://github.com/mruby/mruby/issues/7899) | 2026-12-01 | `CLOSED` | Signed `mrb_int` overflow → infinite loop in `Array#pack` (`str_len_ensure()` in `mrbgems/mruby-pack/src/pack.c`) |
| [#7898](https://github.com/mruby/mruby/issues/7898) | 2026-12-01 | `CLOSED` | Negative shift exponent UB in `Enumerable.__update_hash` (`src/enum.c`) |
| [#7897](https://github.com/mruby/mruby/issues/7897) | 2026-12-01 | `CLOSED` | Float-to-`int` overflow UB (`inf` → `int`) in `Rational(Float)` on `MRB_INT32` (`mrbgems/mruby-rational/src/rational.c`) |
| [#7896](https://github.com/mruby/mruby/issues/7896) | 2026-12-01 | `CLOSED` | `size_t` underflow → heap-buffer-overflow / OOB read in `mrb_bint_as_int64()` and `mrb_bint_as_uint64()` on zero-limb `RBigint` |
| [#7895](https://github.com/mruby/mruby/issues/7895) | 2026-12-01 | `CLOSED` | `int_bit_length()` type confusion (`Fixnum` passed to `mrb_bint_to_s()` → `SIGSEGV`) via unnormalized `RBigint` |
| [#7889](https://github.com/mruby/mruby/issues/7889) | 2026-11-29 | `CLOSED` | `O(|year|)` CPU DoS / hang and 32-bit `time_t` signed overflow in `Time.utc` (`mrbgems/mruby-time/src/time.c` `my_timgm`) |
| [#7888](https://github.com/mruby/mruby/issues/7888) | 2026-11-29 | `CLOSED` | `[] * N` hangs in O(N) zero-length copy loop (`src/array.c` `mrb_ary_times`) |

## 4. `ruby/psych` (20)

Reported privately to `security@ruby-lang.org` on `2026-12-11` and fixed publicly on `ruby/psych` `master` on `2026-12-12`:

| PR / Commit | Date | State | Title |
| --- | --- | --- | --- |
| [PR #853](https://github.com/ruby/psych/pull/853) (`c4b1603a`) | 2026-12-12 | `MERGED` | `to_ruby.rb`: treat only untagged or `!!merge` plain `<<` as a merge key (fixes `!!binary PDw=` merge-key bypass with `aliases: false`; `Reported-by`) |
| [GHSA-jq8v-72r3-49jr](https://github.com/ruby/psych/security/advisories/GHSA-jq8v-72r3-49jr) / [PR #823](https://github.com/ruby/psych/pull/823) (`d5db4c64`) | 2026-12-12 | `PUBLISHED` | `ext/psych/psych_emitter.c`: check return value of `yaml_*_event_initialize()` (fixes uninitialized stack `yaml_event_t` passed to `libyaml` → GVL hang, ASan UAF, `SIGSEGV`; fixed in `psych 5.5.4`) |

#### [ruby/psych#860](https://github.com/ruby/psych/issues/860) — Unhandled non-`Psych::Exception` errors in `Psych.safe_load` / `Psych.dump` (`OPEN`, 2026-12-18, 10 bugs / 14 cases; verified on `psych 5.5.5`)

| Item | State | Title |
| --- | --- | --- |
| 1 | `OPEN` | `!ruby/regexp x` raises `NoMethodError: undefined method '[]' for nil` (`to_ruby.rb:110`) |
| 2 | `OPEN` | Empty class name in `!seq:`, `!ruby/array:`, `!ruby/hash-with-ivars:`, `!ruby/hash:`, `!map:` raises `NoMethodError: undefined method 'allocate' for nil` (`to_ruby.rb:171,291,326,342`) |
| 3 | `OPEN` | Non-scalar key in `!ruby/hash-with-ivars` raises `NoMethodError: undefined method 'value'` (`to_ruby.rb:329`) |
| 4 | `OPEN` | Empty `ivars` in `!ruby/hash-with-ivars` raises `NoMethodError: undefined method 'empty?' for nil` (`to_ruby.rb:333`) |
| 5 | `OPEN` | Empty `members` in `!ruby/data-with-ivars` raises `NoMethodError: undefined method 'each_slice' for nil` (`to_ruby.rb:403`) |
| 6 | `OPEN` | Non-`String` key in `!ruby/data` alias raises `NoMethodError: undefined method 'to_sym' for nil` (`class_loader.rb:35`) |
| 7 | `OPEN` | `Psych.dump` on binary `Symbol` from `!binary` + `symbolize_names: true` raises `RuntimeError: failed to initialize scalar event` (`emitter.rb:32`) |
| 8 | `OPEN` | `!ruby/object:Time {}` (with `permitted_classes: [Time]`) returns uninitialized `Time` (`TypeError: uninitialized Time` on `#inspect`) |
| 9 | `OPEN` | `!ruby/data-with-ivars` with `members: [!]` raises `NoMethodError: undefined method 'visit_NilClass'` (`visitor.rb:30`) |
| 10 | `OPEN` | Self-merge with self-referential key (`aliases: true`) raises `RuntimeError: can't add a new key into hash during iteration` (`to_ruby.rb:462`) |

#### [ruby/psych#861](https://github.com/ruby/psych/issues/861) — Bugs in `--enable-libfyaml` backend & IO double-BOM differential (`OPEN`, 2026-12-18, 8 bugs / 9 cases; verified on `psych 5.5.5` + `libfyaml 1.0.0-rc2` `b39cd5a`)

| Item | State | Title |
| --- | --- | --- |
| 1 | `OPEN` | `Psych.dump({a: [nil]})` emits trailing space (`"- \n"`) that `libfyaml`'s own parser rejects with `Psych::SyntaxError` (`psych_emitter_fy.c` / `psych_parser_fy.c`) |
| 2 | `OPEN` | `Psych.parse_stream(" {!7}\n").to_yaml` raises `RuntimeError: libfyaml: could not create event` (`psych_emitter_fy.c`) |
| 3 | `OPEN` | `Psych.parse_stream` NUL-bearing tag/anchor `.to_yaml` calls `StringValueCStr` → `ArgumentError: string contains null byte` (`psych_emitter_fy.c`) |
| 4 | `OPEN` | Lone UTF-16 surrogate (`"\udcaf"`) accepted into invalid `Encoding::UTF_8` `String` (instead of `Psych::SyntaxError`), crashing `Psych.dump` with `ArgumentError` |
| 5 | `OPEN` | Double UTF-8 BOM (`\xEF\xBB\xBF\xEF\xBB\xBF`) `String`/`StringIO` vs `File`/`IO.pipe` differential (`libfyaml` strips both on `String`/`StringIO` vs one on `File`/`IO.pipe`; `libyaml` also differs on `IO.pipe`) |
| 6 | `OPEN` | `Psych.dump(:"\x01")` omits `!` tag, reloading as `String` `":\x01"` instead of `Symbol` |
| 7 | `OPEN` | YAML 1.1 emitter/parser mismatch under `header: true` on `U+2028`/`U+2029` (2 cases: truncates `"a\u2028J"` → `"a"`, turns `:"\u2029x"` → `{nil => nil}`) |
| 8 | `OPEN` | Odd-byte UTF-16BE `String`/`StringIO` (`[nil]`) vs `IO.pipe` (`Psych::SyntaxError`) differential (`libyaml` rejects both) |

## 5. `ruby/uri` (2)

Reported privately to `security@ruby-lang.org` on `2026-12-13` and opened as public fix PRs on `2026-12-14`:

| PR / Commit | Date | State | Title |
| --- | --- | --- | --- |
| [PR #287](https://github.com/ruby/uri/pull/287) (`374d3b0`) | 2026-12-14 | `MERGED` | Keep the empty authority when the path starts with `"//"` (fixes `URI.parse("////host/path").to_s` dropping leading `"//"` → SSRF / Open Redirect; `Reported-by`) |
| [PR #288](https://github.com/ruby/uri/pull/288) (`7c9403a`) | 2026-12-14 | `MERGED` | Fix `path-absolute` in RFC 3986 relative reference regexp (fixes `//a@b@host/...` invalid-authority fallback parsed with `host == nil`, `relative? == true`; `Reported-by`) |

## 6. `ruby/json` (1)

| Issue | Date | State | Title |
| --- | --- | --- | --- |
| [#1175](https://github.com/ruby/json/issues/1175) / [PR #1178](https://github.com/ruby/json/pull/1178) | 2026-12-15 | `CLOSED` | `JSON.parse("1.00e-9223372036854775807")` gives `Infinity` (`ext/json/ext/parser/parser.c:1531,1554` & `Parser.java:645` signed `int64_t` overflow UB) |

## 7. `sparklemotion/nokogiri` (5)

| Issue | Date | State | Title |
| --- | --- | --- | --- |
| [#3815](https://github.com/sparklemotion/nokogiri/issues/3815) | 2026-12-15 | `OPEN` | `Node#replace` on a `Nokogiri::XML::Attr` causes a heap double-free on CRuby (`ext/nokogiri/xml_node.c:1082`, `xml_document.c:9`) |
| [#3816](https://github.com/sparklemotion/nokogiri/issues/3816) (1/2) | 2026-12-15 | `OPEN` | Predefined `XML::EntityReference#content=` NULL-pointer dereference `SIGSEGV` (`set_native_content` → `noko_xml_document_pin_node`, `xml_node.c:1565-1580`, `xml_document.c:777-785`) |
| [#3816](https://github.com/sparklemotion/nokogiri/issues/3816) (2/2) | 2026-12-15 | `OPEN` | Predefined `XML::EntityReference#add_child` + `previous_sibling` NULL `xmlDoc` dereference `SIGSEGV` (`noko_xml_node_wrap`, `xml_node.c:2408`) |
| [#3817](https://github.com/sparklemotion/nokogiri/issues/3817) (1/2) | 2026-12-15 | `OPEN` | `reparent_node_with` mutates DOM into a live C cycle before raising `cycle detected` → uninterruptible 100% CPU infinite loop (`xml_node.c:392-407`) |
| [#3817](https://github.com/sparklemotion/nokogiri/issues/3817) (2/2) | 2026-12-15 | `OPEN` | Cross-document `reparent_node_with` leaves stale `_private` wrapper → infinite loop / OOM in `Node#ancestors` (`xml_node.c:306-339,401-402`) |

## 8. `rubyzip/rubyzip` (8)

#### [rubyzip/rubyzip#703](https://github.com/rubyzip/rubyzip/issues/703) — Unhandled non-`Zip::Error` exceptions on malformed/truncated ZIPs (`OPEN`, 2026-12-18, 8 bugs / 12 crash sites; verified on `3.7.1` & `master` `3.8.0`)

| Item | State | Title |
| --- | --- | --- |
| 1 | `OPEN` | `Zip::Entry#extract` / `Zip::File#extract_all` raises unhandled `ArgumentError: string contains null byte` on `"\x00"` in entry name (`lib/zip/entry.rb:337`) |
| 2 | `OPEN` | `Zip::InputStream#sysread` raises unhandled `NoMethodError: undefined method 'force_encoding' for nil` on truncated stored entry at EOF (`lib/zip/input_stream.rb:112`) |
| 3 | `OPEN` | `Zip::AESDecrypter#reset!` raises unhandled `NoMethodError: undefined method '[]' for nil` on truncated AES header (`lib/zip/crypto/aes_encryption.rb:195`) |
| 4 | `OPEN` | `Zip::ExtraField#extra_field_type_exist` raises unhandled `NoMethodError: undefined method '+' for nil` (`lib/zip/extra_field.rb:16`) |
| 5 | `OPEN` | `Zip::Entry#read_local_entry` & `#read_c_dir_entry` raise unhandled `NoMethodError: undefined method 'tr!' for nil` on truncated filename (`lib/zip/entry.rb:413,554`) |
| 6 | `OPEN` | `Zip::ExtraField::{OldUnix,IUnix,UniversalTime}#pack_for_local` / `#pack_for_c_dir` raise unhandled `TypeError: no implicit conversion of nil into Integer` (`old_unix.rb:60`, `unix.rb:34`, `universal_time.rb:66`) |
| 7 | `OPEN` | `Zip::InputStream#get_next_entry` & `Zip::CentralDirectory#read_central_directory_entries` raise unhandled `RangeError: bignum too big to convert into 'long'` in `StringIO#seek` (`input_stream.rb:78`, `central_directory.rb:218`) |
| 8 | `OPEN` | `Zip::TraditionalDecrypter#decrypt` / `#reset!` raises unhandled `NoMethodError` on truncated ZipCrypto header (`lib/zip/crypto/traditional_encryption.rb:133` / `:86`) |

## 9. `rack/rack` (1)

| Issue | Date | State | Title |
| --- | --- | --- | --- |
| [#2606](https://github.com/rack/rack/issues/2606) | 2026-12-18 | `OPEN` | `Rack::MediaType.params` raises unhandled `NoMethodError: undefined method 'each_with_object' for nil` on delimiter-only `Content-Type` (`";"` / `","`, `lib/rack/media_type.rb:37`; verified on `3.2.9` & `main` `9ea4721`, not covered by PR `#2508`) |

## 10. `ohler55/ox` (1)

| Issue | Date | State | Title |
| --- | --- | --- | --- |
| [#566](https://github.com/ohler55/ox/issues/566) | 2026-12-18 | `CLOSED` | Processing instruction parser skips `'?>'` inside quotes (`mode: :generic`, `:hash`, and `Ox.sax_parse`; diverges from XML 1.0 §2.6 and `libxml2`/`libexpat`/`REXML`) |

## 11. `tenderlove/zruby` (18)

| Issue | Date | State | Count | Title |
| --- | --- | --- | ---: | --- |
| [#284](https://github.com/tenderlove/zruby/issues/284) | 2026-12-20 | `CLOSED` | 1 | `Value.isBoolean()` uses `\|\|` instead of `or` (`src/value.zig:238`; fixed in [PR #291](https://github.com/tenderlove/zruby/pull/291)) |
| [#285](https://github.com/tenderlove/zruby/issues/285) | 2026-12-20 | `CLOSED` | 2 | GC panics: moving-GC stale-pointer assert on `%I[#{?\u3042}]` (`interpreter.zig:4691`) & write-barrier bypass on `Array#sort` + `GC.start` (`gc/dummy.zig:698`; fixed in [PR #292](https://github.com/tenderlove/zruby/pull/292)) |
| [#286](https://github.com/tenderlove/zruby/issues/286) | 2026-12-20 | `CLOSED` | 3 | Stdlib safety panics: `JSON.generate` heap OOB read / `Utf8ExpectedContinuation` on truncated UTF-8 (`json.zig:306,349`) & `Zlib::Deflate.deflate` Bignum/Fixnum level overflow (`zlib.zig:477,498`; fixed in [PR #293](https://github.com/tenderlove/zruby/pull/293)) |
| [#287](https://github.com/tenderlove/zruby/issues/287) | 2026-12-20 | `OPEN` | 6 | Frontend compiler/SSA/verifier panics (`basic_block.zig:240` `while false do redo end`, `scope.zig:299`, `basic_block.zig:364`, `compiler.zig:1503`, `verify.zig:176-179` cyclic-phi `SIGSEGV`, `scope.zig:1264` `SafetyLock`) |
| [#288](https://github.com/tenderlove/zruby/issues/288) | 2026-12-20 | `OPEN` | 3 | `classOf` `unreachable` panics on `binding` + `eval` (`runtime.zig:1033`), `Ractor.make_shareable` (`value.zig:322`), and `refine` + `.dup` (`runtime.zig:1030`) |
| [#289](https://github.com/tenderlove/zruby/issues/289) | 2026-12-20 | `OPEN` | 3 | VM runtime panics: `pushHandle` overflow (`interpreter.zig:243`), `expandSplat` integer overflow (`handle.zig:107`), and `Ractor.new` + `return` (`value.zig:86`) |

