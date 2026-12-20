# frozen_string_literal: true

# Structure-Aware Bytecode GraphQL Document Generator (`GraphqlGen`).
#
# Deterministically decodes compact AFL++ bytecode into valid & borderline
# GraphQL documents (operations, fragments, and SDL definitions) covering:
#   - query / mutation / subscription / shorthand `{ ... }`
#   - variables with default values & non-null / list types
#   - aliases, arguments, directives (`@include`, `@skip`, `@deprecated`, custom)
#   - named fragment spreads, inline fragments (`... on Type`, bare `... { }`),
#     cyclic/duplicate fragment definitions
#   - all value kinds: Int, Float (with exponents), String (with `\uXXXX`,
#     `\u{...}`, escapes), block strings `"""..."""`, Boolean, null, Enum,
#     List, InputObject, Variable
#   - SDL: type, interface, union, enum, input, scalar, directive, schema, extend
#
# Exposes `.generate(raw)` for `bytecode_bridge.rb` and
# `harnesses/graphql_gen/harness.rb`.

module GraphqlGen
  MAX_DEPTH = 4
  MAX_DEFS = 4
  MAX_OUT_BYTES = 3800

  FIELDS = %w[
    ping user users search node echo lookup id name role friend friends bio
    title author score rating updateName postAdded __typename __schema __type
  ].freeze
  ALIASES = %w[a b c a0 f1 x_y].freeze
  TYPES = %w[User Post Node Query Mutation SearchResult FilterInput OneOfInput RoleEnum String Int Float Boolean ID BigInt JSON ISO8601DateTime].freeze
  FRAGS = %w[F0 F1 F2 U].freeze
  VARS = %w[id s n f b role filter big meta at one].freeze
  ENUMS = %w[ADMIN USER GUEST A B].freeze
  INTS = %w[0 1 -1 2 42 2147483647 -2147483648 9999999999999999999].freeze
  FLOATS = %w[0.0 1.5 -3.14 1e10 1.5e-3 1E+308 1e309].freeze
  STRINGS = [
    "", "a", "hi", "hello\\nworld", "a\\tb\\\\c\\\"d",
    "\\u0041", "\\u{1F600}", "\\u{0}", "\\uD83D\\uDE00",
    "\\uD800", "\\u{110000}", "日本語"
  ].freeze
  ARG_NAMES = %w[id q s n f b role limit short tags filter nested name if reason x input big meta at byId byName byNum].freeze
  OP_NAMES = %w[Q M S Op0 Op1].freeze

  class VM
    def initialize(bytes)
      @bytes = bytes
      @len = bytes.bytesize
      @pos = 0
      @out = +""
    end

    def next_byte
      return 0 if @pos >= @len

      b = @bytes.getbyte(@pos)
      @pos += 1
      b
    end

    def pick(arr)
      arr[next_byte % arr.length]
    end

    def gen_value(depth = 0)
      case next_byte % 10
      when 0 then pick(INTS)
      when 1 then pick(FLOATS)
      when 2 then "\"#{pick(STRINGS)}\""
      when 3
        inner = pick(STRINGS).gsub("\\", "\\\\")
        "\"\"\"\n  #{inner}\n  \\\"\"\" inside\n\"\"\""
      when 4 then (next_byte & 1) == 1 ? "true" : "false"
      when 5 then "null"
      when 6 then pick(ENUMS)
      when 7 then "$#{pick(VARS)}"
      when 8
        return "[]" if depth >= 2

        n = next_byte % 4
        "[#{Array.new(n) { gen_value(depth + 1) }.join(', ')}]"
      else
        return "{}" if depth >= 2

        n = next_byte % 3
        pairs = Array.new(n) { "#{pick(ARG_NAMES)}: #{gen_value(depth + 1)}" }
        "{ #{pairs.join(', ')} }"
      end
    end

    def gen_directives
      n = next_byte % 3
      return "" if n == 0

      Array.new(n) do
        case next_byte % 3
        when 0 then " @include(if: #{(next_byte & 1) == 1 ? 'true' : '$b'})"
        when 1 then " @skip(if: #{(next_byte & 1) == 1 ? 'false' : '$b'})"
        else " @custom(x: #{gen_value(2)})"
        end
      end.join
    end

    def gen_args(depth)
      n = next_byte % 3
      return "" if n == 0

      pairs = Array.new(n) { "#{pick(ARG_NAMES)}: #{gen_value(depth)}" }
      "(#{pairs.join(', ')})"
    end

    def gen_selection_set(depth)
      return "" if depth >= MAX_DEPTH

      n = 1 + (next_byte % 4)
      items = Array.new(n) do
        case next_byte % 6
        when 0, 1, 2
          al = (next_byte % 4) == 0 ? "#{pick(ALIASES)}: " : ""
          fld = pick(FIELDS)
          args = gen_args(depth + 1)
          dirs = gen_directives
          sub = (next_byte % 3) == 0 && depth + 1 < MAX_DEPTH ? " #{gen_selection_set(depth + 1)}" : ""
          "#{al}#{fld}#{args}#{dirs}#{sub}"
        when 3
          "...#{pick(FRAGS)}#{gen_directives}"
        when 4
          "... on #{pick(TYPES)}#{gen_directives} #{gen_selection_set(depth + 1)}"
        else
          "...#{gen_directives} #{gen_selection_set(depth + 1)}"
        end
      end
      "{ #{items.join(' ')} }"
    end

    def gen_type_ref(depth = 0)
      base = pick(TYPES)
      base = "[#{gen_type_ref(depth + 1)}]" if (next_byte % 4) == 0 && depth < 2
      (next_byte & 1) == 1 ? "#{base}!" : base
    end

    def gen_var_defs
      n = next_byte % 4
      return "" if n == 0

      defs = Array.new(n) do
        v = "$#{pick(VARS)}: #{gen_type_ref}"
        v = "#{v} = #{gen_value(2)}" if (next_byte % 3) == 0
        v
      end
      "(#{defs.join(', ')})"
    end

    def gen_sdl
      desc = (next_byte % 3) == 0 ? "\"desc\" " : ""
      ext = (next_byte % 4) == 0 ? "extend " : ""
      case next_byte % 8
      when 0
        impl = case next_byte % 3
               when 0 then ""
               when 1 then " implements Node"
               else " implements Node & I0"
               end
        "#{desc}#{ext}type T#{next_byte % 3}#{impl}#{gen_directives} { a: #{gen_type_ref} b(x: Int = 1): String }"
      when 1
        "#{desc}#{ext}interface I#{next_byte % 3} { id: ID! }"
      when 2
        "#{desc}#{ext}union U#{next_byte % 3} = User | Post"
      when 3
        "#{desc}#{ext}enum E#{next_byte % 3} { A B C }"
      when 4
        one = (next_byte % 3) == 0 ? " @oneOf" : ""
        "#{desc}#{ext}input In#{next_byte % 3}#{one} { a: Int = 0 b: #{gen_type_ref} }"
      when 5
        "#{desc}#{ext}scalar S#{next_byte % 3}#{gen_directives}"
      when 6
        "#{desc}#{ext}schema#{gen_directives} { query: Query mutation: Mutation subscription: Subscription }"
      else
        rep = (next_byte & 1) == 1 ? "repeatable " : ""
        "#{desc}directive @d#{next_byte % 3}(x: Int = 1) #{rep}on FIELD | FRAGMENT_SPREAD | QUERY"
      end
    end

    def gen_def
      prefix = (next_byte % 5) == 0 ? "# comment\n" : ""
      body = case next_byte % 6
             when 0
               gen_selection_set(0)
             when 1, 2
               op = pick(%w[query query mutation subscription])
               name = (next_byte & 1) == 1 ? " #{pick(OP_NAMES)}" : ""
               "#{op}#{name}#{gen_var_defs}#{gen_directives} #{gen_selection_set(0)}"
             when 3, 4
               "fragment #{pick(FRAGS)} on #{pick(TYPES)}#{gen_directives} #{gen_selection_set(0)}"
             else
               gen_sdl
             end
      "#{prefix}#{body}"
    end

    def run
      n = 1 + (next_byte % MAX_DEFS)
      n.times do
        break if @out.bytesize >= MAX_OUT_BYTES

        @out << gen_def << "\n"
      end
      @out
    end
  end

  module_function

  def generate(raw)
    VM.new(raw.to_s.b).run
  end
end
