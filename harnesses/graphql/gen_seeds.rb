# frozen_string_literal: true

# Seed generator for raw GraphQL fuzzing (`harnesses/graphql`).

require "fileutils"

out_dir = ARGV[0] || "corpus-graphql-raw"
FileUtils.mkdir_p(out_dir)

seeds = [
  "{ ping }",
  "query Q($id: ID!) { user(id: $id) { id name role } }",
  "query ($f: FilterInput = { q: \"hi\", limit: 2 }) { users(filter: $f) { ...U } } fragment U on User { id name }",
  "{ search(q: \"a\") { ... on User { name } ... on Post { title author { name } } } }",
  "{ a: ping b: echo(s: \"hello\", n: 42, f: 3.14, b: true) }",
  "mutation M($id: ID!, $s: String!) { updateName(id: $id, name: $s) { id name } }",
  "subscription { postAdded { id title } }",
  "{ echo(s: \"\"\"\n  block string\n  \"\"\"\" escaped\n\"\"\") }",
  "{ echo(s: \"\\u0041\\u{1F600}\\n\\t\\\\\") }",
  "{ ping @include(if: true) echo(s: \"x\") @skip(if: false) }",
  "{ __schema { types { name kind } } }",
  "{ __typename node(id: \"1\") { __typename ... on Node { id name } } }",
  "type Foo implements Bar @deprecated(reason: \"old\") { id: ID! items(n: Int = 1): [String!]! }",
  "input In { a: Int b: [String] } enum E { A B } union U = Foo | Bar scalar Custom",
  "extend type Query { extra: String } directive @d(x: Int) on FIELD | FRAGMENT_SPREAD",
  "# comment\n{ ping # trailing\n}",
  "schema { query: Q } type Q { ping: String }",
  "interface A { id: ID! } interface B { name: String! } type C implements A & B { id: ID! name: String! }",
  "query Q($one: OneOfInput, $big: BigInt, $meta: JSON, $at: ISO8601DateTime) { lookup(input: $one, big: $big, meta: $meta, at: $at) }",
  "query Q($one: OneOfInput) { lookup(input: $one) }\n---VARS---\n{\"one\":{\"byName\":\"Alice\"}}",
  "query Q($big: BigInt, $at: ISO8601DateTime) { lookup(big: $big, at: $at) }\n---VARS---\n{\"big\":\"99999999999999999999\",\"at\":\"2026-01-01T00:00:00Z\"}",
  "query A { ping } query B { user(id: \"1\") { name } }",
  "{ echo(n: 123abc) }"
]

seeds.each_with_index do |raw, i|
  File.binwrite(File.join(out_dir, format("seed_%02d.graphql", i)), raw)
end

puts "Generated #{seeds.size} raw GraphQL seeds in #{out_dir}"
