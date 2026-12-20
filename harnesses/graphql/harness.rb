# frozen_string_literal: true

# Differential + Security Harness for `rmosolgo/graphql-ruby` + `graphql-c_parser` (`:ruby_afl`).
#
# Oracles:
#   1. C memory safety & UB under ASan/UBSan + `VM_CHECK_MODE=1` on
#      `graphql_c_parser_ext.so` (`lexer.c`, `parser.c`, `graphql_c_parser_ext.c`).
#   2. `GraphQL::CParser` vs pure-Ruby `GraphQL::Language::Parser` differential
#      (acceptance/rejection agreement + canonical `to_query_string` + `max_tokens`).
#   3. Validation, `max_depth`/`max_complexity` analysis, and execution against a
#      representative schema (recursive types, interfaces, unions, enums, inputs).
#   4. Unhandled exceptions outside `GraphQL::Error` escaping parse/validate/execute.

require "json"
require "graphql"
begin
  require "graphql/c_parser"
rescue LoadError
  # When built via ruby_afl as top-level `graphql_c_parser_ext.so`
  require "graphql_c_parser_ext"
  $LOADED_FEATURES << "graphql/graphql_c_parser_ext.so"
  require "graphql/c_parser"
end

module GraphqlFuzzOracle
  CHECK_DIFF = ENV.fetch("FUZZ_GRAPHQL_CHECK_DIFF", "1") != "0"
  CHECK_ACCEPT_DIFF = ENV.fetch("FUZZ_GRAPHQL_CHECK_ACCEPT_DIFF", "1") != "0"
  CHECK_EXEC_DIFF = ENV.fetch("FUZZ_GRAPHQL_CHECK_EXEC_DIFF", "1") != "0"
  ALLOC_ORACLE = ENV.fetch("FUZZ_GRAPHQL_ALLOC_ORACLE", "1") != "0"
  ALLOC_LIMIT = ENV.fetch("FUZZ_GRAPHQL_ALLOC_LIMIT", "0").to_i
  VARS_SEP = "\n---VARS---\n"
  MAX_TOKENS = 200

  class DifferentialError < StandardError; end
  class AllocBombError < StandardError; end

  class RoleEnum < GraphQL::Schema::Enum
    value "ADMIN"
    value "USER"
    value "GUEST"
  end

  class OneOfInput < GraphQL::Schema::InputObject
    one_of
    argument :by_id, GraphQL::Types::ID, required: false
    argument :by_name, String, required: false
    argument :by_num, Integer, required: false
  end

  class FilterInput < GraphQL::Schema::InputObject
    argument :q, String, required: false
    argument :role, RoleEnum, required: false
    argument :limit, Integer, required: false
    argument :tags, [String], required: false
    argument :nested, FilterInput, required: false
  end

  module NodeInterface
    include GraphQL::Schema::Interface

    field :id, GraphQL::Types::ID, null: false
    field :name, String, null: false
  end

  class UserType < GraphQL::Schema::Object
    implements NodeInterface

    field :id, GraphQL::Types::ID, null: false
    field :name, String, null: false
    field :role, RoleEnum, null: false
    field :friend, UserType, null: true, resolve_legacy_instance_method: true
    field :friends, [UserType], null: false, resolve_legacy_instance_method: true do
      argument :limit, Integer, required: false
    end
    field :bio, String, null: true, resolve_legacy_instance_method: true do
      argument :short, Boolean, required: false
    end

    def friend
      object
    end

    def friends(limit: 2)
      n = [[limit.to_i, 0].max, 3].min
      Array.new(n, object)
    end

    def bio(short: false)
      short ? "hi" : "hello from fuzz user"
    end
  end

  class PostType < GraphQL::Schema::Object
    implements NodeInterface

    field :id, GraphQL::Types::ID, null: false
    field :name, String, null: false
    field :title, String, null: false
    field :author, UserType, null: true
    field :score, Integer, null: false
    field :rating, Float, null: true
  end

  class SearchResultUnion < GraphQL::Schema::Union
    possible_types UserType, PostType

    def self.resolve_type(object, _context)
      object.respond_to?(:title) ? PostType : UserType
    end
  end

  UserRecord = Struct.new(:id, :name, :role, keyword_init: true)
  PostRecord = Struct.new(:id, :name, :title, :author, :score, :rating, keyword_init: true)
  SAMPLE_USER = UserRecord.new(id: "1", name: "Alice", role: "USER").freeze
  SAMPLE_POST = PostRecord.new(id: "2", name: "Post1", title: "Hello", author: SAMPLE_USER, score: 10, rating: 4.5).freeze

  class QueryType < GraphQL::Schema::Object
    field :ping, String, null: false, resolve_legacy_instance_method: true
    field :user, UserType, null: true, resolve_legacy_instance_method: true do
      argument :id, GraphQL::Types::ID, required: true
    end
    field :users, [UserType], null: false, resolve_legacy_instance_method: true do
      argument :filter, FilterInput, required: false
    end
    field :search, [SearchResultUnion], null: false, resolve_legacy_instance_method: true do
      argument :q, String, required: false
    end
    field :node, NodeInterface, null: true, resolve_legacy_instance_method: true do
      argument :id, GraphQL::Types::ID, required: true
    end
    field :echo, String, null: true, resolve_legacy_instance_method: true do
      argument :s, String, required: false
      argument :n, Integer, required: false
      argument :f, Float, required: false
      argument :b, Boolean, required: false
    end
    field :lookup, String, null: true, resolve_legacy_instance_method: true do
      argument :input, OneOfInput, required: false
      argument :big, GraphQL::Types::BigInt, required: false
      argument :meta, GraphQL::Types::JSON, required: false
      argument :at, GraphQL::Types::ISO8601DateTime, required: false
    end

    def ping
      "pong"
    end

    def user(id:)
      id == "1" ? SAMPLE_USER : nil
    end

    def users(filter: nil) # rubocop:disable Lint/UnusedMethodArgument
      [SAMPLE_USER]
    end

    def search(q: nil) # rubocop:disable Lint/UnusedMethodArgument
      [SAMPLE_USER, SAMPLE_POST]
    end

    def node(id:)
      id == "1" ? SAMPLE_USER : SAMPLE_POST
    end

    def echo(s: nil, n: nil, f: nil, b: nil)
      "#{s}:#{n}:#{f}:#{b}"
    end

    def lookup(input: nil, big: nil, meta: nil, at: nil)
      "#{input&.to_h}:#{big}:#{meta.class}:#{at}"
    end
  end

  class MutationType < GraphQL::Schema::Object
    field :update_name, UserType, null: true, resolve_legacy_instance_method: true do
      argument :id, GraphQL::Types::ID, required: true
      argument :name, String, required: true
    end

    def update_name(id:, name:) # rubocop:disable Lint/UnusedMethodArgument
      SAMPLE_USER
    end
  end

  class SubscriptionType < GraphQL::Schema::Object
    field :post_added, PostType, null: true, resolve_legacy_instance_method: true

    def post_added
      SAMPLE_POST
    end
  end

  class FuzzSchema < GraphQL::Schema
    use GraphQL::Execution::Next
    complexity_cost_calculation_mode :future
    allow_legacy_invalid_empty_selections_on_union false

    query QueryType
    mutation MutationType
    subscription SubscriptionType
    orphan_types UserType, PostType

    max_depth 6
    max_complexity 50
    validate_max_errors 10
    default_max_page_size 10

    def self.resolve_type(_type, object, _context)
      object.respond_to?(:title) ? PostType : UserType
    end
  end

  SAMPLE_VARS = {
    "id" => "1",
    "s" => "hi",
    "n" => 2,
    "f" => 1.5,
    "b" => true,
    "role" => "USER",
    "big" => 9_007_199_254_740_993,
    "meta" => { "k" => [1, true, nil] }.freeze,
    "at" => "2026-01-02T03:04:05Z",
    "one" => { "byId" => "1" }.freeze,
    "filter" => { "q" => "a", "limit" => 2, "tags" => ["x"] }.freeze
  }.freeze

  module_function

  def parse_one(parser_mod, src)
    doc = parser_mod.parse(src, max_tokens: MAX_TOKENS)
    [:ok, doc]
  rescue GraphQL::Error => e
    [:err, e.class]
  end

  def split_input(raw)
    if raw.include?(VARS_SEP)
      q_raw, v_raw = raw.split(VARS_SEP, 2)
      v_utf8 = v_raw.dup.force_encoding(Encoding::UTF_8)
      vars = if v_utf8.valid_encoding?
               begin
                 parsed = JSON.parse(v_utf8)
                 parsed.is_a?(Hash) ? parsed : SAMPLE_VARS
               rescue JSON::ParserError, EncodingError
                 SAMPLE_VARS
               end
             else
               SAMPLE_VARS
             end
      [q_raw.dup.force_encoding(Encoding::UTF_8), vars]
    else
      [raw.dup.force_encoding(Encoding::UTF_8), SAMPLE_VARS]
    end
  end

  def check_reject_num_names(src)
    return unless GraphQL.respond_to?(:reject_numbers_followed_by_names=)

    prev = GraphQL.reject_numbers_followed_by_names
    GraphQL.reject_numbers_followed_by_names = true
    GraphQL::CParser::Lexer.tokenize(src, max_tokens: MAX_TOKENS)
  rescue GraphQL::Error
    nil
  ensure
    GraphQL.reject_numbers_followed_by_names = prev unless prev.nil?
  end

  def exercise_ops(doc, ops, vars)
    op_name = ops.length > 1 ? ops.find(&:name)&.name : nil
    slice_name = op_name || ops.first.name

    if ops.any? { |d| d.operation_type == "subscription" }
      FuzzSchema.validate(doc)
      return
    end

    exec_opts = {
      document: doc,
      variables: vars,
      operation_name: op_name,
      max_depth: 6,
      max_complexity: 50,
      validate: true
    }
    res = FuzzSchema.execute(**exec_opts)
    query = res.query
    GraphQL::Language::DefinitionSlice.slice(doc, slice_name) if slice_name && query.valid?
    query.fingerprint
    GraphQL::Language::SanitizedPrinter.new(query).sanitized_query_string

    return unless CHECK_EXEC_DIFF

    next_opts = exec_opts.reject { |k, _| k == :max_depth || k == :max_complexity }
    next_res = FuzzSchema.multiplex_next([next_opts], max_complexity: 50)[0]
    h1 = res.to_h
    h2 = next_res.to_h
    if h1.key?("errors") != h2.key?("errors")
      raise DifferentialError, "Interpreter vs Execution::Next error presence mismatch"
    elsif !h1.key?("errors") && h1["data"] != h2["data"]
      raise DifferentialError, "Interpreter vs Execution::Next data mismatch"
    end
  rescue GraphQL::Error
    nil
  end

  def exercise_sdl(doc, src)
    return if doc.definitions.empty? || src.bytesize > 2048
    return if doc.definitions.any? { |d| d.is_a?(GraphQL::Language::Nodes::FragmentDefinition) }

    schema = GraphQL::Schema::BuildFromDefinition.from_document(
      GraphQL::Schema, doc, default_resolve: nil, using: {}, base_types: {}, relay: false
    )
    schema.to_definition
  rescue GraphQL::Error, ArgumentError, RuntimeError
    nil
  end

  def exercise(raw)
    src, vars = split_input(raw)

    c_res = parse_one(GraphQL::CParser, src)
    rb_res = parse_one(GraphQL::Language::Parser, src)
    check_reject_num_names(src)

    if CHECK_DIFF
      if CHECK_ACCEPT_DIFF && c_res[0] != rb_res[0]
        raise DifferentialError, "CParser vs Ruby Parser acceptance mismatch: c=#{c_res[0]} rb=#{rb_res[0]}"
      end

      if c_res[0] == :ok && rb_res[0] == :ok
        c_str = c_res[1].to_query_string
        rb_str = rb_res[1].to_query_string
        if c_str != rb_str
          raise DifferentialError, "CParser vs Ruby Parser AST print mismatch"
        end
      end
    end

    if c_res[0] == :ok
      doc = c_res[1]
      ops = doc.definitions.select { |d| d.is_a?(GraphQL::Language::Nodes::OperationDefinition) }
      if !ops.empty?
        exercise_ops(doc, ops, vars)
      else
        exercise_sdl(doc, src)
      end
    end

    nil
  end
end

module RubyAflHarness
  def self.warmup
    GraphqlFuzzOracle.exercise("query Q($id: ID!) { ping user(id: $id) { id name role } }")
  end

  def self.run(raw)
    return nil if raw.empty?

    if GraphqlFuzzOracle::ALLOC_ORACLE
      before = GC.stat(:total_allocated_objects)
      GraphqlFuzzOracle.exercise(raw)
      allocs = GC.stat(:total_allocated_objects) - before
      if allocs > 0
        len = raw.bytesize > 0 ? raw.bytesize : 1
        ratio = allocs / len
        bucket = allocs >> 6
        if defined?(AflFuzz)
          AflFuzz.ijon_max(0x6771_6c01, ratio) if ratio > 0
          AflFuzz.ijon_max(0x6771_6c02, bucket) if bucket > 0
        end
        if GraphqlFuzzOracle::ALLOC_LIMIT > 0 && allocs >= GraphqlFuzzOracle::ALLOC_LIMIT
          raise GraphqlFuzzOracle::AllocBombError,
                "GraphQL allocated #{allocs} objects on #{raw.bytesize}-byte input " \
                "(ratio=#{format('%.1f', allocs.to_f / len)}/B, limit=#{GraphqlFuzzOracle::ALLOC_LIMIT})"
        end
      end
      nil
    else
      GraphqlFuzzOracle.exercise(raw)
    end
  end
end
