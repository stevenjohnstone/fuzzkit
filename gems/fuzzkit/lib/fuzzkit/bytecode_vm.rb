# frozen_string_literal: true

require_relative "data_provider"

module FuzzKit
  # Declarative bytecode-VM base class for structure-aware fuzzing.
  #
  # Subclasses declare opcodes with `op :name { |reader, state| ... }`, optional
  # `max_ops` / `initial_state` / `finalize` hooks, and automatically get:
  #   - `MyGen.generate(raw)` -> synthesized artifact
  #   - `MyGen.encode { op_name(arg1, ...); ... }` -> valid bytecode seed
  #   - `MyGen.disassemble(raw)` / `MyGen.format(raw)` -> human-readable triage view
  class BytecodeVM
    OpDef = Struct.new(:name, :index, :block, keyword_init: true)

    class Encoder < ::BasicObject
      def initialize(vm_class)
        @vm_class = vm_class
        @bytes = +"".b
      end

      def to_bytes
        @bytes
      end

      def u8(val)
        @bytes << [val.to_i & 0xff].pack("C")
      end

      def u16(val)
        @bytes << [val.to_i & 0xffff].pack("n")
      end

      def bytes(str)
        b = str.to_s.b
        u8(b.bytesize)
        @bytes << b
      end

      def emit(op_name, *args)
        op_def = @vm_class.op_table[op_name.to_sym]
        ::Kernel.raise ::ArgumentError, "Unknown opcode #{op_name.inspect} for #{@vm_class}" unless op_def

        u8(op_def.index)
        args.each do |a|
          case a
          when ::Integer then u8(a)
          when ::String  then bytes(a)
          when true      then u8(1)
          when false     then u8(0)
          else                bytes(a.to_s)
          end
        end
      end

      def method_missing(name, *args, &block)
        if @vm_class.op_table.key?(name)
          emit(name, *args)
        else
          super
        end
      end

      def respond_to_missing?(name, include_private = false)
        @vm_class.op_table.key?(name) || super
      end
    end

    class << self
      def ops
        @ops ||= []
      end

      def op_table
        @op_table ||= {}
      end

      def max_ops(val = nil)
        @max_ops = Integer(val) unless val.nil?
        @max_ops || 64
      end

      def op(name, &block)
        sym = name.to_sym
        idx = ops.size
        defn = OpDef.new(name: sym, index: idx, block: block)
        ops << defn
        op_table[sym] = defn
        defn
      end

      def initial_state(&block)
        @initial_state_block = block if block
        @initial_state_block
      end

      def finalize(&block)
        @finalize_block = block if block
        @finalize_block
      end

      def generate(raw)
        return "" if ops.empty?

        reader = DataProvider.new(raw)
        state = @initial_state_block ? @initial_state_block.call : +""
        limit = max_ops
        step = 0
        while reader.remaining? && step < limit
          op_def = ops[reader.u8 % ops.size]
          op_def.block.call(reader, state)
          step += 1
        end
        @finalize_block ? @finalize_block.call(state) : state
      end

      def encode(&block)
        enc = Encoder.new(self)
        enc.instance_eval(&block) if block
        enc.to_bytes
      end

      def disassemble(raw)
        return "" if ops.empty?

        reader = DataProvider.new(raw)
        lines = []
        step = 0
        limit = max_ops
        while reader.remaining? && step < limit
          b = reader.u8
          op_def = ops[b % ops.size]
          lines << Kernel.format("%02d: %s (0x%02x)", step, op_def.name, b)
          step += 1
        end
        lines.join("\n")
      end

      def format(raw)
        out = generate(raw)
        out.is_a?(String) && !out.empty? ? out : disassemble(raw)
      end
    end
  end
end
