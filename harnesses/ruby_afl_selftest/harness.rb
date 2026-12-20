# frozen_string_literal: true

# ToughFuzzer-style self-test obstacle course for `:ruby_afl`.
#
# Validates each guidance layer independently:
#   Mode 0 (`edge_ladder`):    8-byte nested `if` ladder -> requires LTO `AflFuzz.e(id)` edge coverage.
#   Mode 1 (`redqueen_str`):   opaque `s == "R3DQU33N"` -> requires `--cmp` CmpLog/RedQueen (`__cmplog_rtn_hook_n`).
#   Mode 2 (`redqueen_int`):   opaque 64-bit integer `n == 0x1337C0DE4242F00D` -> requires `--cmp` (`__cmplog_ins_hook8`).
#   Mode 3 (`ijon_maze`):      2D ASCII maze with `# afl:ijon_set(y * W + x)` -> requires IJON state tracking.
#   Mode 4 (`zlib_bridge`):    `Zlib::Inflate.inflate(payload) == "ZLIB_OK!"` -> requires C `ext/zlib` + Ruby feedback.
#
# Set FUZZ_SELFTEST_ONLY=<0..4> to isolate a single obstacle during verification.

require "zlib"

module RubyAflHarness
  # 11x7 ASCII maze: S = start (1,1), G = goal (9,5), # = wall, . = open
  MAZE = [
    "###########",
    "#S..#.....#",
    "###.#.###.#",
    "#...#.#...#",
    "#.###.#.###",
    "#.....#..G#",
    "###########"
  ].freeze
  MAZE_W = 11
  MAZE_H = 7

  def self.solve_edge_ladder(b)
    return nil if b.bytesize < 8

    if b.getbyte(0) == 0x46
      if b.getbyte(1) == 0x55
        if b.getbyte(2) == 0x5a
          if b.getbyte(3) == 0x5a
            if b.getbyte(4) == 0x5f
              if b.getbyte(5) == 0x45
                if b.getbyte(6) == 0x44
                  if b.getbyte(7) == 0x47
                    return "solved:edge_ladder"
                  end
                end
              end
            end
          end
        end
      end
    end
    nil
  end

  def self.solve_redqueen_str(b)
    return nil if b.bytesize < 8

    s = b.byteslice(0, 8)
    if s == "R3DQU33N"
      return "solved:redqueen_str"
    end
    nil
  end

  def self.solve_redqueen_int(b)
    return nil if b.bytesize < 8

    # Signed 62-bit Fixnum on 64-bit CRuby (fits in Fixnum without Bignum allocation)
    n = b.byteslice(0, 8).unpack1("Q<") & 0x3fffffffffffffff
    if n == 0x1337c0de4242f00d
      return "solved:redqueen_int"
    end
    nil
  end

  def self.solve_ijon_maze(b)
    x = 1
    y = 1
    steps = 0
    b.each_byte do |ch|
      nx = x
      ny = y
      case ch
      when 0x55 then ny -= 1 # 'U'
      when 0x44 then ny += 1 # 'D'
      when 0x4c then nx -= 1 # 'L'
      when 0x52 then nx += 1 # 'R'
      else
        next
      end
      break if nx < 0 || ny < 0 || nx >= MAZE_W || ny >= MAZE_H

      cell = MAZE[ny].getbyte(nx)
      break if cell == 0x23 # '#' wall

      x = nx
      y = ny
      steps += 1
      # afl:ijon_set(y * 11 + x)
      # afl:ijon_max(x + y)
      return "solved:ijon_maze" if cell == 0x47 # 'G'
      break if steps >= 64
    end
    nil
  end

  def self.solve_zlib_bridge(b)
    return nil if b.bytesize < 2

    begin
      # Raw deflate (no Adler-32 checksum) so C ext/zlib coverage + Ruby RedQueen
      # can solve the decompressed output across the C -> Ruby FFI boundary.
      out = Zlib::Inflate.new(-Zlib::MAX_WBITS).inflate(b)
      return "solved:zlib_bridge" if out == "ZLIB_OK!"
    rescue Zlib::Error
      nil
    end
    nil
  end

  # Obstacle 6: Regex-gated match — Onigmo regex isn't hooked by CmpLog and
  # has no byte-by-byte edge ladder, so solving it without a manual `-x`
  # dictionary proves Prism AST autodict + regex example synthesis works.
  def self.solve_autodict_regex(b)
    return nil unless /\A!ruby\/magic:(?:alpha|beta)-[0-9]{4}\z/n.match?(b)

    "solved:autodict_regex"
  end

  def self.run(raw)
    return nil if raw.bytesize < 2

    only = ENV["FUZZ_SELFTEST_ONLY"]
    mode = only && !only.empty? ? only.to_i : (raw.getbyte(0) % 6)
    payload = raw.byteslice(1, raw.bytesize - 1)

    case mode
    when 0 then solve_edge_ladder(payload)
    when 1 then solve_redqueen_str(payload)
    when 2 then solve_redqueen_int(payload)
    when 3 then solve_ijon_maze(payload)
    when 4 then solve_zlib_bridge(payload)
    when 5 then solve_autodict_regex(payload)
    end
  end
end
