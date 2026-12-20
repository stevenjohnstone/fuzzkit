# frozen_string_literal: true

module ObstacleCourse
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

  class SolvedError < StandardError; end

  module_function

  # Obstacle 0: 8-byte nested Ruby `if` ladder (tests Prism AST edge coverage).
  def solve_edge_ladder(b)
    return nil if b.bytesize < 8

    if b.getbyte(0) == 0x46
      if b.getbyte(1) == 0x55
        if b.getbyte(2) == 0x5a
          if b.getbyte(3) == 0x5a
            if b.getbyte(4) == 0x5f
              if b.getbyte(5) == 0x45
                if b.getbyte(6) == 0x44
                  if b.getbyte(7) == 0x47
                    raise SolvedError, "solved:ruby_edge_ladder"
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

  # Obstacle 1: opaque 8-byte string comparison (tests Prism autodict + coverage).
  def solve_magic_str(b)
    return nil if b.bytesize < 8

    if b.byteslice(0, 8) == "R3DQU33N"
      raise SolvedError, "solved:ruby_magic_str"
    end
    nil
  end

  # Obstacle 2: 2D ASCII maze guided by `FuzzKit.ijon_set` state feedback.
  def solve_ijon_maze(b)
    x = 1
    y = 1
    steps = [b.bytesize, 64].min
    steps.times do |i|
      nx = x
      ny = y
      case b.getbyte(i) & 3
      when 0 then ny -= 1
      when 1 then ny += 1
      when 2 then nx -= 1
      when 3 then nx += 1
      end
      break if nx < 0 || nx >= MAZE_W || ny < 0 || ny >= MAZE_H

      cell = MAZE[ny].getbyte(nx)
      break if cell == 0x23 # '#'

      x = nx
      y = ny
      FuzzKit.ijon_set(1000, y * MAZE_W + x)
      raise SolvedError, "solved:ruby_ijon_maze" if cell == 0x47 # 'G'
    end
    nil
  end
end
