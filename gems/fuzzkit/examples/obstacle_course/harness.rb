# frozen_string_literal: true

require "fuzzkit"

FuzzKit.instrument(File.expand_path("lib", __dir__))
require_relative "lib/obstacles"
begin
  require "obstacle_ext"
rescue LoadError
  nil
end

only = ENV["OBSTACLE_ONLY"] ? ENV["OBSTACLE_ONLY"].to_i : nil

FuzzKit.fuzz do |data|
  next if data.empty?

  mode = only || (data.getbyte(0) % 4)
  payload = only ? data : data.byteslice(1..-1)
  next if payload.nil? || payload.empty?

  case mode
  when 0 then ObstacleCourse.solve_edge_ladder(payload)
  when 1 then ObstacleCourse.solve_magic_str(payload)
  when 2 then ObstacleCourse.solve_ijon_maze(payload)
  when 3 then ObstacleExt.check_ladder(payload) if defined?(ObstacleExt)
  end
end
