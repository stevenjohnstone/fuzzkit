# frozen_string_literal: true

require "mkmf"
require "fileutils"

llhttp_dir = ENV["FUZZ_LLHTTP_DIR"] || File.expand_path("../../../../tmp/gems/llhttp", __dir__)
abort("llhttp not found in #{llhttp_dir}") unless File.file?(File.join(llhttp_dir, "include/llhttp.h"))

append_cppflags("-I#{File.join(llhttp_dir, 'include')}")
%w[api.c http.c llhttp.c].each do |src|
  FileUtils.cp(File.join(llhttp_dir, "src", src), File.join(Dir.pwd, src))
end
FileUtils.cp(File.join(__dir__, "llhttp_oracle.c"), File.join(Dir.pwd, "llhttp_oracle.c"))

create_makefile("llhttp_oracle", Dir.pwd)
