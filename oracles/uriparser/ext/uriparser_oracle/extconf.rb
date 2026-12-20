# frozen_string_literal: true

require "mkmf"
require "fileutils"

up_dir = ENV["FUZZ_URIPARSER_DIR"] || File.expand_path("../../../../tmp/gems/uriparser", __dir__)
abort("uriparser not found in #{up_dir}") unless File.file?(File.join(up_dir, "include/uriparser/Uri.h"))

File.write(File.join(Dir.pwd, "UriConfig.h"), "#define URI_CONFIG_H 1\n#define PACKAGE_VERSION \"1.0.3\"\n")
append_cppflags("-DURI_NO_UNICODE")
append_cppflags("-DURI_STATIC_BUILD")
append_cppflags("-I#{File.join(up_dir, 'include')}")
append_cppflags("-I#{File.join(up_dir, 'src')}")
append_cppflags("-I#{Dir.pwd}")

FileUtils.cp(File.join(__dir__, "uriparser_oracle.c"), File.join(Dir.pwd, "uriparser_oracle.c"))
Dir.glob(File.join(up_dir, "src", "*.c")).sort.each do |cfile|
  FileUtils.cp(cfile, File.join(Dir.pwd, File.basename(cfile)))
end

create_makefile("uriparser_oracle", Dir.pwd)
