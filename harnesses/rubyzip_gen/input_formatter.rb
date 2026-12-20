# frozen_string_literal: true

# Pluggable display formatter for `rubyzip_gen` bytecode inputs in triage/HTML reports.

require_relative "zip_gen"

module InputFormatter
  def self.format(raw_bytes)
    zip = ZipGen.generate(raw_bytes)
    Kernel.format("# rubyzip_gen bytes=%d\n%s\n", zip.bytesize, zip.inspect)
  end
end
