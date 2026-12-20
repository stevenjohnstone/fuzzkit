# frozen_string_literal: true

require "mkmf"

have_header("expat.h") || abort("expat.h not found")
have_library("expat", "XML_ParserCreate") || abort("libexpat not found")

create_makefile("expat_oracle")
