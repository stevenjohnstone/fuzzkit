# `dict/` — AFL++ Fuzzing Dictionaries

Curated AFL++ token dictionaries (`-x`) for each target format and protocol (`prism.dict`, `json.dict`, `psych.dict`, `ox.dict`, `nokogiri.dict`, `http11.dict`, `uri.dict`, `tar.dict`, `saml.dict`, `jwt.dict`, `rack_*.dict`, `openssl.dict`, `mail.dict`, `date.dict`, `jmespath.dict`, `loofah.dict`, `net_http.dict`, `runtime.dict`).

These complement the automatic dictionaries extracted directly from Ruby ASTs by `FuzzKit::Instrumenter` and [`tools/ruby_afl_instrument.rb`](../tools/ruby_afl_instrument.rb).
