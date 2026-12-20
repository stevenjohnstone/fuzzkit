# `oracles/` — Neutral Reference C Oracles

Standalone reference C parsers compiled as shared libraries for star-topology differential fuzzing (so multiple Ruby implementations can be compared against a single neutral ground truth):

- **`expat/`** — `libexpat` oracle for XML differential fuzzing (`Ox`, `Nokogiri`, `REXML` in `campaigns/xml_hybrid.rb`).
- **`llhttp/`** — Node.js `llhttp` oracle for HTTP/1.1 differential fuzzing (`Net::HTTP`, `Puma`).
- **`uriparser/`** — `uriparser` oracle for RFC 3986 URI differential fuzzing (`URI`, `Addressable`).

See [`docs/xml_differential_fuzzing.md`](../docs/xml_differential_fuzzing.md) for how star-topology blame assignment works.
