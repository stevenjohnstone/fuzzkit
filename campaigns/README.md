# `campaigns/` — Built-In Fuzzing Campaigns

Executable Ruby campaign definitions (49 total) written with the `FuzzKit.campaign` / `RubyFuzzer.campaign` DSL covering Prism, CRuby, mruby, ZRuby, Ruby stdlib (`URI`, `Net::HTTP`, `Date`, `JSON`, `Psych`, `OpenSSL`, `RubyGems`), and widely deployed C-extension and pure-Ruby gems.

Every campaign file is directly executable and shares the same CLI (`run`, `attach`, `status`, `stats`, `report`, `stop`, `validate`, `build`):

```bash
./campaigns/json_hybrid.rb run --hermetic --duration 1h --detach --monitor-port 8080
./campaigns/xml_hybrid.rb  run --hermetic --duration 1h --detach
./campaigns/prism.rb       run --hermetic --duration 2h --detach
```

Override pinned target git refs at launch with environment variables (e.g. `JSON_REF=master`, `PSYCH_REF=...`, `RUBY_REF=...`).

See [`docs/campaigns.md`](../docs/campaigns.md) for the full catalog and [`docs/architecture.md`](../docs/architecture.md) for the Campaign DSL reference.
