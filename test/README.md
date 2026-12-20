# `test/` — Test Suite

Minitest suite (`test/run.rb`) covering the Campaign DSL, container runtime & hermetic workspace backends, triage/clustering/bisection, Sankey reports, priority claims, and OSS-Fuzz configs.

```bash
# Run host-native unit tests directly
ruby test/run.rb test/sankey_test.rb test/targets/container_runtime_test.rb

# Run the full dependency-tracked suite inside the container
make test

# Run the opt-in end-to-end hermetic campaign test (ruby-afl-selftest)
make test-hermetic-e2e
```

The standalone gem's unit tests live in [`gems/fuzzkit/test/fuzzkit_test.rb`](../gems/fuzzkit/test/fuzzkit_test.rb).
