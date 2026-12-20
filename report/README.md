# `report/` — Coverage Collection & Interactive HTML Reports

Generates self-contained post-run HTML reports (`<workspace>/report/index.html`) featuring fleet overview KPIs, runtime topology diagrams, triage cluster explorers, Sankey sync-yield/crash-origin graphs, system telemetry charts, and progressive LLVM + Ruby source coverage.

| File / Dir | Purpose |
| :--- | :--- |
| [`report.rb`](report.rb) | Builds the unified static HTML report (`--coverage-pending` supported for immediate viewing before `llvm-cov` finishes). |
| [`coverage.rb`](coverage.rb) / [`coverage.sh`](coverage.sh) | Manifest-driven LLVM coverage collector (`llvm-profdata` + `llvm-cov export/show`) with progressive `coverage.js` hydration. |
| [`ruby_coverage.rb`](ruby_coverage.rb) | Collects Ruby line and branch coverage via stdlib `Coverage`. |
| [`sankey.rb`](sankey.rb) | Renders interactive Sankey diagrams tracing seed origin → worker → invariant → root-cause cluster. |
| [`lib/`](lib/) | Report view templates, topology view, chart helpers, and coverage builders. |
