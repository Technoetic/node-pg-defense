# sqlguard-bench regression vectors (v0.25.0)

Regression vectors adapted from Chen, Shiqiang, *Read-Only Protection in MCP Database Servers:
Classifier Blind Spots and Defense-in-Depth*, v1.3 (2026-11-04), licensed under CC BY 4.0.
Concept DOI: `10.5281/zenodo.23927631` (latest version `10.5281/zenodo.23963055`).
The paper's `sqlguard-bench` uses 6 guards × 38 payloads; these fixtures pin the subset that the
v0.25.0 L1/L3 rules must recall (structural write-select 5, server functions 3, quoted/schema
bypass 2) plus benign read-only samples that must stay at zero findings.

- `structural.json` — L1 write-capable statements whose first keyword is SELECT/CREATE/REFRESH.
- `functions.json` — L3 server file, directory and large-object function calls.
- `bypass.json` — quoted and schema-qualified identifier bypasses.
- `benign.json` — ordinary read-only queries; the scanner must report zero findings.

The fixtures contain no secrets or live connection strings.
