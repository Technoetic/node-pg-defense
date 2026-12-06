# Inventory fit in other languages

The attestation grammar is plain text, so a consumer does not need Node.js. Each fact line is
`<inventory>.<group>.<field>: <value>`; `inventory.*` measures the runtime, `cbom.*` is the project's
cryptographic inventory. A fact present on both sides must carry the same value; a fact on one side
only is reported apart, never counted as agreement. The comparison uses the whole value, not the
80-character display form.

- `scripts/fitInventory.cjs` — the reference fit (also runnable from `scripts/fitInventory.sh`).
  Exit 0 only when there is at least one shared fact and no mismatch.
  `test/pqc-inventory-fit.test.cjs` checks that both entries agree.
- `lib/pqc-inventory.r.snippet` — a Rust sketch of the same fit: the first occurrence of a key wins, so a
  duplicate cannot hide an earlier value. It is a sketch, not tested code.
- `lib/pqc-manifest.go`, `lib/pqc-manifest_test.go` — a Go manifest whose `Unconfirmed` names every class
  the run did not measure, and `Complete` is true only when each was measured (or stated) and passed.
