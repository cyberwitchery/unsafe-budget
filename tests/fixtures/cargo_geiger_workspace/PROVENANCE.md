# provenance

the `real-geiger` CI job scans this workspace with the real cargo-geiger 0.11.7 and fails unless the result is
`expected.json`. the lock is `cargo generate-lockfile` output with `version = 4` set to 3, which 0.11.7 needs; keep
to edition 2021 and away from git and serde dependencies (see `docs/analyzers.md`).

`expected.json` was captured here with the `cargo-geiger-aarch64-unknown-linux-gnu.bin` release asset first on
`PATH`:

    unsafe-budget scan --analyzer cargo_geiger --format json \
      | jq -S '{analyzer_id, units, totals, parse_warnings: (.parse_warnings // [])}' > expected.json
