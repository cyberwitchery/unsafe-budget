# provenance

the `real-geiger` CI job scans this module with the real go-geiger `v0.0.0-20200911015903-1ee0d49ac276`, built
with go 1.26.1, and fails unless the result is `expected.json`. `example.com/dep` is the nested module in `dep/`,
`replace`d in `go.mod`, so the scan needs no network.

`expected.json` was captured here with go and go-geiger on `PATH`:

    go install github.com/jlauinger/go-geiger@v0.0.0-20200911015903-1ee0d49ac276
    unsafe-budget scan --analyzer go_geiger --format json \
      | jq -S '{analyzer_id, units, totals, parse_warnings: (.parse_warnings // [])}' > expected.json
