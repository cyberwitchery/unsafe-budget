# provenance

real cargo-geiger 0.11.7 reports, captured for #95 with the `cargo-geiger-aarch64-unknown-linux-gnu.bin`
release asset and a stable rustup cargo first on `PATH`. each project has a `version = 3` lock.

once per member, stdout kept as printed (one line of JSON):

    cargo geiger --output-format Json --manifest-path /work/<project>/<member>/Cargo.toml > <file>.json

`build_dependency_*.json` also pass `--build-dependencies`; the other files predate that flag.

post-processing: the project's absolute path is rewritten to `/work/<project>` and the home directory to
`/home/user`.

| file | project | member |
|---|---|---|
| `alpha.json`, `beta.json` | `ws`: virtual workspace; `alpha` 0.1.0, `beta` 0.2.0 depending on `alpha`, both on itoa 1.0.18 | `alpha`, `beta` |
| `bin_member_alpha.json`, `bin_member_zeta.json` | `bin_member`: `alpha` depends on member `zeta`, which also has a binary | `alpha`, `zeta` |
| `build_dependency_root.json`, `build_dependency_codegen.json` | `builddep`: package `r` with a nested member `codegen` used as a build-dependency | `r`, `codegen` |
| `multi_member_root.json`, `multi_member_sibling.json` | `multi_member_workspace` (this repo's fixture) | `rootpkg`, `sibling` |
| `multi_member_root_on_sibling.json` | the same, with `rootpkg` depending on `sibling` | `rootpkg` |
| `vendored.json` | `vend`: a crate holding `cargo vendor` output for itoa 1.0.18 | `vend` |
