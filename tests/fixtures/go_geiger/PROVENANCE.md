# provenance

real go-geiger `v0.0.0-20200911015903-1ee0d49ac276` (its `@latest`; it has no tagged release), built with go
1.26.1 and captured for #98:

    go install github.com/jlauinger/go-geiger@v0.0.0-20200911015903-1ee0d49ac276
    cd <module> && go-geiger ./... > <file>.out

stdout byte for byte: the ANSI colour codes are kept and no path is rewritten. the default `--max-depth` of 10 is
what cuts `deep_root.out`.

| file | module |
|---|---|
| `deep_root.out` | `example.com/deep`: `b` → `a` → `shared` and `b` → `shared`, plus a `p1` → `p2` → … chain deeper than 10 |
| `mp.out` | `example.com/mp`: a root package importing `clean` (no unsafe), `inner` and `example.com/dep`, `replace`d to `../dep` |
| `rw.out` | `example.com/rw`: a main package calling `golang.org/x/sys/unix` v0.30.0 |
