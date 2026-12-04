# Vendored `json-ld-context-processing` 0.21.4


Upstream release:
[0.21.4](https://crates.io/crates/json-ld-context-processing/0.21.4).

JSON-LD expansion spends most of its time processing `@context` documents, and
the same few contexts are processed against the same active contexts over and
over. `integrity-jsonld` already reuses processed top-level contexts, and
`integrity-vc` signs through it. The local copy adds a process-wide memoization
of all context processing, which also covers contexts nested in a document, such
as the credential embedded in a `CredentialRegistration`, and everything `ssi`
processes when verifying. With it, a `CredentialRegistration` CID takes about
0.75 ms instead of 1.5 ms. Results are unchanged;
`integrity-jsonld/tests/context_cache.rs` compares them against processing that
bypasses the cache.

The rules an entry follows are documented in `src/cache.rs`. In short, a result
is reused only for the unit vocabulary `()`, when the options, base URL, local
context, and the active context (including its term definitions) are equal, and
when every document that processing loaded still loads, through the caller's
loader, to the same JSON. Warnings are recorded and replayed. When the cache is
full, storing a new result clears it first.

The local copy differs from crates.io as follows:

- `Cargo.toml`: adds `json-syntax` 0.12 (to keep the loaded documents) and
  `typeid` 1 (to recognize the unit vocabulary in generic code without a
  `'static` bound).
- `src/cache.rs`: new; the cache.
- `src/lib.rs`: declares the `cache` module, and derives `Clone` for `Warning`
  so recorded warnings can be replayed.
- `src/algorithm/mod.rs`: `Process::process_full` for
  `json_ld_syntax::context::Context` goes through the cache for the unit
  vocabulary; `process_context` becomes `pub(crate)` for it.

The root manifest applies it with `[patch.crates-io]`, and lists it in
`workspace.exclude`. Cargo ignores `[patch]`
tables in dependencies, so a Git or local-path consumer gets the upstream
crate unless it declares the same patch itself, for example:

```toml
[patch.crates-io]
json-ld-context-processing = { git = "https://github.com/eqtylab/integrity", tag = "vX.Y.Z" }
```

Without it everything still works, only slower. `integrity-jsonld` separately
reuses processed top-level contexts, for statement CIDs and for signing, which
does not depend on this patch.

Remove this copy, its `[patch.crates-io]` entry and its workspace exclusion
once the `json-ld` that `ssi` depends on caches processed contexts itself (as
of `json-ld` 0.22.0 it does not, and `ssi` 0.16 requires 0.21), or once nothing
processes the same contexts repeatedly.
