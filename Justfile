# List all available recipes
_:
    @just --list

# Format Rust code using rustfmt
fmt:
    cargo fmt \
        --package integrity \
        --package integrity-blob \
        --package integrity-cid \
        --package integrity-dsse \
        --package integrity-ffi \
        --package integrity-intoto-attestation \
        --package integrity-jsonld \
        --package integrity-lineage-models \
        --package integrity-model-signing \
        --package integrity-service-client \
        --package integrity-signer \
        --package integrity-sigstore \
        --package integrity-vc

# Check if code is formatted correctly without modifying files
fmt-check:
    cargo fmt \
        --package integrity \
        --package integrity-blob \
        --package integrity-cid \
        --package integrity-dsse \
        --package integrity-ffi \
        --package integrity-intoto-attestation \
        --package integrity-jsonld \
        --package integrity-lineage-models \
        --package integrity-model-signing \
        --package integrity-service-client \
        --package integrity-signer \
        --package integrity-sigstore \
        --package integrity-vc \
        --check

# Build the project for native target
build:
    cargo build --all-features

# Build WebAssembly package with wasm-pack
build-wasm:
    wasm-pack build \
        --mode no-install \
        --no-default-features \
        --features vc

# Auto-fix clippy warnings where possible
fix:
    cargo clippy --fix --allow-dirty -- -Dwarnings --no-deps

# Run clippy lints to check code quality
lint:
    cargo clippy --workspace --all-targets -- -Dwarnings --no-deps

# Check that all public items have documentation
lint-docs:
    cargo rustdoc --lib -- -D missing_docs -D rustdoc::broken_intra_doc_links

# Run all prek pre-commit hooks on all files
pre-commit:
    prek run --all-files

# Run unit tests with cargo
test:
    cargo test --workspace

# Run WASM tests in Node.js and browsers (Chrome, Firefox) Note: for macOS test Safari with --safari
test-wasm:
    wasm-pack test \
        --release \
        --node \
        --headless \
        --chrome \
        --firefox \
        --mode no-install \
        --no-default-features

# Update README.md with auto-generated content (Justfile commands, etc.)
readme-update:
    present --in-place README.md

# Check if README.md is up to date with auto-generated content
readme-check: _tmp
    present README.md > tmp/README.md
    diff README.md tmp/README.md

# Run all CI checks (format, build, lint, test)
ci: fmt-check readme-check build build-wasm lint lint-docs test test-wasm

# Create temporary directory for artifacts
_tmp:
    mkdir -p tmp
