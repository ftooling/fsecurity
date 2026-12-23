# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Furkan Köykıran

set shell := ["bash", "-euo", "pipefail", "-c"]
export CARGO_BUILD_JOBS := "2"

default: check

fmt:
    cargo fmt --all

fmt-check:
    cargo fmt --all -- --check

clippy:
    cargo clippy --workspace --all-targets -- -D warnings

test:
    cargo build --workspace --bins
    cargo test --workspace

hygiene:
    bash scripts/check-repo-hygiene.sh

workflows:
    actionlint
    zizmor .github/workflows

deny:
    cargo deny check

schema-lock:
    cargo run --quiet -p fsecurity-mcp -- --print-schema-lock > crates/fsecurity-mcp/schema-lock.json

e2e:
    cargo build --workspace --bins
    cargo test -p fsecurity-cli --test loopback_e2e -- --nocapture

check: fmt-check clippy test hygiene
