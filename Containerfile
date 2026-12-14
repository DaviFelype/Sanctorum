# Hardened OCI image for Sanctorum (ADR-0004).
# Base images are pinned by digest; Dependabot bumps them with a 7-day cooldown.

# --- Build: compile static pure-Rust musl binary ------------------------------
FROM docker.io/library/rust:1.99.1-alpine3.21@sha256:ca6b16892e45db874bfa2bc2d2e591c2e9cd7e3ace77f9bac62e4e81bc893d89 AS build

WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY crates/ crates/

# Pure Rust (zero C/FFI) compiles natively to a static musl binary on Alpine.
RUN RUSTFLAGS="-C target-feature=+crt-static" \
    cargo build --release --locked --bin sanctorum

# --- Runtime: distroless static, no shell, no libc, non-root ------------------
FROM gcr.io/distroless/static-debian13:nonroot@sha256:8ce6dd87e9823c5b48dcfb2c8604714ccb351ce59607327bcc4957448da279b5

# Owned by root and read-only for the nonroot runtime user (65532).
COPY --from=build --chown=0:0 --chmod=0555 /src/target/release/sanctorum /usr/local/bin/sanctorum

WORKDIR /vault
# 65532 is the distroless "nonroot" user; numeric so it never relies on /etc/passwd.
USER 65532:65532

# No EXPOSE: Sanctorum has zero network surface and runs with --network=none.
ENTRYPOINT ["/usr/local/bin/sanctorum"]
