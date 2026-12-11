# syntax=docker/dockerfile:1
# mcp-guard-cli and the optional mcp-guard-mcp stdio server, for linux/amd64 and linux/arm64.
# The build stages run on the build host and cross-compile; the runtime stage only copies files.
# Base images are pinned by digest (multi-arch index); update them with the toolchain.

ARG RUST_IMAGE=rust:1.100.1-slim-bookworm@sha256:e7e97f5b70b6b2ddad4aa07a235d2cf56863618ea254483aebf9e93fbac6f3bc
ARG RUNTIME_IMAGE=gcr.io/distroless/cc-debian12:nonroot@sha256:9dac0a79194e45a7da0158a9c6da57b217585af0786db3845d1f0ec1a0dd182f

# Third-party license texts, generated once from both lockfiles.
FROM --platform=$BUILDPLATFORM ${RUST_IMAGE} AS licenses
RUN cargo install --locked cargo-about --version 0.9.3 --features cli
WORKDIR /src
COPY . .
RUN mkdir /out \
 && cargo about generate --locked -c docker/about.toml docker/about.hbs -o /out/THIRD_PARTY_LICENSES-mcp-guard-cli.txt \
 && cargo about generate --locked -c docker/about.toml --manifest-path mcp-guard-mcp/Cargo.toml docker/about.hbs -o /out/THIRD_PARTY_LICENSES-mcp-guard-mcp.txt

FROM --platform=$BUILDPLATFORM ${RUST_IMAGE} AS build
ARG TARGETARCH
ARG BUILDARCH
ENV CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_LINKER=aarch64-linux-gnu-gcc \
    CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_LINKER=x86_64-linux-gnu-gcc
RUN set -eu; \
    case "$TARGETARCH" in \
      amd64) t=x86_64-unknown-linux-gnu; g=x86-64 ;; \
      arm64) t=aarch64-unknown-linux-gnu; g=aarch64 ;; \
      *) echo "unsupported TARGETARCH $TARGETARCH" >&2; exit 1 ;; \
    esac; \
    if [ "$TARGETARCH" != "$BUILDARCH" ]; then \
      apt-get update; \
      apt-get install -y --no-install-recommends "gcc-$g-linux-gnu" "libc6-dev-$TARGETARCH-cross"; \
      rm -rf /var/lib/apt/lists/*; \
    fi; \
    rustup target add "$t"; \
    echo "$t" > /rust-target
WORKDIR /src
COPY . .
RUN set -eu; t=$(cat /rust-target); \
    cargo build --locked --release --target "$t"; \
    cargo build --locked --release --target "$t" --manifest-path mcp-guard-mcp/Cargo.toml; \
    mkdir /out; \
    cp "target/$t/release/mcp-guard-cli" "mcp-guard-mcp/target/$t/release/mcp-guard-mcp" /out/

FROM ${RUNTIME_IMAGE}
ARG VERSION=dev
LABEL org.opencontainers.image.title="mcp-guard-cli" \
      org.opencontainers.image.description="Deterministic pre-execution policy check for MCP tool calls: tool allow/deny lists, tool pinning and AST-based read-only SQL checks. Includes the optional mcp-guard-mcp stdio server." \
      org.opencontainers.image.source="https://github.com/gchaitanyabharath9/mcp-guard-cli" \
      org.opencontainers.image.documentation="https://github.com/gchaitanyabharath9/mcp-guard-cli#readme" \
      org.opencontainers.image.licenses="Apache-2.0" \
      org.opencontainers.image.authors="Chaitanya Bharath Gopu" \
      org.opencontainers.image.version="${VERSION}"
COPY --from=build /out/mcp-guard-cli /out/mcp-guard-mcp /usr/local/bin/
COPY LICENSE README.md /usr/share/doc/mcp-guard-cli/
COPY --from=licenses /out/ /usr/share/doc/mcp-guard-cli/
COPY policies /policies
COPY examples/*.json /examples/
USER nonroot
WORKDIR /work
ENTRYPOINT ["/usr/local/bin/mcp-guard-cli"]
