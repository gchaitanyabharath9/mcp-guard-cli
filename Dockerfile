# syntax=docker/dockerfile:1
# Builds mcp-guard-cli and the optional mcp-guard-mcp stdio server into one small image.
# Base images are pinned by digest; update them with the toolchain.
FROM rust:1.89-slim-bookworm@sha256:d7fc7de78bb8c1469933aeecbf801314d30d7d6e9f0578bba4cfa285bfa37fe6 AS build
WORKDIR /src
COPY . .
RUN cargo build --locked --release \
 && cargo build --locked --release --manifest-path mcp-guard-mcp/Cargo.toml

FROM gcr.io/distroless/cc-debian12:nonroot@sha256:9dac0a79194e45a7da0158a9c6da57b217585af0786db3845d1f0ec1a0dd182f
COPY --from=build /src/target/release/mcp-guard-cli /usr/local/bin/mcp-guard-cli
COPY --from=build /src/mcp-guard-mcp/target/release/mcp-guard-mcp /usr/local/bin/mcp-guard-mcp
COPY policies /policies
COPY examples/*.json /examples/
USER nonroot
ENTRYPOINT ["/usr/local/bin/mcp-guard-cli"]
