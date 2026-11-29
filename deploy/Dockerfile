# syntax=docker/dockerfile:1.7

FROM --platform=$BUILDPLATFORM rust:1.85-bookworm AS builder

ARG TARGETARCH
WORKDIR /build

# Install cross-compilation prerequisites only when targeting a foreign arch
RUN apt-get update && apt-get install -y --no-install-recommends \
    pkg-config \
    ca-certificates \
    && rm -rf /var/lib/apt/lists/*

COPY Cargo.toml Cargo.lock ./
COPY crates ./crates

RUN cargo build --release --locked --bin pkgwall \
    && cp target/release/pkgwall /tmp/pkgwall

FROM gcr.io/distroless/cc-debian12:nonroot

LABEL org.opencontainers.image.title="pkgwall" \
      org.opencontainers.image.description="Unified enterprise package proxy, cache, and supply-chain firewall for OCI, npm, PyPI, Cargo, and Maven" \
      org.opencontainers.image.source="https://github.com/pkgwall/pkgwall" \
      org.opencontainers.image.licenses="Apache-2.0" \
      org.opencontainers.image.version="0.1.0"

COPY --from=builder /tmp/pkgwall /usr/local/bin/pkgwall

USER nonroot:nonroot
WORKDIR /var/lib/pkgwall
VOLUME ["/var/lib/pkgwall"]

EXPOSE 8080

ENTRYPOINT ["/usr/local/bin/pkgwall"]
CMD ["serve", "--bind", "0.0.0.0:8080"]
