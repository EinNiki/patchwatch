# Build-Kontext ist das Repo-Root: docker build -f server/Dockerfile .
FROM rust:1.100-slim-trixie AS build
# Das mitgebaute OpenSSL (webauthn-rs) braucht Compiler, make und ein vollständiges perl.
RUN apt-get update && apt-get install -y --no-install-recommends build-essential perl pkg-config && rm -rf /var/lib/apt/lists/*
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY crates crates
COPY agent agent
COPY agent-write agent-write
COPY server server
RUN cargo build --release --locked -p patchwatch-server

# Gemeinsame Laufzeit: unprivilegierter Benutzer und das Server-Binary.
FROM debian:trixie-slim AS runtime
RUN useradd --system --uid 10001 --no-create-home --shell /usr/sbin/nologin patchwatch
COPY --from=build /src/target/release/patchwatch-server /usr/local/bin/patchwatch-server
# glibc keeps freed memory per thread and, after the first large block, stops returning such blocks to the system. Two
# arenas and a fixed limit for separate blocks cut what the server holds after work to less than half, at the same response
# times. The trailing underscore belongs to the name.
ENV MALLOC_ARENA_MAX=2 MALLOC_MMAP_THRESHOLD_=131072
USER 10001

# SBOM-Worker (docker build --target sbom-worker): nur hier steckt syft, fest auf eine Version und Prüfsumme gepinnt.
FROM runtime AS sbom-worker
USER root
ARG TARGETARCH
ARG SYFT_VERSION=1.57.2
ARG SYFT_SHA256_AMD64=ad92bd3ec1b94a3df01d4d0aec199afa9c42b72e86da436ff5f837914d32706b
ARG SYFT_SHA256_ARM64=8efe605309c98798e1ee0cffdcf8c05ca26819b4cd44c0b03650f1e963e9bdb6
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates curl && \
    case "${TARGETARCH:-amd64}" in \
      amd64) sum="$SYFT_SHA256_AMD64" ;; arm64) sum="$SYFT_SHA256_ARM64" ;; *) echo "Architektur nicht unterstützt" >&2; exit 1 ;; \
    esac && \
    curl -fsSL -o /tmp/syft.tgz "https://github.com/anchore/syft/releases/download/v${SYFT_VERSION}/syft_${SYFT_VERSION}_linux_${TARGETARCH:-amd64}.tar.gz" && \
    echo "$sum  /tmp/syft.tgz" | sha256sum -c - && \
    tar -xzf /tmp/syft.tgz -C /usr/local/bin syft && rm /tmp/syft.tgz && \
    apt-get purge -y curl && apt-get autoremove -y && rm -rf /var/lib/apt/lists/* && \
    install -d -o 10001 -m 0700 /var/lib/patchwatch-sbom
# syft unpacks a whole image before it reads it. As a volume this happens on the disk, also with a read-only root file
# system; in a tmpfs it would take up as much memory as the image is large.
ENV PATCHWATCH_SBOM_SCRATCH=/var/lib/patchwatch-sbom
VOLUME /var/lib/patchwatch-sbom
USER 10001
ENTRYPOINT ["patchwatch-server"]
CMD ["sbom-worker"]

# Server (Standardziel, letzte Stufe)
FROM runtime AS server
ENV PATCHWATCH_LISTEN=0.0.0.0:8080
EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
  CMD ["patchwatch-server", "healthcheck"]
ENTRYPOINT ["patchwatch-server"]
CMD ["serve"]
