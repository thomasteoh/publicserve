# syntax=docker/dockerfile:1
# Static musl build on distroless/static: no glibc, no OpenSSL, nothing to patch
# but the binary itself. TLS is rustls, SQLite is bundled.
# Base images are pinned by digest; Dependabot proposes updates.
FROM docker.io/library/rust:1.100.1-bookworm@sha256:49b7b30d7c9511319995d1d5f6ad7a1859588064d6d8cb67dac487c548d71d86 AS build
ARG TARGETARCH
RUN apt-get update && apt-get install -y --no-install-recommends musl-tools && rm -rf /var/lib/apt/lists/*
RUN case "${TARGETARCH:-amd64}" in \
      amd64) echo x86_64-unknown-linux-musl ;; \
      arm64) echo aarch64-unknown-linux-musl ;; \
      *) echo "unsupported arch ${TARGETARCH}" >&2; exit 1 ;; \
    esac > /rust-target && rustup target add "$(cat /rust-target)"
WORKDIR /src

# Build dependencies in their own layer so source edits don't rebuild them.
COPY Cargo.toml Cargo.lock build.rs ./
RUN mkdir src && echo 'fn main() {}' > src/main.rs && touch src/lib.rs \
    && cargo build --release --locked --target "$(cat /rust-target)" \
    && rm -rf src

COPY migrations migrations
COPY static static
COPY src src
RUN touch src/main.rs src/lib.rs && cargo build --release --locked --target "$(cat /rust-target)" \
    && install -D "target/$(cat /rust-target)/release/publicserve" /out/publicserve \
    && install -d -o 65532 -g 65532 /out/data

FROM gcr.io/distroless/static-debian12:nonroot@sha256:afa5c872c891853ca7fcf1f12c3edb23f7eeef36189728842dd51042ff57f7ab
COPY --from=build /out/publicserve /usr/local/bin/publicserve
COPY --from=build --chown=65532:65532 /out/data /data
ENV PUBLICSERVE_DATA_DIR=/data \
    PUBLICSERVE_LISTEN=0.0.0.0:8080
VOLUME /data
EXPOSE 8080
USER 65532:65532
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD ["/usr/local/bin/publicserve", "healthcheck"]
ENTRYPOINT ["/usr/local/bin/publicserve"]
CMD ["serve"]
