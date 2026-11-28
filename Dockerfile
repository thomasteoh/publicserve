# syntax=docker/dockerfile:1
FROM docker.io/library/rust:1-bookworm AS build
WORKDIR /src

# Build dependencies in their own layer so source edits don't rebuild them.
COPY Cargo.toml Cargo.lock ./
RUN mkdir src && echo 'fn main() {}' > src/main.rs && touch src/lib.rs \
    && cargo build --release --locked \
    && rm -rf src

COPY migrations migrations
COPY static static
COPY src src
RUN touch src/main.rs src/lib.rs && cargo build --release --locked \
    && install -D target/release/publicserve /out/publicserve \
    && install -d -o 65532 -g 65532 /out/data

FROM gcr.io/distroless/cc-debian12:nonroot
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
