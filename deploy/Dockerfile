# Single-container build: static musl Rust API + bundled agent + built React UI (~15 MB image)
FROM node:22-alpine AS ui-builder
WORKDIR /src/ui
COPY ui/package.json ui/package-lock.json ./
RUN npm ci
COPY ui/ ./
RUN npm run build

FROM rust:1-alpine AS api-builder
RUN apk add --no-cache musl-dev
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY shared/ ./shared/
COPY api/ ./api/
COPY agent/ ./agent/
COPY scripts/ ./scripts/
RUN set -eu; \
    ARCH="$(uname -m)"; \
    TARGET="${ARCH}-unknown-linux-musl"; \
    RUSTFLAGS="-C target-feature=+crt-static" cargo build --release --workspace --target "${TARGET}"; \
    mkdir -p /src/target/release /binaries /data; \
    cp "/src/target/${TARGET}/release/control-api" /src/target/release/control-api; \
    cp "/src/target/${TARGET}/release/control-agent" "/binaries/control-agent-linux-${ARCH}"; \
    chown 65532:65532 /data

FROM scratch
COPY --from=api-builder /src/target/release/control-api /control-api
COPY --from=api-builder /binaries /binaries
COPY --from=api-builder --chown=65532:65532 /data /data
COPY --from=ui-builder /src/ui/dist /ui/dist
ENV CONTROL_BIND=0.0.0.0:8080
ENV CONTROL_DATA_DIR=/data
ENV CONTROL_STATIC_DIR=/ui/dist
ENV CONTROL_BINARIES_DIR=/binaries
EXPOSE 8080
USER 65532:65532
VOLUME ["/data"]
ENTRYPOINT ["/control-api"]
