# syntax=docker/dockerfile:1
#
# rapport-signal-server image. Build context is the repository root:
#   docker compose build      (from deploy/signal; see docker-compose.yml)
#
# Stage 1 builds with the workspace release profile (LTO, one codegen unit,
# stripped, panic = abort). rustup in the image honours rust-toolchain.toml,
# so the compiler is the one the repository pins.
FROM rust:1.100.1-slim-bookworm AS build
WORKDIR /src
COPY . .
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/src/target \
    cargo build --release --locked -p rapport-signal-server \
    && install -m 0755 target/release/rapport-signal-server /rapport-signal-server

# Stage 2: glibc + libgcc only, no shell, runs as uid/gid 65532 ("nonroot").
FROM gcr.io/distroless/cc-debian12:nonroot
COPY --from=build /rapport-signal-server /usr/local/bin/rapport-signal-server
USER 65532:65532
ENTRYPOINT ["/usr/local/bin/rapport-signal-server"]
CMD ["/etc/rapport/signal.toml"]
