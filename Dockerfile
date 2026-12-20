# syntax=docker/dockerfile:1
# Build and runtime share Debian 13, so the binary links against the glibc it runs on.
FROM docker.io/library/rust:1.97-trixie AS build
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY src ./src
RUN cargo build --release --locked

# Includes glibc, CA certificates and nsswitch.conf; runs as UID/GID 65532.
FROM gcr.io/distroless/cc-debian13:nonroot
COPY --from=build /src/target/release/routehub /usr/local/bin/routehub
EXPOSE 8080
ENTRYPOINT ["/usr/local/bin/routehub"]
CMD ["--config", "/etc/routehub/routehub.toml"]
