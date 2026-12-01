FROM rust:1.89-slim-bookworm AS builder
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY src ./src
RUN cargo build --locked --release
FROM debian:bookworm-slim
COPY --from=builder /src/target/release/repo-init-greenfield-fixture /usr/local/bin/fixture
ENTRYPOINT ["/usr/local/bin/fixture"]
