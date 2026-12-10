FROM rust:1-bookworm AS builder
WORKDIR /app
COPY Cargo.toml Cargo.lock* ./
COPY src ./src
RUN cargo build --release

FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates && rm -rf /var/lib/apt/lists/*
WORKDIR /app
COPY --from=builder /app/target/release/sub-proxy-dashboard /usr/local/bin/sub-proxy-dashboard
ENV BIND_ADDRESS=0.0.0.0:8080 DATABASE_PATH=/data/nodes.db
VOLUME ["/data"]
EXPOSE 8080
ENTRYPOINT ["sub-proxy-dashboard"]
