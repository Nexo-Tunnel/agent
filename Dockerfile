FROM rust:1-slim-bookworm AS build
RUN apt-get update \
    && apt-get install -y --no-install-recommends git ca-certificates \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY src ./src
RUN cargo build --release --locked -p nexo-agent

FROM gcr.io/distroless/cc-debian12:nonroot
COPY --from=build /src/target/release/nexo-agent /nexo-agent
USER nonroot:nonroot
ENTRYPOINT ["/nexo-agent"]
