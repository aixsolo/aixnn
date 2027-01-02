FROM rust:1.95-bookworm AS build
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY src ./src
COPY migrations ./migrations
RUN cargo build --locked --release
FROM debian:bookworm-slim
RUN useradd --system --uid 10001 --create-home aixnn
WORKDIR /opt/aixnn
COPY --from=build /src/target/release/aixnn-control-plane /usr/local/bin/aixnn-control-plane
COPY --from=build --chown=aixnn:aixnn /src/migrations ./migrations
USER aixnn
ENV CONTROL_PLANE_BIND=127.0.0.1:8080
EXPOSE 8080
ENTRYPOINT ["/usr/local/bin/aixnn-control-plane"]
