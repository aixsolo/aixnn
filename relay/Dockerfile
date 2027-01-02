FROM rust:1.95-bookworm AS build
ARG CARGO_BUILD_JOBS=2
ENV CARGO_BUILD_JOBS=${CARGO_BUILD_JOBS}
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY src ./src
COPY --from=bridge orca_bridge.rs /backend/src/orca_bridge.rs
COPY --from=host orca_host.rs /headless-node/src/orca_host.rs
RUN cargo build --locked --release

FROM debian:bookworm-slim
RUN useradd --system --uid 10001 --create-home aixnn \
    && mkdir -p /var/lib/aixnn-relay \
    && chown -R aixnn:aixnn /var/lib/aixnn-relay
WORKDIR /opt/aixnn
COPY --from=build /src/target/release/aixnn-opaque-relay /usr/local/bin/aixnn-opaque-relay
COPY relay-launcher.sh /usr/local/bin/relay-launcher.sh
RUN chmod 755 /usr/local/bin/relay-launcher.sh
ENV AIXNN_RELAY_STATE_DIR=/var/lib/aixnn-relay
USER aixnn
EXPOSE 19443/udp 18082/tcp 2222/tcp
ENTRYPOINT ["/usr/local/bin/relay-launcher.sh"]
