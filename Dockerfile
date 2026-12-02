# syntax=docker/dockerfile:1
FROM rust:1-alpine AS build
RUN apk add --no-cache musl-dev build-base
WORKDIR /src
COPY . .
RUN cargo build --release -p bridgex-server --locked

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /src/target/release/bridgex-server /usr/local/bin/bridgex-server
# Non-root cannot bind 80/443: the container serves HTTP on 127.0.0.1:8081 behind an nginx
# edge proxy (host networking), plus control on 4321 (TLS) and the tunnel port ranges.
EXPOSE 8081 4321
USER nonroot
ENTRYPOINT ["/usr/local/bin/bridgex-server", "--config", "/etc/bridgex/server.toml"]
