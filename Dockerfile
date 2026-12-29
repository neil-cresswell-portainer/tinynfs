FROM rust:1-bookworm AS build
WORKDIR /src
COPY . .
ENV RUSTFLAGS="-C target-feature=+crt-static"
# An explicit target keeps RUSTFLAGS away from build scripts and proc macros.
RUN target="$(rustc -vV | sed -n 's/^host: //p')" \
 && cargo build --release --locked --target "$target" \
 && cp "target/$target/release/tinynfs" /tinynfs

FROM scratch
COPY --from=build /tinynfs /tinynfs
# Both must be volumes. TinyNFS will not start without /data.
VOLUME ["/data", "/config"]
EXPOSE 2049 443
ENTRYPOINT ["/tinynfs"]
