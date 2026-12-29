# rust:alpine targets musl natively, so the binary is static and the
# runtime image can be scratch: no base OS, nothing to patch, nothing to
# exploit. The built image is around 3 MB.
#
# The tag is the toolchain in rust-toolchain.toml. The digest is what
# actually gets built; bumping either is a commit. This digest is
# 1.101.0-alpine3.25 rebuilt on Alpine 3.25.1. musl-dev=1.2.6-r7 is
# still the version that branch ships.
FROM rust:1.101.0-alpine3.25@sha256:fe64528d8717657eee4fabfeebf47335ac9e4f3b942008276853e8e0adb12c09 AS builder
RUN apk add --no-cache musl-dev=1.2.6-r7
WORKDIR /src
COPY . .
# The version the binary identifies as (shown in the admin UI). Set from
# the git tag by the images workflow; cargo tracks the env dependency,
# so a changed version re-links.
ARG POSTBUD_VERSION
ENV POSTBUD_VERSION=${POSTBUD_VERSION}
RUN cargo build --release -p postbud-cli

FROM scratch
COPY --from=builder /src/target/release/postbud /postbud
ENTRYPOINT ["/postbud"]
