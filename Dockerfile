FROM alpine:latest AS toolchain

RUN --mount=type=cache,target=/var/cache/apk <<RUN
  apk add \
    ca-certificates \
    curl \
    git \
    musl-dev \
    gcc
RUN

ENV \
  RUSTUP_HOME=/usr/local/rustup \
  CARGO_HOME=/usr/local/cargo \
  PATH="/usr/local/cargo/bin:$PATH"

RUN <<RUN
  set -eux
  curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | \
    sh -s -- -y --no-modify-path --default-toolchain none
RUN

WORKDIR /app
COPY rust-toolchain.toml .
RUN rustup toolchain install --profile minimal --no-self-update

FROM toolchain AS build

RUN \
  --mount=type=bind,source=.git,target=.git \
  --mount=type=bind,source=src,target=src \
  --mount=type=bind,source=build.rs,target=build.rs \
  --mount=type=bind,source=Cargo.toml,target=Cargo.toml \
  --mount=type=bind,source=Cargo.lock,target=Cargo.lock \
  --mount=type=bind,source=README.md,target=README.md \
  --mount=type=bind,source=schemas,target=schemas \
  --mount=type=cache,target=/usr/local/cargo/registry/index \
  --mount=type=cache,target=/usr/local/cargo/registry/cache \
  --mount=type=cache,target=/usr/local/cargo/git/db \
  --mount=type=cache,target=/app/target \
  <<RUN
  set -eux
  cargo build --locked --bins --all-features --release
  cargo install --locked --bins --all-features --no-track \
    --path . \
    --root /usr/local
  cargo clean --locked --workspace --release
RUN

FROM scratch
COPY --from=build /usr/local/bin/ocppsim /usr/local/bin/ocppsim
ENTRYPOINT ["/usr/local/bin/ocppsim"]
