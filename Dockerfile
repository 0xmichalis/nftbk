# Builder stage
FROM docker.io/library/debian:bookworm-slim AS builder

WORKDIR /usr/src/app

RUN apt-get update && \
    apt-get install -y --no-install-recommends \
    pkg-config=* \
    libssl-dev=* \
    git=* \
    curl=* \
    ca-certificates=* \
    build-essential=* && \
    rm -rf /var/lib/apt/lists/*

ENV RUSTUP_HOME=/usr/local/rustup \
    CARGO_HOME=/usr/local/cargo \
    PATH=/usr/local/cargo/bin:$PATH
SHELL ["/bin/bash", "-o", "pipefail", "-c"]
RUN curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs \
    | sh -s -- -y --no-modify-path --default-toolchain none --profile minimal

COPY rust-toolchain.toml ./
RUN rustup show active-toolchain || rustup toolchain install

# Build the dependencies in a layer that source changes do not invalidate. The
# stub package's artifacts are removed so the final build cannot reuse them.
COPY .cargo/config.toml ./.cargo/
COPY Cargo.toml Cargo.lock ./
RUN mkdir -p src/bin && \
    touch src/lib.rs && \
    echo 'fn main() {}' | tee build.rs src/bin/cli.rs src/bin/server.rs > /dev/null && \
    cargo build --release --locked --bin nftbk-server && \
    cargo clean --release --package nftbk

COPY . .

# Differs on every commit, so it stays below the dependency layer.
ARG GIT_COMMIT
ENV GIT_COMMIT=${GIT_COMMIT}

RUN cargo build --release --bin nftbk-server


# Runtime stage
FROM gcr.io/distroless/cc-debian13:nonroot

WORKDIR /app

COPY --from=builder /usr/src/app/LICENSE /app/LICENSE
COPY --from=builder /usr/src/app/target/release/nftbk-server /app/nftbk-server

CMD ["/app/nftbk-server", "--listen-address", "0.0.0.0:8080"]
