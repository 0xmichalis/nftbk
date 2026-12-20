# nftbk

[![CI][ci-badge]][ci] [![Coverage][coverage-badge]][coverage]

Back up NFT metadata and content from EVM networks (Ethereum, Base, Shape,
Zora, and others) and Tezos. Use nftbk as a Rust library, a standalone CLI,
or a server with an HTTP API. Backups can be saved locally or pinned to IPFS.

## Requirements

- Rust toolchain (install from [rustup.rs](https://rustup.rs)).
- An RPC URL for each network you want to back up.
- PostgreSQL for the server; the local database target also uses Podman and
  `podman-compose`.
- An IPFS pinning provider account if you want to pin content.

## Quick start

Run commands from the repository root. Copy the example configuration files:

```sh
cp .env.example .env
cp example_config.toml config.toml
cp example_config_tokens.toml config_tokens.toml
```

Edit the RPC URLs, credentials, and token selections for your collection.
Remove unused RPC entries and optional JWT, x402, and pinning sections until
you configure them. When removing `[x402]`, remove its subtables too.
See the [configuration guide](docs/configuration.md) for chain identifiers,
authentication, payments, and pinning.

### Create a local backup

```sh
SQLX_OFFLINE=true cargo run --bin nftbk-cli -- create
```

This reads `config.toml` and `config_tokens.toml` and writes to `nft_backup/`.
PostgreSQL is only needed for server mode.

### Run the server

Set `DATABASE_URL` in `.env` to match your PostgreSQL credentials. To start
the bundled database and server:

```sh
cp .env.postgres.example .env.postgres
SQLX_OFFLINE=true make run
```

The server listens at `http://127.0.0.1:8080`. Browse the API reference at
[/v2/swagger-ui](http://127.0.0.1:8080/v2/swagger-ui). The OpenAPI JSON is at
[/v2/openapi.json](http://127.0.0.1:8080/v2/openapi.json).

For CLI options, an existing database, and download behavior, see the
[running guide](docs/running.md).

## Documentation

- [Configuration](docs/configuration.md): RPCs, token selection, JWT
  authentication, IPFS pinning, and x402 payments.
- [Running nftbk](docs/running.md): CLI and server usage, PostgreSQL,
  storage, and content download limits.
- [Architecture](docs/architecture.md) covers local and server backup paths.
- [Database schema](docs/database.md) shows PostgreSQL tables and relationships.
- [Development](docs/development.md): checks, SQLx query cache, and coverage.

## Contribute

Run `make all` before submitting a change. See the
[development guide](docs/development.md) for the full workflow.

[ci-badge]: https://github.com/0xmichalis/nftbk/actions/workflows/ci.yml/badge.svg
[ci]: https://github.com/0xmichalis/nftbk/actions/workflows/ci.yml
[coverage-badge]: https://coveralls.io/repos/github/0xmichalis/nftbk/badge.svg?branch=main
[coverage]: https://coveralls.io/github/0xmichalis/nftbk?branch=main

## License

Project-owned code is licensed under [MITNC-1.0](LICENSE). Third-party code and notices remain under their original terms.
