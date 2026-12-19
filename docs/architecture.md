# Architecture

[Back to README](../README.md)

`nftbk-cli create` runs a standalone backup using `BackupConfig::backup`,
which Rust applications can call directly. `nftbk-cli server` uses the same
`/v2` API as other HTTP clients.

```mermaid
flowchart LR
    cli["nftbk-cli create<br/>or Rust application"]
    clients["nftbk-cli server<br/>or HTTP client"]

    local["Standalone backup"]
    subgraph server["nftbk-server"]
        api["Axum /v2 API"]
        workers["Workers and<br/>maintenance"]
    end

    shared["Chain processors<br/>and content fetcher"]
    local_files[("Local files")]
    db[("PostgreSQL")]
    server_files[("On-disk<br/>blob store")]
    rpc["EVM and Tezos RPCs"]
    content["HTTP(S) sources,<br/>IPFS and Arweave gateways"]
    pins["IPFS pinning<br/>providers"]
    facilitator["x402 facilitator"]

    cli --> local
    clients --> api

    local --> shared
    local --> local_files
    local -.-> pins

    api -->|"queue work"| db
    api -->|"read archives"| server_files
    api -.->|"verify and settle"| facilitator
    workers -->|"claim work"| db
    workers --> shared
    workers -->|"store bytes"| server_files
    workers -.-> pins

    shared --> rpc
    shared --> content
```

Dotted arrows show optional pinning and payment integrations.

The server uses PostgreSQL for resource records and the durable operation
queue. Workers claim operations from the queue and store captured metadata,
media, manifests, and generated archives on the filesystem under
`--base-dir`. The API streams archives from that directory. The server-mode
CLI can download and unpack them locally.

See how the server tracks backups, outputs, and work in the
[database schema](database.md).
