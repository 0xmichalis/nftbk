# Database schema

[Back to README](../README.md)

Column labels use `PK` for primary keys, `FK` for foreign keys, and `UK` for
single-column unique keys. A solid line means the reference contributes to
the child table's primary key. An open circle means the relationship is
optional at that end.

## Captures and archives

```mermaid
erDiagram
    principals ||..o{ backups : owns
    principals ||..o{ archives : owns
    backups ||..o{ backup_items : contains
    backups ||..o{ archives : "has archives"
    backup_items ||..o{ item_assets : contains
    blobs |o..o{ backup_items : "stores metadata for"
    blobs |o..o{ item_assets : "stores bytes for"
    blobs |o..o{ archives : "stores bytes for"

    principals {
        uuid id PK
        text issuer
        text subject
    }
    backups {
        uuid id PK
        uuid owner_id FK
        text state
        jsonb specification
        text manifest_sha256
    }
    backup_items {
        uuid id PK
        uuid backup_id FK
        text chain_id
        text contract_address
        text token_id
        text state
        text metadata_sha256 FK
    }
    item_assets {
        uuid id PK
        uuid item_id FK
        text role
        text path
        text sha256 FK
        text cid
        text state
    }
    blobs {
        text sha256 PK
        bigint size_bytes
        text storage_key
        text state
    }
    archives {
        uuid id PK
        uuid backup_id FK
        uuid owner_id FK
        text state
        smallint progress_percent
        text format
        text sha256 FK
        timestamptz expires_at
    }
```

The pair `(issuer, subject)` identifies a principal. Each NFT is unique within
its backup by `(chain_id, contract_address, token_id)`, and each asset path is
unique within its item. Blobs are addressed by SHA-256 and store a filesystem
key for the bytes. The server looks up the manifest blob by
`backups.manifest_sha256` in application code.

## IPFS pinning

```mermaid
erDiagram
    principals ||..o{ pin_sets : owns
    backups ||..o{ pin_sets : "has pin sets"
    pin_sets ||--o{ pin_memberships : contains
    backup_items ||..o{ pin_memberships : "is referenced by"
    item_assets ||--o{ pin_memberships : "is referenced by"
    provider_instances ||..o{ provider_pins : manages
    provider_pins ||--o{ pin_memberships : "is shared by"

    pin_sets {
        uuid id PK
        uuid backup_id FK
        uuid owner_id FK
        uuid[] provider_ids
        text state
    }
    provider_instances {
        uuid id PK
        text instance_key UK
        text provider_type
        text provider_url
    }
    provider_pins {
        uuid id PK
        uuid provider_id FK
        uuid operation_id FK
        text cid
        text request_id
        text state
    }
    pin_memberships {
        uuid pin_set_id PK, FK
        uuid backup_id FK
        uuid item_id FK
        uuid asset_id PK, FK
        uuid pin_id PK, FK
    }
```

A membership connects one asset in a pin set to a provider pin. Composite
foreign keys keep the pin set and item in the same backup and the asset
in that item. The `provider_ids` array records the providers selected for the
pin set.

## Operations

```mermaid
erDiagram
    principals ||..o{ operations : owns
    backups |o..o{ operations : "is a backup target"
    archives |o..o{ operations : "is an archive target"
    pin_sets |o..o{ operations : "is a pin set target"
    quotes |o..o{ operations : "is a quote target"
    operations ||--o{ operation_attempts : tracks
    operations ||..o{ operation_events : records
    operations ||--o{ blob_leases : holds
    blobs ||--o{ blob_leases : "is protected by"
    operations |o..o{ provider_pins : "records pin work"
    operations ||--o{ pin_deletions : tracks
    provider_pins ||--o{ pin_deletions : "is scheduled for removal"

    operations {
        uuid id PK
        uuid owner_id FK
        text kind
        uuid backup_id FK
        uuid archive_id FK
        uuid pin_set_id FK
        uuid quote_id FK
        text state
        timestamptz available_at
        timestamptz lease_until
    }
    operation_attempts {
        uuid operation_id PK, FK
        integer number PK
        timestamptz started_at
        timestamptz finished_at
        jsonb error
    }
    operation_events {
        bigserial id PK
        uuid operation_id FK
        timestamptz created_at
        jsonb event
    }
    blob_leases {
        text sha256 PK, FK
        uuid operation_id PK, FK
    }
    pin_deletions {
        uuid operation_id PK, FK
        uuid pin_id PK, FK
    }
```

Every operation targets exactly one backup, archive, pin set, or quote,
as determined by its kind. Composite foreign keys enforce matching owners
between operations and their targets.

## Quotes, payments, and API state

```mermaid
erDiagram
    principals ||..o{ quotes : owns
    backups |o..o{ quotes : "is the source for"
    quotes ||..o{ payments : prices
    backups |o..o| payments : "is paid for by"
    archives |o..o| payments : "is paid for by"
    pin_sets |o..o| payments : "is paid for by"
    principals ||--o{ idempotency_keys : scopes

    quotes {
        uuid id PK
        uuid owner_id FK
        uuid source_backup_id FK
        text state
        numeric amount_atomic
        text pay_to
        timestamptz expires_at
    }
    payments {
        uuid id PK
        uuid quote_id FK
        uuid backup_id FK, UK
        uuid archive_id FK, UK
        uuid pin_set_id FK, UK
        text state
        text proof_hash UK
    }
    idempotency_keys {
        uuid owner_id PK, FK
        text endpoint PK
        text key PK
        text payload_hash
        uuid resource_id
    }
    service_keys {
        text name PK
        bytea key
    }
```

A payment uses one quote and applies to exactly one backup, archive, or
pin set. Each such resource can have at most one payment. An idempotency
record maps a request to a resource by owner, endpoint, and key. The server
stores its archive download-signing key in `service_keys`.
