# Configuration

[Back to README](../README.md)

The server and standalone CLI read `config.toml`. Start with
[example_config.toml](../example_config.toml), which includes chain RPC URLs
and optional JWT, x402, and IPFS pinning settings. Remove optional sections
you do not use, including any subtables.

Both binaries load environment variables from `.env`. Start with
[.env.example](../.env.example) and fill in the credentials you need.
RPC URLs can reference environment variables using `${VARIABLE_NAME}`.

## Chains and token selection

Chain keys use case-sensitive [CAIP-2 identifiers][caip2], for example
`"eip155:1"` or `"tezos:NetXdQprcVkpaWU"`. Quote TOML keys containing a colon.
Use the same identifiers in HTTP API requests.

```toml
[chains]
"eip155:1" = "https://eth-mainnet.g.alchemy.com/v2/${ALCHEMY_API_KEY}"
"tezos:NetXdQprcVkpaWU" = "https://mainnet.smartpy.io"
```

The CLI reads token selections from `config_tokens.toml` for both local
backups and server requests. See
[example_config_tokens.toml](../example_config_tokens.toml). Each chain maps
to a list of `contract_address:token_id` strings:

```toml
"eip155:1" = ["0x3D7E6A293C5ca4cD6721Df1A99683802331793C7:26"]
"tezos:NetXdQprcVkpaWU" = ["KT1DmEFfeqEC3nEx6bpWKqjNY8FF8RFrR3Gc:28"]
```

## JWT authentication

The server supports multiple JWT credential sets in `[[jwt]]` sections.
All configured sets are considered valid and tried during authentication.

```toml
[[jwt]]
# Expected issuer (iss)
issuer = "https://issuer.example.com"
# Expected audience (aud)
audience = "my-audience"
# ES256 public key in PEM format (you may escape newlines as \n)
verification_key = "-----BEGIN PUBLIC KEY-----\n...\n-----END PUBLIC KEY-----\n"

# Additional JWT credential sets can be added
[[jwt]]
issuer = "https://another-issuer.example.com"
audience = "another-audience"
verification_key = "-----BEGIN PUBLIC KEY-----\n...\n-----END PUBLIC KEY-----\n"
```

The server also accepts a static bearer token from `NFTBK_AUTH_TOKEN`.
Set the same variable for the CLI when connecting with that token.

## Archive expiry

The server keeps downloadable archives for three days by default.
`--pruner-retention-days` sets the default and maximum from 1 to 365 days.
The retention period starts when the archive finishes building. Expiry
leaves the backup record and its IPFS pins intact.

To exempt an account, look up its owner UUID in the server database. Run
this in `psql` and enter the exact issuer and subject of the account.

```sql
\prompt 'Issuer: ' issuer
\prompt 'Subject: ' subject
SELECT id FROM principals WHERE issuer = :'issuer' AND subject = :'subject';
```

Set `NFTBK_ARCHIVE_EXPIRY_EXEMPT_OWNER_IDS` in the server's private `.env`
to a comma-separated list of those UUIDs. Restart every server and worker
using that database with the same list. Leave the variable unset for normal
expiry. The server rejects empty entries, malformed or unknown UUIDs and
lists longer than 4096 bytes.

Existing and new ready or partial archives for these owners report
`expires_at: null` and remain downloadable until manually deleted. A null
date on an unfinished archive means the deadline has yet to be set.
Download links and payment quotes still expire. Exemptions cannot recover
expired or deleted archives.

**Removing an owner restores the original deadlines.** Overdue archives
become unavailable immediately and the next cleanup can delete them.

## Backup status WebSocket

WebSockets are off by default. To enable them, configure API authentication
and set `NFTBK_WEBSOCKET_ORIGINS` to a comma-separated list of exact browser
origins, or repeat the `--websocket-origin` flag. HTTP origins are only
allowed on loopback for development. Do not include a trailing slash,
a path, whitespace, or a wildcard.

```sh
NFTBK_WEBSOCKET_ORIGINS=https://app.example.com
```

Use a TLS reverse proxy that supports WebSocket upgrades and forwards
`Origin` and `Sec-WebSocket-Protocol` to nftbk. Do not log the request's
subprotocol header or the ticket response body; they contain credentials.
For browser apps with a separate Content Security Policy, allow the nftbk
`wss:` host in `connect-src`. A trusted application's HTTP proxy can forward
the ticket request using its existing per-user bearer authentication without
giving the browser an nftbk bearer token. WebSocket traffic goes to nftbk,
not to that HTTP proxy.

### Browser protocol

1. Using an authenticated HTTP client,
   post `{"origin":"https://app.example.com"}`
   to `/v2/backups/{id}/events/ticket`. The origin must match the browser's
   `window.location.origin` and the server's allowlist. The response is
   `201 Created` with `{"ticket":"...","expires_in":30}` and `Cache-Control:
   no-store`. The grant is bound to the authenticated owner, backup, and
   origin. It can be reused for that scope until expiry; it is not single-use.
2. Connect to `wss://<nftbk-host>/v2/backups/{id}/events` and offer the
   `nftbk.backup-status.v1` and `ticket.<ticket>` subprotocols. Never place the
   ticket in the URL. nftbk validates the ticket before upgrading the
   connection and selects only `nftbk.backup-status.v1` in the response.
3. The read-only stream sends a current snapshot and then changes. A frame
   has `type: "backup.status"`, `backup_id`, `state`, `nft_count`,
   `captured_count`, `failed_count`, and `outputs_revision`. Refresh the
   authoritative REST representation when the frame arrives.
   `outputs_revision` also changes as linked archives or pin sets are added
   or change state, and as an archive's `progress_percent` advances, even
   when the parent backup does not change.
4. Keep normal REST reads available if the WebSocket is unavailable. If
   reconnecting, back off and request a fresh ticket. There is no event
   replay: each connection starts with the latest snapshot.

A session is limited to five minutes and the server pings idle connections
to detect disconnects. Each server process admits up to 32 sessions and
checks durable status every three seconds. Updates are snapshots, so
intermediate states between checks may be skipped.

## IPFS pinning

Content can be pinned through multiple providers. nftbk supports the
[IPFS Pinning Service API](https://ipfs.github.io/pinning-services-api-spec/),
the [Pinata API](https://docs.pinata.cloud/api-reference/introduction), and
the [Lighthouse API](https://docs.lighthouse.storage/how-to/pin-cid).

For Filebase settings, see [example_config.toml](../example_config.toml).

```toml
# Pin to Pinata
[[ipfs_pinning_provider]]
type = "pinata"
base_url = "https://api.pinata.cloud"
bearer_token_env = "PINATA_TOKEN"
```

To pin with Lighthouse, reference your Lighthouse API key in the environment.

```toml
[[ipfs_pinning_provider]]
type = "lighthouse"
base_url = "https://api.lighthouse.storage"
bearer_token_env = "LIGHTHOUSE_API_KEY"
```

Lighthouse queues CID pins for migration. nftbk tracks the migration request
and uses a unique file name to identify the resulting account file for status
checks and deletion.

Lighthouse file lookups search the account file list and stop at the first
match. A scan returns an error if it needs more than 100 pages of up to 2,000
files each or takes longer than 60 seconds.

Set the referenced token variables in your environment or `.env`. To enable
pinning in the CLI, pass `--pin-on-ipfs true` to `create` or `server create`.

## x402 payments

The server can require [x402](https://x402.org) micropayments for backup
generation. Enable payments with an `[x402]` section:

```toml
[x402]
asset_symbol = "USDC"                # Settlement asset (USDC supported today)
base_url = "https://localhost:8080"  # Public base URL echoed in 402 replies
recipient_address = "0x..."          # Wallet that receives payments
max_timeout_seconds = 300            # How long a quote remains payable

[x402.pricing]
archive_price_per_gb = "0.05"        # USDC per GB for archive downloads
pin_price_per_gb = "0.2"             # USDC per GB for IPFS pinning

[x402.facilitator]
url = "https://x402.org/facilitator" # Facilitator endpoint
network = "eip155:84532"             # Facilitator network id
```

When enabled, create a quote with `POST /v2/quotes`, wait until it is ready,
then pass its `id` as `quote_id` in `POST /v2/backups`. Use a stable
`Idempotency-Key` across the initial request and its x402 payment retry.

[caip2]: https://standards.chainagnostic.org/CAIPs/caip-2
