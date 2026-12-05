# mythic-beaconcrypt

An external Beaconcrypt cryptographic provider for Mythic 4.0 beta. Mythic owns transport, framing, application messages, callback routing, and the generic provider/storage APIs; this service implements the existing Beaconcrypt protocol and persists a separate server identity and one storage row per session for each Mythic operation through Mythic's opaque storage API.

This repository follows the [ExampleContainers](https://github.com/MythicMeta/ExampleContainers) layout: `config.json` selects the installable service in `Payload_Type/mythic_beaconcrypt`. That directory contains the Go module, Dockerfile, native build scripts, and runtime code. It consumes Beaconcrypt without changing its protocol, Rust implementation, Go bindings, or proof tree, and has no dependency on the Mythic server module or direct PostgreSQL access.

## Code layout

The generic startup, transport, and storage code began as a copy of the crypto-provider template proposed for ExampleContainers, at commit `0c6589ebc54223708c8ff54b08ce19cf849cfede` of [0xd6cb6d73/ExampleContainers](https://github.com/0xd6cb6d73/ExampleContainers). It has since changed here and is maintained as ordinary source in this repository; there is no runtime or build dependency on the template repository.

| Code under `Payload_Type/mythic_beaconcrypt` | Responsibility |
| --- | --- |
| `main.go`, `internal/service` | Generic startup, provider registration, and RPC dispatch |
| `internal/transport`, `internal/storage/client.go` | Generic SDK/AMQP integration and Mythic storage calls |
| `internal/wirecheck` | The provider's checks and limits for crypto provider API and storage messages |
| `internal/provider` | Beaconcrypt settings and construction of the protocol engine |
| `internal/engine`, `internal/native` | Beaconcrypt row storage over Mythic's storage API, request results, and the native-library adapter |
| `scripts/build-native.sh`, `scripts/beaconcrypt-releases.txt` | Beaconcrypt's pinned release archives and link preparation |

Provider-specific behavior belongs behind `internal/provider`, rather than in the generic transport or dispatch code.

## Compatibility

- Mythic's generic crypto-provider API v1 on `crypto-shim`, using plain JSON RPC and ordinary Mythic authorization-context headers, with the storage RPC's atomic multi-row `commit`.
- Mythic `crypto-shim` with request-scoped container identity. Storage uses Mythic's standard serial RPC dispatch.
- MythicContainer's [`crypto-provider` branch](https://github.com/0xd6cb6d73/MythicContainer/tree/crypto-provider) at `4cc80093d035e227e1345c6ab41da5733606ae6e`, which adds the external crypto provider message types to the [`Mythic-v4.0.0` branch](https://github.com/MythicMeta/MythicContainer/tree/Mythic-v4.0.0); consuming-container wire version `v1.5.0`.
- Beaconcrypt `v0.7.6`, Go module `github.com/0xd6cb6d73/beaconcrypt/go` at tag commit `f5ef4099a0201c5086b07006aaa34bbeeac8c27f`, pinned in `go.mod` and the matching native archive.

Beaconcrypt v0.7.6 provides the Go binding at the `/go` module path and requires a server ML-DSA-65 signature on registration responses. Registration uses CBOR wire version 3 and data frames use wire version 1. This provider uses the library's per-peer row storage (`RowServer`), whose rows use format version 2, with the native CGO backend and verified Linux release archives.

Mythic carries opaque provider bytes through its generic API, framing, and storage schema. The provider admits Beaconcrypt's fixed, inclusive 32 MiB limit on complete encoded frames. Application data must leave room for authentication and CBOR framing; the native library rejects an oversized outgoing frame before advancing its ratchet.

The Go module requires MythicContainer `v1.7.0-rc5` and replaces it with the `crypto-provider` commit above. Its `cryptoproviderstructs` package, imported as `wire`, declares the provider and storage message types. The provider checks those messages against Mythic's rules itself, in `internal/wirecheck`. The SDK does not yet have a crypto service registry or typed storage helpers. The provider registers custom context-aware SDK queues, starts them with `rabbitmq.Initialize` / `rabbitmq.StartServices`, and uses the SDK RPC API for sync and storage calls. The local adapter supplies the crypto messages and terminal failure handling around those APIs. The business RPC consumer uses bounded concurrent workers on the SDK-owned connection; lifecycle queues and outbound calls keep the SDK APIs. Fixed AMQP, HTTP/2, and gRPC dependency versions override older transitive versions from the SDK.

## Build and development

Install [pre-commit](https://pre-commit.com/#install), Go 1.26+ (the container build uses the Go release pinned in `Payload_Type/mythic_beaconcrypt/Dockerfile`), a C compiler, `curl`, `sha256sum`, `flock`, and `ripgrep`. Builds support Linux amd64 and arm64 and use the matching published Beaconcrypt archive. On Debian/Ubuntu, install the tools with `apt install build-essential curl coreutils util-linux ripgrep`. A Rust toolchain is not required.

```sh
make setup
make build
make test
make vet
```

`make setup` downloads and verifies the pinned native dependency and runs `pre-commit install` using `.pre-commit-config.yaml`. The hooks check staged Go source with `gofmt -d` and run `go vet ./...`; they never reformat or stage source automatically. Clones must run `make setup` to enable the hooks. Run `pre-commit run --all-files` to check the entire repository.

`scripts/build-native.sh` downloads the host's `gobinds` static archive from the exact Beaconcrypt GitHub release pinned in `go.mod`. `scripts/beaconcrypt-releases.txt` records each supported version, Rust target, asset name, and SHA-256. Every cache hit verifies the archive checksum. Downloads are checked before atomic publication under a cache lock; failed downloads leave the previous cache intact. An unlisted version or target fails explicitly and must be added with a verified release checksum. There is no source-build fallback.

The cache remains `.build/native-target/release/libbeaconcrypt.a` with a matching `module-version` file. `scripts/go.sh` uses this archive for cgo and refuses to run unless its SHA-256 is the pinned digest for the host. It checks with `scripts/build-native.sh --verify`, which uses the same manifest lookup and never downloads. The Go module cache is unchanged. The Docker build uses the same downloader and a C compiler, without a Rust toolchain. When replacing the archive at the same module version, run `go clean -cache` once before manual builds: Go does not track changes to external static libraries in its build cache. Fresh container builds already relink the downloaded archive.

GitHub Actions checks formatting, vet, race tests, `govulncheck`, and `golangci-lint`. Native archive preparation runs before analysis so cgo packages are included.

### Container images

Every branch and tag push builds Linux amd64 and arm64 images. After checks pass, each push to `main` automatically publishes a release named `v0.1.<workflow-run-number>`. The run number makes versions unique across overlapping pushes and stable across retries; numbers can have gaps because other branches and pull requests use the same workflow. A push containing several commits releases its tested tip. Other branch builds export an OCI archive on the runner without publishing it.

CI prepares a GitHub-signed commit that changes only `config.json`, preserving its other settings and setting `remote_images.mythic_beaconcrypt` to `ghcr.io/0xd6cb6d73/mythic-beaconcrypt:<version>`. It builds that exact commit, publishes the image, signs and verifies its multi-platform manifest digest with Cosign and GitHub OIDC, then creates the matching Git tag and promotes the configuration to `main`. Installation therefore uses an image that has already been published and verified. Before the first successful release, installation builds from source.

Release jobs queue instead of cancelling one another. If `main` advances during a build, its new code is preserved and only the published image reference is updated; an older release cannot replace a newer release's image reference. Rerunning a completed release verifies the existing image instead of rebuilding or moving its tag. Temporary release branches are removed after promotion; a failed attempt retains its candidate for the retry.

The workflow uses `GITHUB_TOKEN` for registry access and its GitHub-signed configuration commits. Those generated commits and tags do not trigger another push workflow, so publishing and signing run in the original `main` workflow. No signing-key secret is required. Repository, registry, and OIDC write permissions are scoped to the image job. Changes to the application remain ordinary developer commits; CI adds the release configuration commit with its Codex footer.

Manual tag pushes also build and publish after checks pass, but their committed `config.json` must already name that exact versioned image. Image tags and OCI version labels preserve Git tags exactly, including a leading `v`; no `latest` or shortened aliases are added. Git tags must fit the container tag format (1–128 letters, digits, underscores, dots or hyphens, starting with a letter, digit or underscore).

For a published tag, verify and pull the image with:

```sh
version=v0.1.42 # Replace with the published Git tag.
image="ghcr.io/0xd6cb6d73/mythic-beaconcrypt:$version"
cosign verify "$image" \
  --certificate-identity 'https://github.com/0xd6cb6d73/mythic-beaconcrypt/.github/workflows/ci.yml@refs/heads/main' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
docker pull "$image"
```

Automatic releases use the `main` workflow's certificate identity shown above. For a manual tag release, use the identity ending in `@refs/tags/$version` instead.

GHCR package visibility is configured separately from repository visibility. Log in to GHCR for private packages, or make the package public to allow anonymous pulls.

### Client integration tests

`make test-integration` runs actual Mythic components from a separate checkout, together with this provider and real Beaconcrypt Go clients. Mythic initializes its complete schema and migrations in a temporary PostgreSQL database. Registration and encrypted agent traffic pass through its real HTTP `/agent_message` endpoint, including staging, callback creation, UUID/base64 framing, provider RPCs, and PostgreSQL-backed state/result storage. It also checks two operations with separate identities and session rows, cross-operation rejection, and restart recovery.

The test checks four clients across two operations, authenticated staging and check-in, ordinary agent messages and replies, cached establishment retries, and continued communication after restarting the provider with the same live clients. It runs the production initializers, HTTP router, AMQP listeners, and PostgreSQL storage in the test process so ordinary process-local Mythic authorization contexts can be validated. The separate Poseidon integration suite uses the production Mythic server executable. The native client dependency is added only to a temporary test copy of Mythic; neither production module gains a dependency on the other.

Set these variables before running the target:

- `MYTHIC_SOURCE`: the root of a Mythic Git checkout containing the generic crypto-provider support.
- `MYTHIC_REF`: optional local commit/ref, default `crypto-shim`. The runner archives this committed source and reports its full SHA. Working-tree changes are excluded.
- `BEACONCRYPT_AMQP_TEST_URL`: an isolated RabbitMQ broker URL.
- `CRYPTO_PROVIDER_TEST_DSN`: a PostgreSQL URL for an isolated test instance. Its user needs `CREATEDB`; the test creates and drops a uniquely named database.

For example, from this repository with disposable test services already running:

```sh
MYTHIC_SOURCE=~/Mythic \
BEACONCRYPT_AMQP_TEST_URL='amqp://provider_test:transport-tests-only@127.0.0.1:5673/' \
CRYPTO_PROVIDER_TEST_DSN='postgres://mythic_test:mythic-integration-only@127.0.0.1:5433/mythic_test?sslmode=disable' \
  make test-integration
```

The target fails if source or service configuration is missing and disables Go's test cache. Temporary source, test module changes, processes, and databases are cleaned up. Original checkouts remain untouched. CI provisions PostgreSQL and RabbitMQ and runs this target in a dedicated step. CI checks out `0xd6cb6d73/Mythic` at `crypto-shim` and archives that checkout's exact `HEAD` commit. The branch must be published on our fork for GitHub to fetch it.

`make test` runs unit/native tests. `make test-transport`, with a broker URL, separately checks SDK queue ownership, concurrent RPC dispatch, and lazy creation of an operation's identity using a small test peer. The real Mythic client integration is `make test-integration`. No production credentials are required.

### Poseidon acceptance tests

This repository also owns the [Poseidon acceptance suites](integration/poseidon/README.md):
real payload builds, synchronized HTTP agents, transport retries, provider
restart, and installed HTTP/TCP tests covering every AESPSK/Beaconcrypt pairing.
Poseidon retains its agent, transport, builder, and sync component tests.

Run `make test-poseidon` with `MYTHIC_SOURCE`, `POSEIDON_SOURCE`,
`BEACONCRYPT_AMQP_TEST_URL`, and `CRYPTO_PROVIDER_TEST_DSN` set. Optional
`MYTHIC_REF` and `POSEIDON_REF` select committed revisions, both defaulting to
`crypto-shim`; the runner reports their exact SHAs and uses this provider checkout.
The test environment needs a writable `/build`, matching Poseidon's normal
builder. Full setup, installed-stack commands, and evidence/cleanup behavior are
documented with the suites.

## Persistence with Beaconcrypt v0.7.6

The provider uses Beaconcrypt's `RowServer`, which keeps one row per peer plus a few shared rows, and stores those rows in Mythic through the storage RPC (`load`, `commit`, `get_result`). Each message reads and writes only its own peer's row, so its storage cost does not grow with the number of sessions.

| Library operation | Rows read | Rows written |
| --- | --- | --- |
| Open or seal | the peer's row (about 820 bytes) | that row |
| Rejected message | the peer's row, or none | nothing |
| Registration, acceptance | the registration's replay marker (absent) | the marker |
| Registration, completion | the allocator, the new peer's row (absent) | both |
| Creating an operation's server | identity and allocator (absent) | both |
| Opening it | identity | nothing |
| Profile for an open server | identity | nothing |

A store adapter implements the library's `RowStore` over Mythic storage. `Load` calls `load` and records the row's revision, or that it was absent. `Store` buffers, and refuses a row the transaction did not read. `Commit` sends one Mythic `commit` that expects every row read at its recorded revision (or absent), writes the buffered rows, and saves the request's result. `Rollback` discards. A transaction that writes nothing and has no result sends nothing. Storage calls are authorized by the current request's context; the library's callbacks take no context, so the adapter is bound to the request for the duration of each server call.

Library keys are binary. Each becomes the state ID `bc/` followed by the key in unpadded base64url, which fits Mythic's 256-character state ID rules for keys up to 189 bytes; the longest library key, a replay marker, is 117 bytes. All rows are in the `BEACONCRYPT_NAMESPACE` storage namespace.

Each Mythic operation has its own server, opened on its first request and created on its first `prepare_profile`. Its lineage is SHA-256 over the namespace, `BEACONCRYPT_SERVER_KID` and the operation ID, so its rows are found again after a restart without any index record. Changing either setting starts new identities.

Every request first calls `get_result` and returns a saved result for an identical earlier request, or `request_conflict` for a reused request ID with different input. Otherwise the native step runs inside the library's `Transaction` (`RegistrationTransaction` for `begin_session`) and its result is saved in the same Mythic commit as the rows it changed, so a result exists exactly when its state change does:

- `open` and `seal` results are saved against the peer's row.
- `begin_session` results are saved against the identity row, which exists before any registration.

`begin_session` returns the new peer's row as the session's `state_id` and `peer:<key ID>` as its `session_ref`. Mythic stores both and sends them back on every `open` and `seal`; the provider keeps no per-operation session or profile record. `prepare_profile` returns the same material for every profile of an operation, so it stores nothing beyond the identity.

## Configuration and operation creation

Use a backend containing the generic provider migration and RPC handlers,
including request-scoped container authorization. RPC bodies are ordinary JSON.
Mythic sends its normal transient authorization-context token in the AMQP header;
the provider forwards that context for storage calls. Mythic binds the context to
the registered provider and derives storage ownership from that identity.
Mythic validates the context only when a storage call presents it, so a request
is answered successfully only once Mythic has accepted one of its storage calls.
A profile for an operation whose server is already open therefore still loads
the identity row. A request whose storage calls are refused leaves no record in
the provider.

The request context exists only while the crypto request is in flight. Tokens
are excluded from durable request digests, rows, and retained results. The
provider does not retain operator credentials from container startup messages.

Set `RABBITMQ_URL` to the Mythic AMQP URL, or supply `RABBITMQ_PASSWORD` with optional `RABBITMQ_HOST`, `RABBITMQ_PORT`, `RABBITMQ_USER`, and `RABBITMQ_VHOST`. Defaults match the container SDK: `mythic_rabbitmq:5672`, user `mythic_user`, vhost `mythic_vhost`. The pinned SDK only supports AMQP; AMQPS is rejected. A link-local IPv6 host may carry a zone, written `[fe80::1%25eth0]` in the URL. The SDK rebuilds the URL from its parts and logs it, password included, when it cannot parse it, so an address it would not reproduce exactly is refused at startup with an error that does not repeat it. Broker confidentiality therefore requires a protected network or an external secure tunnel. Avoid printing credential-bearing environment values.

Start the service without a separate initialization command:

```sh
export RABBITMQ_URL='<Mythic broker URL>'
Payload_Type/mythic_beaconcrypt/.build/mythic-beaconcrypt
```

The first authenticated `prepare_profile` request for an operation creates its
server identity. Later builds in the same operation reuse that identity.
Registrations and messages only open an existing identity; they cannot create a
replacement when it is missing. Startup and capability discovery read and write
no state. Keep `BEACONCRYPT_NAMESPACE` and `BEACONCRYPT_SERVER_KID` stable across
restarts: they select the operation's rows.

For installation, run from the Mythic checkout:

```sh
./mythic-cli install folder ~/mythic-beaconcrypt
```

The installer uses `Payload_Type` as the service bundle location; this provider registers as a crypto consuming service. Mythic supplies the standard `RABBITMQ_*` values. The included optional override sets the provider name and runtime restrictions:

```sh
docker compose -f docker-compose.yml -f ~/mythic-beaconcrypt/compose.provider.yaml.example \
  up -d --no-deps mythic_beaconcrypt
```

Mythic and its storage RPC handlers must already be running. If using the optional override, include it on subsequent Compose operations too, including after Mythic regenerates its configuration.

The image contains an empty `.env` beside its binary because SDK initialization requires that file. Provider-specific settings are read from the process environment; copying the repository's `.env.example` alone does not load them.

The service needs one active replica per registered provider. It binds exclusive AMQP consumers before accepting requests, so a duplicate process cannot take requests during startup. Broker loss or an uncertain SDK transport timeout ends the process; the Compose restart policy starts a fresh worker, which opens each operation's server as requests arrive. A single request cannot end it: one published without `reply_to` is acknowledged and dropped before it runs, and a reply the broker cannot route is lost for that request only; Mythic sends the request again after its reply wait. SDK retries can repeat an identical storage request after an uncertain publish; durable request digests and operation results provide reconciliation.

Select `provider:beaconcrypt:beaconcrypt` in a Mythic crypto parameter. The
worker advertises one scheme, `beaconcrypt`, which names the server protocol.
The agent's client implementation is the payload type's own build choice; for
Poseidon, the `beaconcrypt_backend` build parameter selects `native` or `wasm`.
A new client backend therefore needs no provider release. A custom `BEACONCRYPT_PROVIDER_NAME` changes the middle component and must match the registered consuming-service name. Payload builders and agents must support this qualified provider selection.

## Agent protocol

Profile preparation returns JSON build material as opaque `agent_config` bytes, projected by Mythic as base64 `provider_config`:

```json
{"version":2,"server_kid":"0","server_public_key":"<base64 public key>","server_mldsa_public_key":"<base64 ML-DSA-65 public key>"}
```

`version` identifies this material together with the wire protocol it belongs to. It changes with every Beaconcrypt release whose agents cannot talk to a provider built on another release. A builder accepts exactly the value it was built for and refuses any other, so a mismatched provider and agent fail at build time instead of at the agent's first check-in.

`server_mldsa_public_key` is the 1,952-byte ML-DSA-65 key that beacons pin beside the identity key to authenticate the registration response; pass both keys to `NewBeacon`.

The material contains no private identity or ratchet state. Builders read it from `provider_config`; the builder's `enc_key` and `dec_key` fields are null.

The initial body is a plaintext staging request, inside Mythic's payload UUID/base64 framing:

```json
{"action":"staging","session_id":"<client correlation>","data":"<base64 GenerateRegistration bytes>"}
```

The provider accepts the registration and completes it with authenticated initial JSON containing `action: staging`, `status: success`, the supplied next UUID, and the exact session ID. Its outer reply contains `action`, `uuid`, `session_id`, and base64 registration `data`. Clients must validate the authenticated initial message before adopting the new UUID. Subsequent check-in/callback bodies use the same live Beaconcrypt client session; Mythic keeps its normal application messages and UUID transition.

Before native decryption, a bounded deterministic CBOR parser checks that the advertised sender matches the routed session. Native authentication remains authoritative, and the returned authenticated sender is checked again.

## Persistence and failure behavior

Each request runs in a lane. The requests for one session share a lane, because a message step reads and writes only that session's row. An operation's profile and registration requests share another lane, because every registration writes the operation's key allocator row: registrations that ran at once would conflict in storage, and their agents would have to register again. Requests in one lane run one at a time. Different lanes, of one operation or of different operations, run in parallel on the provider's bounded concurrent consumer, each request on a native row server that no other request uses meanwhile. An operation keeps up to 8 such servers open between requests; a request that finds none idle opens one, which costs one more storage load. Every commit still checks each row its step read, so lanes order the work but correctness does not depend on them. Mythic's storage RPC consumer keeps its standard serial dispatch, so a slow storage request can delay storage requests of every lane and operation, and frames sent to one session still compete with other sessions for storage calls.

A request waits for its lane for at most half of `BEACONCRYPT_RPC_TIMEOUT` and never more than 5 seconds (5 seconds with the default), which leaves at least the other half for its own storage calls and native step. The 5-second cap matters because Mythic waits 10 seconds for each reply and then sends the request again: a refusal sent any later would not be seen. The provider serves 32 requests at once and a waiting request holds one of them, so at most 16 requests wait in total, at most 8 within one operation and at most 4 within one lane. A request whose lane is free never waits, however busy the other lanes of its operation are; frames sent to one session, forged or not, wait only behind each other and take at most 4 of the places to wait. A request still waiting after its limit, or one that finds no place to wait, fails with code `busy` and outcome `unresolved`. It has read no storage and touched no session. Mythic keeps a reply that it could not seal and sends the same seal request when the agent retries, and an agent resends a frame that was not opened, so load beyond what one lane can serve appears as `busy` failures in Mythic's event log and as slower callbacks, not as lost state.

An authenticated request cannot reach another operation's rows. A session's `state_id` must name the row the native step actually reads: a state ID of another session, or of another operation's lineage, is refused and nothing is committed. A saved result is returned only for a request with the same digest, which covers the operation, so one operation never receives another's result.

No ciphertext or plaintext is released before the commit that records it. Commit outcomes:

- **Applied.** The saved result is returned. Replays return it with the current transient authorization context.
- **A saved result already exists** for the request ID and digest, for example from a duplicate retry. The commit changes nothing and the saved result is returned.
- **An expectation failed**: another writer changed the session's row. Nothing was applied; the step runs again from a fresh read, up to three times, then fails as `unresolved`.
- **Uncertain**, such as a lost acknowledgement. The provider reconciles through `get_result` and returns the saved result if the commit applied; otherwise the request fails as `unresolved`, and Mythic's retry of the same request runs it once. A delayed duplicate of the first commit cannot apply twice, because Mythic checks the saved result before the expectations.

A native step whose commit fails leaves nothing durable: the library releases no output and the next request reads the stored row again. No session is fenced after a failure.

A rejection that changes nothing, such as a replayed or corrupted frame, an unknown peer, or an oversized message, is returned without a commit. A seal that consumes a key without producing a usable message is saved as a `rejected` failure together with its state change, and the session continues.

Registration commits twice: acceptance writes the replay marker, then completion writes the allocator and the new peer's row with the result. A registration interrupted between the two, or whose completion fails, leaves its marker. Its retry, under the same or a new request ID, is refused with the definite `rejected` failure `registration_refused`, and writes nothing; the agent must register again with a fresh registration. When the provider knows acceptance committed but completion did not, it returns `registration_failed`, also `rejected`, without waiting for a retry.

Request idempotency comes from Mythic's storage result journal. Mythic enforces retention: it deletes saved results once they are older than the advertised `result_retention_seconds` (default 86,400, set with `BEACONCRYPT_RESULT_RETENTION_SECONDS`). The value must be from 300 to 2,147,483,647, and the provider refuses to start with any other. Mythic rejects a registration that advertises a value outside that range: 300 seconds is the lease of a callback exchange, during which Mythic may repeat a request and needs its saved result, and Mythic's retention job reads the value as a 32-bit integer. A request whose result has been deleted is new input. Replayed ciphertext is then refused by the ratchet and a replayed registration by its replay marker, both without a commit; a repeated seal produces a fresh record.

The provider does not limit the number of sessions in an operation, and nothing reclaims a session.

The message limit is fixed at 32 MiB and advertised as `max_message_bytes`. Agents enforce the same library constant before encrypting; the limit is not configurable, because an agent cannot learn a lower deployment limit. It is a complete encoded-frame bound, not a 32 MiB application-plaintext allowance: authentication, CBOR framing, and any Mythic task or P2P envelopes also consume space. Durable results allow 64 MiB for JSON/base64 encoding of a maximum-size frame. Structural registration preflight rejects malformed frames before the native acceptance step, which therefore writes no marker; cryptographic validation stays in Beaconcrypt.

Other optional settings are `BEACONCRYPT_NAMESPACE`, `BEACONCRYPT_SERVER_KID`, and `BEACONCRYPT_RPC_TIMEOUT` (1–30 seconds).

The end-to-end matrix covers delegated TCP P2P sessions through polling HTTP egress, with AESPSK or Beaconcrypt independently on either hop. Provider operation results and incoming provider-session exchanges retain their retry handling. AESPSK egress uses Mythic's existing delivery semantics; a lost enclosing reply can lose delegated task delivery. Push processing, delegated task collection, and transport queues use upstream Mythic behavior; the current matrix does not verify push transports. The provider's protocol and native library are unchanged. Restoring an older copy of Mythic's database rolls session rows back; Beaconcrypt cannot detect that, so a restored database requires a deliberate identity and session recovery procedure rather than an ordinary restart under old session references.
