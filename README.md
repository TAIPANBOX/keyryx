<div align="center">

# keyryx - key custody and a witness for the record

**Keys that never sit beside the code that uses them, and somebody outside the
writers who saw the record when it was written.**

[![CI](https://github.com/TAIPANBOX/keyryx/actions/workflows/ci.yml/badge.svg)](https://github.com/TAIPANBOX/keyryx/actions/workflows/ci.yml)
![Go](https://img.shields.io/badge/go-1.27-00ADD8.svg)
![tests](https://img.shields.io/badge/tests-362-brightgreen.svg)
![License](https://img.shields.io/badge/license-Apache--2.0-blue.svg)
![Status](https://img.shields.io/badge/runtime%20dependencies-2-blue.svg)

<img src="docs/architecture.svg" alt="keyryx architecture: four kinds of consumer that policy grants a key (approval tokens, record seal roots, the delegation token key and producers' checkpoint keys) reach keyryx custody, which signs on request, certifies delegated keys and publishes key sets with an overlap; a separate keyryx witness process reads the record read-only and keeps its own signed log; verifiers cache the published key sets and nothing calls keyryx on a request path" width="960">

</div>

keyryx holds the signing keys that the stack's approval, record-seal and
delegation services sign with, and it certifies the short-lived keys that
high-rate signers make for themselves. A second role, run as its own process,
reads the record without writing to it, checks that every byte it saw is still
there, and signs what it saw into a log of its own. Neither role is on a
request path.

Part of the TAIPANBOX agent-governance stack. Two roles in one binary, never in
one process:

- **custody** holds signing keys and signs low-rate statements on request
  (human approval tokens, record seal roots, audit manifests); certifies the
  short-lived keys of high-rate signers (the delegation service's token key, each
  producer's stream checkpoint key); publishes key sets with an overlap, so a
  rotation is never an outage.
- **witness** reads the record read-only, checks that every byte it saw
  before is still there, attests to what it sees, and keeps its own
  append-only Merkle log, its tree heads signed with ECDSA P-384 and ML-DSA-65
  side by side, so what it signed today still verifies after classical
  signatures are retired.

## Where this fits in the stack

keyryx sits beside the request path, not on it. Enforcement points and agents
never call it per request. Verifiers cache the key sets it publishes and keep
verifying when it is down, and the witness reads the record and never writes
to it.

```mermaid
flowchart TB
  WX["Wardryx: approval tokens"] -->|"signs on request"| KC
  TR["Trailryx: record seal roots and manifests"] -->|"signs on request"| KC
  VX["Vouchryx: delegation token key"] -->|"certifies its key"| KC
  PR["Producers: stream checkpoint keys"] -->|"certifies their keys"| KC
  KC["keyryx custody: holds keys, signs, publishes key sets"] -.->|"key sets, cached"| VER["Verifiers: enforcement points and auditors"]
  KW["keyryx witness: reads the record, read-only"] -->|"reads streams and sealed manifests"| REC[("Event bus and trailryx records")]
  KW -->|"asks for the statement of a checkpoint key"| KC
  KW ==>|"signed log and findings"| AUD["Auditors: keyryx verify, offline"]
```

## What it is not

- **Not on any request path.** No enforcement point waits on it to decide
  anything. Verifiers cache what it publishes and keep verifying when it is down.
- **Not a decision point.** It signs what a consumer that was granted a key asks
  it to sign, and judges nothing else.
- **Not an identity provider for agents**, and **not a holder of provider keys**.
- **Not a metered service.** Nothing in it calls a paid API. A cloud key
  management adapter is a later option, decided by the operator, never a default.

## Status

- [x] Custody signs on request for the consumers a policy grants, and writes the
  line for each signature to its use log before it answers
- [x] Custody certifies a delegated key only after its consumer proves it holds
  the key
- [x] Key sets are published with an overlap, and a revoked key is never published
- [x] The witness reads streams, checkpoints and trailryx sealed manifests
  read-only, and reports rewrites, truncations and missing roots
- [x] The witness keeps its own RFC 9162 log, with tree heads signed by ES384 and ML-DSA-65
- [x] `keyryx verify` checks a witness log and its streams, offline
- [x] Releases v0.1.0 (2026-10-18), v0.1.1 (2026-10-19), v0.1.2 (2026-10-19), v0.1.3 (2026-10-26), v0.1.4 (2026-11-07), v0.1.5 (2026-11-12), v0.2.0 (2026-11-25), v0.2.1 (2026-12-02), v0.2.2 (2026-12-19), v0.2.3 (2026-12-25) and v0.2.4 (2026-12-30) are published as `ghcr.io/taipanbox/keyryx:v0.1.0`, `ghcr.io/taipanbox/keyryx:v0.1.1`, `ghcr.io/taipanbox/keyryx:v0.1.2`, `ghcr.io/taipanbox/keyryx:v0.1.3`, `ghcr.io/taipanbox/keyryx:v0.1.4`, `ghcr.io/taipanbox/keyryx:v0.1.5`, `ghcr.io/taipanbox/keyryx:v0.2.0`, `ghcr.io/taipanbox/keyryx:v0.2.1`, `ghcr.io/taipanbox/keyryx:v0.2.2`, `ghcr.io/taipanbox/keyryx:v0.2.3` and `ghcr.io/taipanbox/keyryx:v0.2.4`
- [x] A consumer in another repository asks for and renews delegated keys: vouchryx v0.5.0 and later, with `VOUCHRYX_SIGNER=keyryx` (see Limits)
- [ ] A pack built from a real witness run carries the witness's attestation (see Limits)
- [ ] A cloud key management adapter (not planned: it is metered, and the operator decides)

The limits of each claim are in [Limits](#limits).

## Install

Pull the published image, or build from source (Go 1.27 or later).

```sh
docker pull ghcr.io/taipanbox/keyryx:v0.2.4
```

The image is static and distroless, runs as uid 65532, and its entrypoint is
the `keyryx` binary, so the role is its first argument: `custody` or `witness`.
The variables and files are the ones in [Configuration](#configuration). The
data directory must be writable by that uid, and the root key file readable by
it alone.

```sh
go build -o keyryx ./cmd/keyryx
./keyryx version
KEYRYX_DATA=/var/lib/keyryx KEYRYX_ROOT_KEY_FILE=/run/secrets/keyryx-root \
  KEYRYX_POLICY=/etc/keyryx/policy.json \
  KEYRYX_EVENTS=/var/lib/agent-stack/events/keyryx-custody.ndjson ./keyryx custody
KEYRYX_WITNESS_DATA=/var/lib/keyryx-witness KEYRYX_WITNESS_ROOT_KEY_FILE=/run/secrets/keyryx-witness-root \
  KEYRYX_WITNESS_EVENTS=/var/lib/agent-stack/events ./keyryx witness
```

## Verify the image

Check the build provenance of a release before running it:

```sh
gh attestation verify oci://ghcr.io/taipanbox/keyryx:v0.2.4 -R TAIPANBOX/keyryx
```

Each release carries a build-provenance attestation and an SBOM. v0.1.0 carries
no cosign signature; v0.1.1, v0.1.2, v0.1.3 and v0.1.4 carry one, in the legacy cosign format. The
keyless cosign check in [SECURITY.md](./SECURITY.md#verifying-a-build) passed against
v0.1.4 on 2026-11-07, with cosign v3.1.3 and `--new-bundle-format=false`. The measured results are in
[VALIDATION.md](./VALIDATION.md).

## Security

The defaults protect the keys. Each one is a test or an invariant in
[CLAUDE.md](./CLAUDE.md).

- **A refusal starts nothing.** A missing or malformed variable, a root key file
  that anyone but its owner can read, or a policy that does not parse each stops
  the start with exit code 2 and names what is wrong. A refusal answers its
  status only; the reason goes to the operator's log.
- **Custody and the witness never share.** The witness refuses custody's data
  directory, root key file and key. The launcher runs each role under its own
  uid and volume; this repository can refuse a shared path or key, not choose a uid.
- **No signature without its log line.** A signature or a key statement is
  answered only after its line on the use log has reached the disk.
- **A revoked key stays revoked.** It is never published and never signs, not
  after a restart either.
- **Stored records are authenticated.** Each key and statement record carries a
  MAC. A record whose MAC does not hold is treated as revoked, is not used, and
  raises an alarm.
- **Each consumer authenticates one way.** A consumer has a socket, a key digest
  compared in constant time, or a projected service-account token. Nothing
  resolves to a default consumer.
- **Rotation and revocation happen on the machine.** No admin route and no
  admin key exist over the network. An operator runs `keyryx admin` against the
  admin socket in custody's data directory, as root or as custody's own user,
  and the kernel's record of who connected decides. Each change is announced on
  the bus as `key_rotated` or `key_revoked`.
- **No outbound call by default.** No time-stamping authority is called unless
  `KEYRYX_WITNESS_TSA_URL` names one.
- **No delegated private key is held.** Custody holds the public half of a
  delegated key and never its private half.
- **Pinned base images, non-root image.** The base images are pinned by digest,
  and the image runs as uid 65532.

To report a vulnerability, see [SECURITY.md](./SECURITY.md).

## Custody

### What custody holds

- **A root key**, 32 random bytes as 64 hex characters in a file nobody but
  its owner can read (a host file, or a Kubernetes Secret mounted with
  `defaultMode: 0400`). A file its group or other users can read refuses the
  start.
- **Keys** of three algorithms: ES256, ES384 and ML-DSA-65 (FIPS 204, Go
  1.27's `crypto/mldsa`). Each is stored as one file under
  `KEYRYX_DATA/keys/<name>/`, its private half wrapped with AES-256-GCM under a
  key derived from the root key and bound to the key's name, id and
  algorithm. A record moved, edited or swapped refuses the start.
- **A state MAC on every record**, under another key derived from the root
  key: a key's state (active, next, retired, revoked) and its dates, and a
  statement's revocation, are custody's own word. A record whose MAC does not
  hold is treated as revoked, never published or used, and raises an alarm:
  on stderr and on the use log at every start, and in `GET /v1/state`, until
  an admin revokes the key it names.
- **A delegation root**, two keys of one generation, ES384 and ML-DSA-65, in
  the store's reserved `keyryx.` name space. It signs key statements and
  nothing a request chose.
- **Key statements**, one file per certified key under
  `KEYRYX_DATA/statements/<name>/`, each verified under the root at every
  start. Custody never holds a delegated key's private half.
- **Retirements**, one file per retired key under
  `KEYRYX_DATA/retired/<name>/`, each under the same state MAC.
- **A use log**, `KEYRYX_DATA/use.ndjson`: one line per signature, key
  statement, rotation, revocation and retirement, each naming the SHA-256 of the
  line before it. A signature or a statement is answered only after its line reached
  the disk. The log holds the digest of what was signed, never the statement.

### The surface

| route | who | what |
|---|---|---|
| `GET /healthz` | anyone | liveness |
| `GET /v1/state` | anyone | the role, the version, each key's active and next key id, `alarms`: every state on disk custody could not vouch for and every revocation not yet on disk (`revocation_not_durable`), and `unannounced`: admin changes the bus has not heard of yet |
| `GET /v1/keys` | anyone | the inventory: every key id, its algorithm, its state and its dates, revoked ones included; never a private member |
| `GET /v1/jwks/{name}` | anyone | the key set a verifier caches: for a held key its active, next and retired keys; for a delegated name every key certified for it and not retired, up to its `not_after` plus the overlap; for `keyryx.delegation-root` both halves of the root; never a revoked key |
| `GET /v1/statements/{kid}` | anyone | `{"statement", "revoked_at"}`: the statement that certified a delegated key, and when it was revoked (0 when it was not) |
| `POST /v1/keys/{name}/sign` | a consumer granted `sign` on `{name}` | body `{"statement_b64", "purpose"}`, a statement of at most 4 KiB; answer `{"alg", "kid", "signature_b64", "public_key_b64"}` |
| `POST /v1/keys/{name}/challenge` | a consumer granted `delegate` on `{name}` | answer `{"challenge", "expires_at"}`: random, for this consumer and name, answerable once within a minute |
| `POST /v1/keys/{name}/delegate` | a consumer granted `delegate` on `{name}` | body `{"jwk", "challenge", "proof_b64", "lifetime_s"}`; answer `{"statement", "kid", "not_before", "not_after"}` |

Rotation and revocation are not on that surface. They are served on the admin
socket alone, `KEYRYX_DATA/admin.sock`:

| route | who | what |
|---|---|---|
| `POST /v1/keys/{name}/rotate` | root or custody's user, on the admin socket | creates the next key, published now, signing after `KEYRYX_PUBLISH_AHEAD`; for `keyryx.delegation-root`, both halves together, and a rotation that stopped after one half is completed by the next call |
| `POST /v1/kids/{kid}/revoke` | root or custody's user, on the admin socket | takes a key id out of every key set at once, held or delegated; revoking the active held key promotes the next one, or makes a fresh one |

### Public copies for a reader on the machine

With `KEYRYX_STATEMENTS_DIR` set, custody keeps two kinds of file there, both
public:

- `delegation-root.jwks.json`: the delegation root's key set, the bytes
  `GET /v1/jwks/keyryx.delegation-root` serves;
- `<kid>.json`: `{"statement": ..., "revoked_at": ...}` for every delegated
  key, as `GET /v1/statements/{kid}` serves them.

Each file is replaced atomically. A revocation and a change of the root are
written as part of the admin change, which answers 503 if the copy failed (the
change stands, and the copy is tried again); a certification is copied a
moment after its answer. Mount the directory read only into the reader.

### Rotating and revoking

```sh
keyryx admin rotate wardryx-approval
keyryx admin revoke <kid>
```

`keyryx admin` reads `KEYRYX_DATA`, the variable custody itself reads, and
talks to `KEYRYX_DATA/admin.sock`. In custody's container it needs nothing
more, for example `docker compose exec keyryx keyryx admin rotate
wardryx-approval`. `<kid>` is the key id as `GET /v1/keys` names it; an
ML-DSA-65 key's begins with `mldsa65:`. It opens neither the store nor the root key. A refusal
prints its status only; the reason is in custody's log.

Who is served:

- The socket lives in the data directory, which custody holds at mode 0700,
  and is itself mode 0600.
- Custody reads the uid of the process at the other end from the kernel
  (`SO_PEERCRED`) and serves root and its own uid only.
- Custody's own uid can already read the root key and the data directory, so
  serving it grants nothing new. In a container, a command runs as the image's
  user unless it is started as root, so whoever may run a command in custody's
  container may rotate.
- The answer goes one request to a connection. Peer credentials are read on
  Linux only; on any other platform every admin request is refused.

Each change is announced on the bus (`KEYRYX_EVENTS`) as an agent-event from
source `keyryx` under `agent://keyryx.internal/custody`:

- `key_rotated` (info) carries `name`, `kid` (the new key), `previous_kid` and
  `alg`. Revoking an active key with no next key announces the fresh key that
  replaces it, from the revoked kid.
- `key_revoked` (high) carries `name`, `kid` and `alg`.

A consumer's own renewals and retirements are not announced. The announcement
goes through an outbox in the data directory, `announce.ndjson`, so an
answered change never waits on the bus's lock and is delivered after a
restart if the bus was down. Delivery is at least once. A change whose
announcement could not be queued answers 503 and stands; asking again
announces it. The stream's directory must exist when custody starts;
custody opens the stream itself from its delivery loop, so a writer holding
the stream's lock delays announcements, never custody's start.

ECDSA signatures are fixed-width `R || S` over SHA-256 (ES256) or SHA-384
(ES384), as in JWS. Key ids are RFC 7638 thumbprints for EC keys and
`mldsa65:` with the base64url SHA-256 of the public key for ML-DSA. A refusal
answers its status and nothing else; the reason is in the operator's log.

### Delegated keys

A high-rate signer (the delegation service's token key, a producer's stream
checkpoint key) generates its own key and keeps it in memory. To have it
certified:

1. it asks `POST /v1/keys/{name}/challenge`;
2. it signs, with the key being certified, the bytes
   `keyryx/delegate/v1 NUL <name> NUL <consumer> NUL <kid> NUL <challenge>`
   (`kid` the key's RFC 7638 thumbprint; ES256 or ES384, `R || S`);
3. it sends `POST /v1/keys/{name}/delegate` with its public JWK, the
   challenge, that proof and the life it wants, from ten minutes to the name's
   `max_lifetime`.

<img src="docs/delegation.svg" alt="Delegated keys in five steps: a consumer holds a key in memory, custody sends it a random challenge answered once, the consumer's proof is its key's signature over the challenge and the name, custody answers with a statement signed under both halves of the delegation root, and verifiers cache the key until its not_after" width="960">

The answer is a **key statement**: a JWS in the General JSON Serialization,
one payload and exactly two signatures, the ES384 and the ML-DSA-65 halves of
the delegation root. The payload's claims are `v` (1), `iss` (`keyryx`),
`name`, `owner` (the consumer), `kid`, `jwk`, `not_before`, `not_after`,
`issued_at`, `jti` and `roots` (both halves' key ids), all required and no
other accepted. The ES384 half is also a compact JWS
(`protected.payload.signature`) any ES384 verifier checks against
`/v1/jwks/keyryx.delegation-root`.

The key is then in `/v1/jwks/{name}` until its `not_after` plus the name's
overlap. A renewal asked while another key of the name is still valid a
publish-ahead time from now starts that time later, so a verifier that caches
the key set holds the new key before it signs anything. A key id is certified
once; a revoked one is never published or certified again, and neither is a
key certified under a root key since revoked. At most four keys of one name
are live at once.

A consumer keeps its key in memory, so a restart makes a new one, and the keys
of the processes before it stay live with nobody holding them. At the bound a
new key of an owner retires that owner's oldest key, once the next key has been
signing for the name's overlap: no token the old key signed can still be alive
then, as long as the overlap is at least the life of the longest token. Until
that moment the new key is refused with `409`, and the consumer asks again. A
retired key leaves the key set at once and reads `retired` in `/v1/keys`. It is
not revoked: its statement stands, and what it signed in its life still verifies
at a witness. The retirement is a `retire` line on the use log and a record of
its own under `retired/` in the data directory, so a rollback to an older
release reads the statements as they were. This takes one signing process per
owner of a name, which is what both launchers run. `labs/five-starts` plays five
starts of a real vouchryx against a real custody.

### Who is asking

Each consumer in the policy authenticates exactly one way:

- **`socket`**: a unix socket of its own, `KEYRYX_SOCKET_DIR/<socket>/keyryx.sock`.
  The operator makes that directory for the consumer, with no permission for
  other users; whoever can enter it is that consumer, and nothing sent over it
  can claim to be another.
- **`key_digest`**: a bearer key over TCP, configured as `sha256:<64 hex>` of
  the key. The service never holds the key itself and compares digests in
  constant time.
- **`k8s`**: a Kubernetes projected service-account token over TCP, verified
  against the cluster's published keys (the algorithm taken from the key, never
  from the token), for exactly this service's audience, at most an hour long,
  bound to one service account.

### Configuration

| variable | required | what |
|---|---|---|
| `KEYRYX_DATA` | yes | the data directory, mode 0700 |
| `KEYRYX_ROOT_KEY_FILE` | yes | the root key file |
| `KEYRYX_POLICY` | yes | the policy file (below), at most 1 MiB |
| `KEYRYX_ADDR` | no | where to listen over TCP; default `127.0.0.1:4340` |
| `KEYRYX_SOCKET_DIR` | once a consumer uses `socket` | the parent of each socket consumer's directory |
| `KEYRYX_K8S_ISSUERS` | once a consumer uses `k8s` | one `issuer\|audience\|jwks-file` per line or comma |
| `KEYRYX_EVENTS` | yes | custody's own event stream on the bus, an absolute path, for example `/var/lib/stack/events/keyryx-custody.ndjson`; every rotation and revocation is announced there. Not `keyryx.ndjson`, the witness's stream, and not inside `KEYRYX_DATA`. Custody writes it only as a regular file with one link owned by its own uid: a launcher pre-creates it for custody's uid, or custody creates it in a directory it owns |
| `KEYRYX_STATEMENTS_DIR` | no | a directory of custody's own (owned by its uid, writable by nobody else, apart from `KEYRYX_DATA` and the bus) where it keeps public copies of the delegation root's key set and of every delegated key's statement and revocation, for a reader on the machine that may open no connection, such as heraldyx's checkpoint gate |
| `KEYRYX_ADMIN_KEYS` | must be unset | no longer read as keys: set to anything but empty, it refuses the start, because rotation and revocation are on the admin socket |
| `KEYRYX_PUBLISH_AHEAD` | no | how long a next key, or a renewed delegated key, is published before it signs; default `15m`, one minute to one day |

Anything missing or malformed refuses the start with exit 2 and names the
variable. The policy file:

```json
{
  "version": 1,
  "keys": [
    {"name": "wardryx-approval", "alg": "ES256"},
    {"name": "trailryx-root", "alg": "ML-DSA-65"},
    {"name": "vouchryx-token", "alg": "ES256", "mode": "delegated",
     "max_lifetime": "72h", "overlap": "10m"}
  ],
  "consumers": [
    {"name": "wardryx", "auth": {"socket": "wardryx"},
     "grants": {"wardryx-approval": ["sign"]}},
    {"name": "record-seal", "auth": {"key_digest": "sha256:<64 hex>"},
     "grants": {"trailryx-root": ["sign"]}},
    {"name": "vouchryx", "auth": {"key_digest": "sha256:<64 hex>"},
     "grants": {"vouchryx-token": ["delegate"]}}
  ]
}
```

A key is `held` (the default: custody holds it and signs with it) or
`delegated` (ES256 or ES384; custody certifies a key its consumer holds, for
at most `max_lifetime`, from ten minutes to a week, and publishes it for
`overlap` after, default ten minutes). An unknown field, a duplicate, a grant
of an undeclared key, `sign` on a delegated key or `delegate` on a held one,
a name starting `keyryx.`, or a consumer with no way in or two refuses the
start.

## The witness

A separate process, with its own data directory, its own root key and its
own key: the witness refuses custody's directory, key file or key as its own.
Every `KEYRYX_WITNESS_INTERVAL` it reads, read-only:

- **every stream** (`*.ndjson`) in `KEYRYX_WITNESS_EVENTS`. It keeps the bytes
  it has read and their SHA-256, the same `prefix` as agent-passport SPEC
  6.5.1, because the SPEC 6.5 chain hash leaves `prev_hash` out and a line
  rewritten with its successor re-linked passes the chain. Each interval it
  hashes the stream again from byte zero, so any byte it saw that changed is
  `witness_stream_rewritten`; a stream that holds fewer bytes than it saw is
  `witness_stream_truncated`; a new chain mid-stream is
  `witness_chain_restarted`, medium when a `resume` checkpoint explains it.
  A stream or checkpoint file it read that is deleted, replaced by something
  that is no regular file, or cannot be opened is `witness_stream_truncated`
  with `bytes_now` 0, once until the file is back, and the file that returns is
  held to what was read. The alert stream is written only as a regular file with
  one link that the witness's own uid owns. An events directory that cannot be listed does the
  same for every stream, and every interval logs the error.
- **every checkpoint file** in `KEYRYX_WITNESS_CHECKPOINTS`, by SPEC 6.5.1's
  steps: each record its own RFC 8785 form, signed by a key whose statement
  custody serves (`KEYRYX_WITNESS_CUSTODY_URL`), valid at the record's time,
  not revoked when the witness read it, and certified for the key name that
  stream is bound to (`KEYRYX_WITNESS_STREAM_KEYS`), and every checkpoint it
  kept still holding. A record that does not is `witness_checkpoint_invalid`;
  an unsigned one is `witness_checkpoint_unsigned`; while custody does not
  answer, a record waits. Statements verify only under the delegation root
  the witness pinned in its own log when it first read it: a different set
  served later is a high `witness_checkpoint_invalid` about the
  `delegation-root`, and is not used until an operator pins it.
- **every trailryx data directory** in `KEYRYX_WITNESS_RECORDS`. It computes
  the store root as trailryx-verify does and attests to each new one in
  trailryx-sign's `witness_statement` bytes with its ES384 half, written to
  `KEYRYX_WITNESS_DATA/attestations/<tenant>/<root>.json`, mode 0640 in
  directories of mode 0750 (from v0.1.2), so a reader in the witness's group can
  open them. The data directory stays 0700, which the witness requires, so a
  reader that is another account must share the witness's group and be given
  the `attestations` directory itself, not the data directory. A sealed manifest
  rewritten or gone is `witness_root_equivocated`, said once until the records read as expected again; a record that grew past a
  seal's worth with no new root for two seal intervals is `witness_root_missing`.

Every finding is an agent-event in `KEYRYX_WITNESS_ALERTS` (by default
`keyryx.ndjson` in the events directory), source `keyryx`, subject
`agent://keyryx.internal/witness`, with counts and clipped hashes and never
record content. Every observation is an entry in its own log
(`log.ndjson`), an RFC 9162 Merkle tree over SHA-384, and each interval ends
with a tree head signed by ES384 and ML-DSA-65 (`heads.ndjson`). When an
operator names an RFC 3161 time-stamping authority, the latest head is
time-stamped every `KEYRYX_WITNESS_TSA_EVERY` and the token goes into the log.

What the witness holds does not grow with its log. A start reads both files
one line at a time, checks every entry and every head as before, and keeps the
tree's right edge, the latest head and the sizes a time-stamp names; the
entries stay on disk, and their offsets and leaf hashes go into `leaves.idx`, a
cache rebuilt from the log at every start, which proofs and entry reads are
served from (each line read is checked against its leaf). The entry log is
append-only for good: a verifier holding any old head is owed a consistency
proof, and that needs every leaf. The heads file is not: the latest head
commits to every entry, and the witness serves no older head, so it keeps the
latest, every head a time-stamp names (the token is over that head), and at
most 1024 others, which a compaction (a new file, synced, renamed over the old)
and every start remove. So the heads file grows by one head per time-stamp the
operator asked for, and the entry log by one entry per stream per interval
plus findings, which costs disk and the time a start takes to read it, never
memory.

| witness route | what |
|---|---|
| `GET /healthz` | liveness |
| `GET /v1/witness/head` | the latest signed tree head |
| `GET /v1/witness/keys` | the witness key's two halves, the key set its heads and attestations verify under |
| `GET /v1/witness/inclusion?index=I&size=N` | the leaf at I and its RFC 9162 inclusion proof in the tree of size N |
| `GET /v1/witness/consistency?first=M&second=N` | the RFC 9162 proof that the tree of size N extends the one of size M |
| `GET /v1/witness/entries?start=S&end=E` | the entries S to E, at most 1000 |

| variable | required | what |
|---|---|---|
| `KEYRYX_WITNESS_DATA` | yes | the witness's own data directory, mode 0700, never custody's |
| `KEYRYX_WITNESS_ROOT_KEY_FILE` | yes | its own root key file, never custody's or a copy of custody's key |
| `KEYRYX_WITNESS_EVENTS` | yes | the bus directory it reads |
| `KEYRYX_WITNESS_CHECKPOINTS` | no | the checkpoint directory it reads |
| `KEYRYX_WITNESS_CUSTODY_URL` | once checkpoints are set | where custody serves key statements |
| `KEYRYX_WITNESS_STREAM_KEYS` | once checkpoints are set | `stream.ndjson\|key-name` per stream, comma or line separated: the delegated key name whose certified keys sign that stream's checkpoints |
| `KEYRYX_WITNESS_DELEGATION_ROOT_PIN` | no | the delegation root's kids, at least one ES384 and one ML-DSA-65, comma separated; replaces the pin in the log. Unset, the first set custody serves is pinned |
| `KEYRYX_WITNESS_ALERTS` | no | where it writes its findings; default `<events>/keyryx.ndjson` |
| `KEYRYX_WITNESS_RECORDS` | no | `tenant\|directory` per trailryx data directory, comma or line separated |
| `KEYRYX_WITNESS_ADDR` | no | default `127.0.0.1:4341` |
| `KEYRYX_WITNESS_INTERVAL` | no | default `1m`, one second to one hour |
| `KEYRYX_WITNESS_FULL_BYTES` | no | a stream over this many bytes is hashed from zero only every `KEYRYX_WITNESS_FULL_INTERVAL`; default 256 MiB |
| `KEYRYX_WITNESS_FULL_INTERVAL` | no | default `1h` |
| `KEYRYX_WITNESS_SEAL_EVERY` and `KEYRYX_WITNESS_SEAL_LINES` | no | what a seal's worth is, for `witness_root_missing`; default `15m` and 4096 lines |
| `KEYRYX_WITNESS_NAME` | no | the name in its attestations; default `keyryx-witness` |
| `KEYRYX_WITNESS_TSA_URL` | no | an https RFC 3161 authority; unset, none is called |
| `KEYRYX_WITNESS_TSA_CA` | once a TSA is set | the PEM root its tokens must chain to |
| `KEYRYX_WITNESS_TSA_EVERY` | no | default `1h`, ten minutes to a day |

### Checking offline

```bash
# the witness's log, against the key set it published
keyryx verify log --dir /var/lib/keyryx-witness --keys witness-keys.json
# streams and their checkpoints, against saved statements and the delegation root
keyryx verify streams --events events/ --checkpoints checkpoints/ \
  --statements statements/ --stream-keys 'wardryx.ndjson|wardryx-stream' \
  --roots delegation-root.json
```

Each check prints `[ok]`, `[weak]` or `[broken]`, and the last line says
`VERIFIED` (exit 0) or `NOT VERIFIED` (exit 1). An empty directory is
"measured nothing", never OK. `statements/` holds one `<kid>.json` per key,
each what `GET /v1/statements/{kid}` answered.

## Testing

326 tests. Tier T3: these are key and signature decisions where a wrong answer
is silent, so every new test is red first and the product code is
mutation-tested. CI measures total statement coverage on every push (91.0% on
main as of 2026-11-27, ratchet floor in `.coverage-floor` with a 90% target,
checked by `scripts/coverage-floor.sh`) and runs a weekly gremlins mutation
sweep as a single job on GitHub-hosted runners (`.github/workflows/mutation.yml`).

```bash
go test ./... -race
go vet ./...
staticcheck ./...
./scripts/features-are-bound.sh
./scripts/readme-numbers.sh
./scripts/base-images-pinned-by-digest.sh
./scripts/dependencies-are-argued.sh
./scripts/no-owner-quotes.sh
./scripts/no-long-dashes.sh
./scripts/private-keys-stay-in-the-store.sh
./scripts/compat-surface.sh
./scripts/svg-text-fit.sh
./scripts/gates-have-teeth.sh    # needs a clean tree
```

## Limits

How this version works, and where each claim was run.

- **A container from the published image has run as stack-single's custody.**
  v0.1.4 served vouchryx's delegated keys in a Compose lab of stack-single and
  retired the oldest at the bound (see VALIDATION.md); earlier images were
  checked by pull, tags and build provenance.
- **The cosign signature of v0.1.4 was verified** with the keyless check, on
  2026-11-07 (see VALIDATION.md). v0.1.1 to v0.1.4 are signed in the legacy
  cosign format.
- **The witness's entry log grows for as long as the witness runs.** It is
  append-only by design (see the witness section), so it costs disk at the rate
  it observes, one entry per stream per interval plus findings; on forge that
  came to some 4 MB a day. A start reads it once, one line at a time, so the
  time a start takes grows with it while the memory does not. Up to v0.2.0 a
  start read both files whole, and on 2026-12-02, with 184 MB of entries and
  305 MB of heads, forge's witness was killed at every start by a 1 GiB limit;
  the first start of this version over such a directory also checks every old
  head once before it compacts them.
- **The diagrams' text fit is measured against Helvetica's advance widths,** which
  Arial matches by design. The widths are the design font's, not a browser's
  glyph shaping.
- **trailryx reads the attestations from its 1.3.0 release on.** With `TRAILRYX_WITNESS_ATTESTATIONS` naming the witness's `attestations` directory, `trailryx-node read --pack` attaches each file filed for the root and tenant it packs, and `trailryx-verify` checks it as it checks any witness. Files written before v0.1.2 are mode 0600 and fail that read for any other account. The witness writes each root's attestation once and does not rewrite earlier ones, so those files keep their mode until they are changed by hand.
- **The store root is trailryx's construction rebuilt by hand.** It is
  checked against trailryx's source at 92dd4b6 by a reference written
  separately in the tests.
- **A rewrite that also shortens a stream is reported as a truncation.** The
  witness knows the bytes are not the ones it saw; with fewer bytes than it
  read, it names the shrinking.
- **An alert the bus refused waits in memory.** A finding is said once. If
  `keyryx.ndjson` cannot be written it is retried each interval, and a witness
  restarted before that succeeds does not send it again; it is in the witness's
  own signed log either way.
- **A revocation the disk refuses holds until a restart.** For a held key and
  a delegated one, the key leaves use and the key sets at once, the ask answers
  an error that says the revocation is not on disk, and `GET /v1/state` alarms
  `revocation_not_durable` with the key id. A restart before the write lands
  brings the key back. What to do: repair the disk without restarting custody,
  run `keyryx admin revoke <kid>` again until it succeeds, and if custody did
  restart first, revoke the key again. Every other change of a held key reaches
  the disk before custody acts on it.
- **The witness re-reads from byte zero.** Each interval hashes every stream
  under `KEYRYX_WITNESS_FULL_BYTES` from its start, so the cost of an interval
  grows with the size of those streams.
- **The RFC 3161 client is tested against an authority the tests build,** with
  ECDSA and RSA keys.
- **The first root is taken on first use.** With no
  `KEYRYX_WITNESS_DELEGATION_ROOT_PIN`, the witness pins whatever root set
  custody serves at its first read; a set swapped before that read is pinned.
  An operator closes that window by setting `KEYRYX_WITNESS_DELEGATION_ROOT_PIN`
  from the kids of the delegation root's published key set before the witness
  first starts. A real
  rotation of the delegation root reads as a changed root until an operator
  pins the new set.
- **The witness reads the bus and the record, not custody's use log.** Custody
  announces each admin rotation and revocation on the bus. An announcement
  delivered just before a crash, whose cursor did not reach the disk, is
  delivered again after the restart. A key custody replaces at its start
  because its state record did not hold is raised as an alarm, not announced.
- **Two consumers ask for keys.** vouchryx
  v0.5.0 and later, with `VOUCHRYX_SIGNER=keyryx`, has its working key
  certified and renewed here through agent-stack-go's `keyclient`, and from
  v0.6.0 checks each key statement against a pinned delegation root before the
  key signs. Its tests use a fake custody, and its release notes record one
  live run against a keyryx binary. TokenFuse v1.18.0 and later has its gateway and its MCP broker
  certify their stream checkpoint keys here (`TOKENFUSE_CHECKPOINTS_DIR` with
  the `TOKENFUSE_CHECKPOINT_KEYRYX_*` variables) and has its Cloud's audit
  manifest signed by a held key (`TOKENFUSE_CLOUD_AUDIT_SIGNER=keyryx`), from
  its v1.18.0 release notes. A Go producer's side is run here end to end: the built custody
  certifies a checkpoint key through agent-stack-go's `keyclient`, the stream
  and its signed checkpoints are written with agent-stack-go's writer, and the
  built witness accepts every record and raises a high finding on a rewrite
  (`TestARealProducersCheckpointsVerifyThroughARealCustodyAndWitness`). Which
  producers in a stack sign their checkpoints is each launcher's wiring.
- **An earlier record can be put back.** The state MAC proves custody wrote a
  state, not that it is the latest one: whoever can write the data directory
  can restore a copy of a record from before its revocation, and that copy's
  MAC holds. The use log keeps the revocation line, and the witness is what
  would notice. A retirement deleted the same way puts back a key whose private
  half died with its process, and the use log keeps that line too.
- **Challenges live in memory.** A restart drops the outstanding ones, and the
  consumer asks again.
- **A late renewal can sign before verifiers refresh.** When a name's current
  key ends inside the publish-ahead time, the new key is valid at once, since
  waiting would leave no valid key at all.
- **The projected token path is tested against tokens this repository mints**
  with the claims a Kubernetes cluster issues.
- **Consumer key digests are compared in constant time,** with `crypto/subtle`
  over every configured digest.
- **A rotation or revocation whose log line or announcement fails to write still stands.** The
  answer is 503 and the key's state has changed; only a signature is withheld
  until its line is written.
- **The use log is protected against edits in its middle, not against a rewrite
  from its first line.** The witness of this version does not read it.
- **No cloud key management.** The root key is a file. A KMS adapter would be
  metered, and it is the operator's decision, not a default.
- **Independence from a host administrator** will not come from this service
  alone: on one machine the witness is a separate user and volume, not a
  separate trust domain. An off-host anchor (a public time-stamping authority,
  built here and off by default, or a second witness on another machine, not
  built) is what closes that, and it is the operator's to switch on.
- **Post-quantum signatures** are produced with Go 1.27's `crypto/mldsa`.
  Outside this repository, vouchryx v0.6.0 and later checks the ML-DSA-65 half
  of a key statement, while agent-stack-go's shared verifier checks the
  classical half only. The key set's AKP form follows a JOSE draft, not a
  published RFC.

## Licence

Apache-2.0, like the rest of the stack. See [LICENSE](./LICENSE).
