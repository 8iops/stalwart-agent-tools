# Stalwart Agent Tools

Typed Stalwart tools and provider API conformance tests for the RE8CH Agent
runtime. Source implementation and provider compatibility baselines live here;
deployment desired state belongs to `8iops/agent-gitops`.

## Ownership boundary

- This repository owns typed provider operations, product scopes, protocol
  compatibility, normalized errors, and conformance fixtures.
- `re8ch/service-backend` owns tenant grants, ServiceInstances, opaque user
  bindings, invocation authorization, and neutral usage events.
- ConnecTool and ToolHive own MCP aggregation and runtime isolation. They do
  not implement Stalwart protocol semantics.
- `8iops/agent-gitops` owns only immutable image and contract digests, ToolHive
  publication, policy references, Secret references, probes, and rollback.
- Stalwart remains an Atlantic-owned service consumed through reviewed
  PublicEdge endpoints. AmongCluster is not a Kubernetes or credential proxy.

The initial machine-readable boundary is [`contracts/provider.json`](contracts/provider.json).

## Development

```sh
gofmt -w .
go vet ./...
go test ./...
go run ./cmd/contractlint
```

Add capabilities through [`contracts/tools.json`](contracts/tools.json), not by
accepting method names or provider URLs from callers. The catalog validator
requires every write to declare preview, idempotency, state-precondition, and
read-back behavior. See [`CONTRIBUTING.md`](CONTRIBUTING.md) and
[`docs/testing.md`](docs/testing.md).

Initial delivery is tracked in
[8iops/stalwart-agent-tools#1](https://github.com/8iops/stalwart-agent-tools/issues/1).

## Runtime

`cmd/stalwart-agent-tools` serves stateless Streamable HTTP MCP at `/mcp` and
health endpoints at `/healthz` and `/readyz`. It requires:

- `BINDING_BROKER_URL`: the reviewed HTTPS endpoint, or the exact
  `tenant-api.tenant-infrastructure.svc.cluster.local` in-cluster broker or the local broker sidecar at `127.0.0.1:18748`, at
  `/v1/collaboration/resolve`;
- optional `BINDING_BROKER_TOKEN_FILE`, defaulting to the rotating projected
  ServiceAccount token at `/var/run/secrets/tokens/stalwart-binding-broker`;
- optional `LISTEN_ADDRESS`, defaulting to `:8080`.

The MCP bearer is a short-lived, downscoped invocation JWT issued for the
authenticated tenant, subject, tool, binding, audience and scopes. The runtime
forwards it to the broker for cryptographic verification. The broker accepts
only opaque `collaboration://` references and returns short-lived provider
material to this workload, never to an MCP caller. Provider authentication is
exactly one of an OAuth bearer or a broker-held native Stalwart application
password; mixed, partial, unknown, and primary-password-shaped material is
rejected before any provider request. Application passwords are applied as
HTTP Basic authentication only to the reviewed same-origin JMAP and DAV
endpoints. The
runtime publishes mail query/read/send, calendar query/respond, contacts,
files, and capability probes in one image.

Migration is additive. Existing tenant-mcp collaboration tools remain live
during shadow comparison and rollback soak; they are not disabled merely
because this image deploys successfully.

### Directory and shared calendar changes

* `contacts_write` requires `contacts.read` and `contacts.write`. Supply
  `connectionRef`, `addressBookId`, `fullName`, and `email`. Pass `contactId`
  to update a card in exactly that address book. Keep the verified ID for
  subsequent updates. Select the business directory explicitly. An address
  book ID is not evidence that a record is a business contact.
* `calendar_subscribe` requires `calendar.read` and `calendar.subscribe`.
  Supply `connectionRef` and a visible `calendarId`. This sets the caller's
  subscription on an existing JMAP calendar. A separate publisher must
  populate that calendar with project events.

Preview first, then repeat identical input with `apply: true`, the returned
`expectedState` and `planHash`, and a unique `idempotencyKey`. Receipts are
process-local. After an uncertain result, restart, or failover, query the
target before retrying. Do not treat a rejected write as a successful sync.

### Pod-local binding resolver

The provider image includes a separate `/stalwart-binding-broker` process.
Run it only as a sidecar of this provider. Point the MCP process's
`BINDING_BROKER_URL` at `http://127.0.0.1:18748/v1/collaboration/resolve`.
Both containers mount the same short-lived Pod token projected for
`stalwart-binding-broker` at `/var/run/secrets/tokens/stalwart-binding-broker`.
The sidecar compares the presented token with the current projection and
verifies the Biziops invocation JWT with operator-pinned public signing keys.
It does not require access to Kubernetes Secrets APIs.

Mount the following two files under `/var/run/stalwart-custody` only for
the sidecar, using a projected directory so rotations reach the process.

* `authority.json` contains `Issuer`, `Audience`, `Owner`, `Tool`, `Origin`
  and a public `JWKS` object. Use the issuer, provider audience, owner and
  tool from the approved publication and the reviewed Atlantic HTTPS origin.
* `bindings.json` is the custody authority's private array of `Tenant`,
  `Subject` and `Binding` records. Each Binding follows the existing broker
  response schema in `internal/broker/client.go`. Missing, duplicate, expired
  or withdrawn entries deny access. An empty array grants nothing.
  Never check this projection into Git or expose it to 8i.

The issuer checks live membership and delegated connection scopes at issuance.
Custody must remove withdrawn entries promptly. Pending projection propagation,
an already issued JWT remains usable until expiry, at most five minutes.
This sidecar cannot issue consent, adopt a mailbox or change the rights of its
Stalwart credential. A working deployment requires a separate authorized
custody projection and a valid issuer token for each subject.
