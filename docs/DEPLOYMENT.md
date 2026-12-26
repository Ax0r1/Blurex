# Blurex Deployment Guide

Hardened deployment artefacts live in `deploy/`:

| Artefact | Purpose |
|---|---|
| `deploy/Dockerfile` | Minimal non-root runtime image (stdlib only) |
| `deploy/docker-compose.yml` | Single-host deployment with resource limits |
| `deploy/k8s/blurex.yaml` | Kubernetes manifest, restricted Pod Security |
| `deploy/nginx/blurex.conf` | TLS-terminating edge in front of Blurex |
| `deploy/coraza/` | Optional Coraza + OWASP CRS layer in Nginx |

## Reference architecture

```text
client --TLS--> Nginx (+ Coraza/CRS, optional)
                    |  plain HTTP, loopback or cluster-internal only
                    v
                 Blurex  (deterministic WAF core, no LLM required)
                    |
                    v
                 origin  (your site; HTTP or HTTPS via --upstream-tls)
```

Each layer has one job. Nginx terminates TLS and absorbs connection
floods. Coraza/CRS, when enabled, applies the mature generic rule
set. Blurex applies its own deterministic inspection, geo-fence,
ban/duel behaviour and AI-abuse detection. The origin only ever
receives traffic that passed every layer in front of it, and should
accept connections **only** from Blurex (firewall / NetworkPolicy),
never directly from clients — otherwise every layer can be bypassed
by addressing the origin directly.

Blurex must never be exposed to clients directly: its listener is
plain HTTP. Publish it on loopback (Compose default) or as a
cluster-internal Service (Kubernetes manifest) and let the TLS
terminator be the only public entry point.

## TLS termination

Blurex does not terminate TLS itself; that is deliberate. Terminate
at Nginx (`deploy/nginx/blurex.conf`), your cloud load balancer, or
your ingress controller:

- TLS 1.2+ only, certificates from your usual issuer/automation;
  HSTS is set at the terminator (the example config does this).
- The terminator overwrites `X-Forwarded-For` with the real client
  address (never appends client-supplied values) and you set
  `BLUREX_TRUSTED_PROXIES` to the terminator's address/CIDR — and to
  nothing else. Forwarding headers from any other source are ignored
  by Blurex, so a client cannot spoof its address or frame another.
- If the terminator is not on the same host/pod network, protect the
  terminator-to-Blurex hop (private network, mTLS at the terminator,
  or a service mesh); it carries decrypted traffic.
- Blurex-to-origin can be HTTPS with `--upstream-tls` when the origin
  supports it.

## Body-inspection policy and limits

Defaults (configurable on the `Shield` library object; the CLI does
not expose these as flags yet):

| Limit | Default | Behaviour when exceeded |
|---|---|---|
| Full pattern inspection | 256 KiB (`max_inspect_bytes`) | See oversize policy below |
| Hard body cap | 1,000,000 bytes (`max_body`) | 413, never forwarded |
| Multipart parts | 100 | 413 |
| Multipart text field | 64 KiB each | 413 |
| Multipart file part | up to `max_body` | 413 |
| Multipart part headers | 8 KiB / 20 headers | 413 |
| Missing/invalid boundary, malformed or nested parts | — | 403 |

Oversize policy (`oversize_body_policy`):

- `reject` (default): a non-multipart body larger than the
  inspection limit is refused with 413 in `controlled_enforcement`
  and `enforcement`, and recorded as would-block in `monitor` and
  `detection`. Blurex never forwards a body it could not inspect
  while claiming it did.
- `allow_partial`: only for operators who must accept large bodies.
  The first `max_inspect_bytes` are scanned, the rest is forwarded
  unscanned, and every verdict records
  `inspection.complete == false`, `scope == "partial-allowed"`.

Multipart uploads are structure-checked in full and every text field
is scanned; file-part bytes are size-capped but **not**
pattern-scanned, and the verdict scope says so
(`multipart-structure-and-text-fields`). Scan uploaded files at the
origin (antivirus / content validation) as you would without Blurex.
Ordinary forms and uploads within the limits pass; size/structure
refusals never ban the source, so a legitimate user with a large
upload cannot lock themselves out.

Keep limits aligned across layers. The shipped Nginx
(`client_max_body_size 1000000`) and Coraza
(`SecRequestBodyLimit 1000000`, `SecRequestBodyNoFilesLimit 262144`)
values match the Blurex defaults. To accept larger uploads, raise
every layer together — raising only the edge moves the refusal to
Blurex; raising only Blurex leaves the edge refusing first.

## Docker / Compose

```bash
docker build -f deploy/Dockerfile -t blurex:1.0.0 .
BLUREX_UPSTREAM=origin-host:8000 \
  docker compose -f deploy/docker-compose.yml up -d
```

The image runs as uid/gid 10001, needs no network at build or run
time beyond the base image (Python standard library only, no pip
install), and writes only the ban store under `/data`. Compose adds
a read-only root filesystem, `cap_drop: ALL`, `no-new-privileges`, a
noexec tmpfs for `/tmp`, CPU/memory/PID limits, log rotation, and a
loopback-only port binding. In production, pin the base image by
digest from your own mirror and sign the image you deploy.

The healthcheck is a TCP connect: Blurex has no dedicated health
endpoint, and an HTTP probe would be proxied to the origin,
conflating origin health with shield health.

## Kubernetes

```bash
kubectl apply -f deploy/k8s/blurex.yaml
```

Replace the image (your registry, digest-pinned), the `--upstream`
argument, the `BLUREX_TRUSTED_PROXIES` value, and both NetworkPolicy
peers first. The manifest enforces the `restricted` Pod Security
Standard: non-root, read-only root filesystem, all capabilities
dropped, no privilege escalation, RuntimeDefault seccomp, no service
account token, resource requests/limits, TCP probes, and a
default-deny NetworkPolicy with explicit ingress (ingress tier only)
and egress (DNS + origin only) allowances. Ban state lives on an
`emptyDir` by default and resets on pod restart; switch to a PVC if
ban persistence across restarts matters.

## Coraza + OWASP CRS (optional)

`deploy/coraza/` is a reference configuration for running Coraza
with the OWASP Core Rule Set inside Nginx, in front of Blurex. It
requires Nginx built with the Coraza connector module and a local
CRS checkout. It ships in `DetectionOnly`: run it against real
traffic, tune false positives with narrowly scoped exclusions
(`crs-setup-overrides.conf`), and only then set
`SecRuleEngine On`. An untuned rule set blocking legitimate visitors
is a deployment failure, not a security win.

## Air-gapped deployment

Blurex is well suited to disconnected environments, with manual
supply-chain steps:

- The deterministic WAF core needs no model endpoint, API key, or
  internet access. The optional LLM layer stays off unless you
  configure an endpoint you control.
- Mirror `python:3.12-slim-bookworm` into your internal registry,
  pin it by digest, and build there; the build downloads nothing
  else. Transfer images with `docker save` / `docker load` or your
  registry replication, and verify signatures/checksums on arrival.
- Vendor the OWASP CRS release the same way if you use Coraza.
- The geo-fence database is an operator-supplied file
  (`BLUREX_GEO_DB`); stage and refresh it through your normal
  offline update process.
- Updates are deliberate: rebuild, retest, redeploy. Nothing in
  Blurex self-updates or phones home.

## High availability — honest status

Blurex is **not** yet a highly available clustered system, and the
artefacts do not pretend otherwise:

- Ban, rate-limit, campaign and event state is per-process
  (in-memory plus a local ban file). There is no shared store
  (Redis or similar) and no state replication.
- Running several replicas behind a load balancer works for
  stateless inspection, and is a reasonable way to survive a pod or
  host failure, but each replica keeps its own bans and counters:
  an attacker banned on one replica is not banned on another, and
  rate limits apply per replica. The Kubernetes manifest therefore
  defaults to one replica.
- The ban file has a single writer; do not share one ban file
  between processes.
- There is no tested graceful-shutdown/connection-draining story
  yet; expect in-flight requests to drop on restart and let the
  load balancer/ingress retry idempotent traffic.
- Probes are TCP-only (see above).

True HA needs shared ban/rate state, connection draining, and
failover testing. Until those exist, treat Blurex as a hardened
single-node shield that can be placed behind redundant terminators,
not as a clustered WAF.

## Secrets and configuration

No secrets belong in these files. Inject `BLUREX_OWNER_TOKEN` from
your secret store (Compose environment, Kubernetes Secret — the
manifest references one optionally). `BLUREX_OWNER_IPS` lists owner
addresses that are never banned; keep it minimal and exact.
`BLUREX_TRUSTED_PROXIES` is security-critical: list only proxies you
operate.

## Verify before go-live

1. Legitimate traffic: homepage, login, a normal form submit, and a
   normal file upload all succeed through the full chain.
2. Attack traffic: a scanner path (`/.env`) and an obvious injection
   attempt are blocked at some layer and logged.
3. Oversize body: a body above the inspection limit returns 413 in
   enforcement mode; a malformed multipart request is refused.
4. Direct-origin check: the origin refuses connections that do not
   come from Blurex; Blurex refuses/ignores spoofed
   `X-Forwarded-For` from non-proxy sources.
5. Rollback: keep the previous image tag deployable; reverting is a
   redeploy of the old tag, with `/data` (ban store) preserved.
