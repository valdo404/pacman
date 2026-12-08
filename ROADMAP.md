# Roadmap

Status as of 2026-12-08. Chantiers in the agreed order; each one goes on its own `feat/…` branch, with unit, e2e and
transit tests, and is merged into `main` once CI is green.

## Done

- **Serve mode**: HTTP/CONNECT proxy, plain and TLS listeners, routing priority (`--upstream-proxy`, environment,
  PAC/rulebook, `DIRECT`), failover with penalty, PAC refresh, local endpoints (`/health`, `/pac`, `/rules`,
  `/decision`, `/proxy.pac`).
- **Static analysis**: oxc compiles PAC scripts into a JSON rulebook (three-valued conditions, opaque parts delegated to
  boa); `PacEngine` trait with the `js` and `tree` engines.
- **Proxy chains**: routes are lists of hops (HTTP, HTTPS, SOCKS4, SOCKS4a, SOCKS5), in rulebooks and on the command
  line (`a>b`); credentials referenced by name (`PACMAN_AUTH_<NAME>`); `--upstream-ca`.
- **Quality**: rustfmt, clippy `-D warnings`, CI (Linux + macOS, MSRV 1.97, coverage, Docker image smoke test),
  ~86 % line coverage.
- **Transit tests** (`tests/transit.rs`, testcontainers): Squid ×2, SOCKS5 with authentication, Dante (SOCKS4), stunnel
  (HTTPS proxy), curl using pacman's TLS listener, web server serving PAC scripts and rulebooks.

## 1. Rulebook UI — next

Separate React + TypeScript application in `ui/`, built in a stage of `Dockerfile.proxy` and shipped in the image;
pacman serves the bundle (`--ui-dir`, admin listener distinct from the proxy listener).

- Visualise a rulebook as a decision tree (conditions, routes, chains, opaque parts highlighted).
- Import a PAC script (file or URL) → rulebook, with the analysis diagnostics.
- Visual diff of two rulebooks: structural diff of the tree, and semantic diff (URLs whose routes change, over a set of
  sample URLs).
- Test a rulebook: URL list with expected routes, DNS answers and clock fixed per test case (`--resolve`, `--at`).
- Server side: JSON API on the admin listener — `POST /api/analyze`, `POST /api/eval`, `POST /api/diff`,
  `GET /api/rules` (loaded rulebook); `pacman diff` subcommand sharing the same code.
- Tests: Vitest for components, Playwright against the real binary, API covered by e2e tests.

## 2. Mutual TLS

- **Clients → pacman**: `--client-ca` on the TLS listener (required or optional); the client identity (subject, SAN)
  is available to the logs and, later, to rulebook conditions.
- **pacman → upstream proxies**: client certificate per hop, referenced by name in the rulebook like `auth`
  (`"tls_identity": "name"` → `PACMAN_TLS_<NAME>_CERT` / `_KEY` files), and `--upstream-cert` / `--upstream-key`
  for the command line.
- Transit: stunnel with `verify` enabled for upstream mTLS; curl with `--proxy-cert` against pacman.

## 3. Kerberos and NTLM, at scale

- **pacman → upstream proxies**: `Proxy-Authorization: Negotiate` (Kerberos, service account keytab) and NTLM;
  ticket cache and renewal, reuse of authenticated connections (NTLM authenticates the connection, not the request).
- **Users → pacman**: SPNEGO/NTLM authentication of clients (Active Directory SSO), identity in logs and decisions.
- Transit: a KDC (MIT Kerberos) and a Squid with `negotiate_kerberos_auth` in containers.

## 4. Operations and auditability (SOC integration)

- Structured access logs (JSON): client identity, URL/host, decision origin, route, hop that failed, bytes, durations.
- Export to SIEM: syslog (RFC 5424), ECS-compatible JSON, optionally OTLP.
- `/metrics` (Prometheus): requests by route and origin, failovers, tunnel set-up latency, PAC reloads.
- Audit trail of rulebook changes (hash, source, time) and graceful shutdown with idle timeouts.

## Open points

- Pin the container images of the transit tests (tags or digests); they use `latest` because of Docker Hub rate
  limits when they were added.
- SOCKS4a is only unit tested: Dante grants 4a requests to a wrong address instead of refusing them.
- deno or boa: benchmark `deno_core` against boa on real PAC scripts (latency, memory, binary size) before deciding.
- `main.rs` coverage is low because the binary run by the transit tests is killed before writing its profile.

## Conventions

- Branches `feat/…` and `fix/…`; no pull request unless asked; merge into `main` by fast-forward.
- Commits as `Laurent Valdes <laurent@lapoule.dev>`, without tool trailers.
- The repository moved to `lapoule-dev/pacman`.
