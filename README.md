# pacman

A PAC-aware forward proxy and PAC toolbox, written in Rust.

- **serve**: HTTP and CONNECT proxy (plain or TLS listener). The upstream for each request is chosen by a PAC script
  or a rulebook, with failover between the proposed proxies and proxy chains (proxy of proxy).
- **eval**: evaluates a PAC script for some URLs.
- **analyze**: compiles a PAC script into a *rulebook*, a decision tree stored as JSON that can be inspected,
  stored, diffed and served.
- **schema**: prints the JSON Schema of rulebooks.

## Serve

```sh
pacman serve --pac http://wpad.corp/proxy.pac            # PAC script, executed with boa
pacman serve --pac proxy.pac --engine tree               # statically extracted decision tree
pacman serve --pac rules.json                            # rulebook (JSON), may contain proxy chains
pacman serve --upstream-proxy 'http://a:3128>socks5://b:1080'   # fixed chain: b is reached through a
pacman serve --upstream-proxy https://proxy.corp:443 --upstream-ca corp-ca.pem   # HTTPS proxy, private CA
pacman serve --tls-listen 0.0.0.0:8443 --cert cert.pem --key key.pem

curl -x http://127.0.0.1:8080 https://example.com
```

Routing priority: `--upstream-proxy`, then `http_proxy` / `https_proxy` / `all_proxy` / `no_proxy`
(ignored with `--no-env`), then the PAC script or rulebook, then `DIRECT`. Proxies that fail are skipped and tried
last for 30 seconds. The PAC script is reloaded every `--pac-refresh` seconds.

Local endpoints:

| Path | Content |
| --- | --- |
| `/health` | `OK` |
| `/proxy.pac`, `/wpad.dat` | a PAC script pointing clients to pacman |
| `/pac` | the loaded PAC script |
| `/rules` | the loaded script as a rulebook |
| `/decision?url=...` | the routes chosen for a URL, and where the decision came from |

## Rulebooks and proxy chains

The PAC syntax is untouched. `pacman analyze` translates a script into a rulebook; the parts that cannot be translated
statically are kept as opaque conditions, decided at run time by the JavaScript engine when the script is embedded
(`--embed-script`).

Rulebooks may use extensions that PAC cannot express, such as chains: each hop is reached through the previous one,
whatever the protocols (HTTP, HTTPS, SOCKS4, SOCKS4a, SOCKS5). As with curl, SOCKS4 sends an IPv4 address resolved by
pacman, while SOCKS4a (`socks4a`) and SOCKS5 let the proxy resolve the name.

```json
{"version": 1, "decision": {"node": "return", "routes": [
  {"type": "chain", "hops": [
    {"kind": "proxy", "host": "squid.corp", "port": 3128},
    {"kind": "socks5", "host": "bastion.dmz", "port": 1080, "auth": "bastion"}]},
  {"type": "direct"}]}}
```

Credentials are never stored in rulebooks: `"auth": "bastion"` reads `PACMAN_AUTH_BASTION=user:password` from the
environment. A route whose credentials are missing is skipped.

```sh
pacman analyze --pac proxy.pac --format json > rules.json   # or --format text / pac
pacman eval --pac proxy.pac --resolve intranet=10.0.0.1 http://intranet/
```

## Docker

```sh
docker build -f Dockerfile.proxy -t pacman .
docker run -p 8080:8080 -v $PWD/proxy.pac:/etc/pacman/proxy.pac pacman serve --listen 0.0.0.0:8080 --pac /etc/pacman/proxy.pac
```

## Development

```sh
cargo fmt --all --check
cargo clippy -p pacman --all-targets -- -D warnings
cargo test --workspace
```

`tests/transit.rs` runs the `pacman` binary against real proxies in containers: two Squid instances, a SOCKS5 proxy
with authentication, Dante (SOCKS4), stunnel (HTTPS proxy), curl as a client of pacman's TLS listener, and a web server
that also serves the PAC scripts and rulebooks. It covers direct traffic, CONNECT, failover, chains of up to three
proxies mixing HTTP, HTTPS and SOCKS, certificate verification with a test CA, wrong credentials, and PAC refresh.
It needs Docker and is skipped without it, unless `PACMAN_REQUIRE_DOCKER=1` (set in CI).

Minimum supported Rust version: 1.97.
