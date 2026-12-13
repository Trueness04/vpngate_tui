# VPN Gate TUI — native Go rewrite

A native Go terminal application. The original Python version remains on `master` until the Go implementation has been validated and reviewed.

## Build

Requires Go 1.23+.

```sh
go mod tidy
go test -race ./...
go build -trimpath -o vpngate-tui .
./vpngate-tui
```

Windows: `go build -trimpath -o vpngate-tui.exe .`

## Usage

```sh
./vpngate-tui --proxy socks5://127.0.0.1:1080
./vpngate-tui --mirror http://1.2.3.4:5555/
./vpngate-tui --import servers.csv
./vpngate-tui --out ./profiles
```

The proxy applies to mirror-directory and server-list HTTP downloads. Direct VPN endpoint probes are made from the local network and do not traverse the HTTP/SOCKS proxy.

## Keyboard controls

- `r`: discover current mirror addresses from the VPN Gate directory and daily CSV/JSON feeds; fetch all discovered mirrors concurrently and merge duplicate IPs.
- `t`: test the selected server; `T`: test all visible servers with bounded concurrency.
- `u`: run three stability rounds on the selected server.
- `d`: run native repeated OpenVPN TCP/UDP control-channel handshakes; no OpenVPN CLI dependency.
- `c`: save the selected profile and open it with the operating system's default `.ovpn` application.
- `a`: launch the best already-tested candidate using the system profile handler.
- `n`: filter by country name or ISO code; `/`: search IP, hostname or country.
- `p`: cycle protocol/favorite/blacklist filters; `f`: favorite; `x`: blacklist.
- `1`–`5`: sort by score, ping, jitter, reported speed or country.
- `s`: save selected original `.ovpn`; `e`: export current server data to CSV and JSON; `h`: show history location.
- `↑/↓`: select; `Esc`: clear filters; `q`: quit.

## Test evidence and ranking

A dash means **not measured / unknown**, never a failed protocol.

- OpenVPN TCP is counted only after a valid hard-reset reply matching the random client session ID. A TCP connect alone is not success.
- OpenVPN TCP and UDP use the same protocol-level validation over datagrams/streams, independently of the profile transport. The scanner checks a bounded set of common VPN Gate ports and records the exact TCP and UDP port that returned a valid session-matched handshake; a merely open port is never counted as success.
- SSTP requires TLS plus an HTTP 200 response to the SSTP duplex request. TLS alone is not SSTP success.
- L2TP column reports an IKEv1 response check only. It does not prove IPsec authentication or an L2TP tunnel.
- ICMP loss, latency and jitter are calculated only from echo replies. If ICMP is filtered, those metrics remain unknown and do not penalize the score.
- Deep Test repeats protocol handshakes; it does not authenticate credentials or prove a data-plane VPN tunnel. Actual connection requires a compatible VPN application installed and associated with `.ovpn`.

The score uses confirmed protocol evidence (40%), measured latency (20%), jitter (15%), ICMP loss (15%), VPN Gate reported speed (5%) and reported session load (5%). Missing ICMP measurements are neutral. Advertised speed and sessions are server-provided metadata, not app measurements. This ranking is not a guarantee of Iranian DPI compatibility.

## Local data

Favorites and blacklist are persisted in `servers.json`; test history is appended to `history.jsonl`. Both are stored under the OS user config directory in `vpngate-tui-go`. CSV and JSON exports and saved profiles go to the selected output directory.

## Current port status

The Go branch now contains mirror discovery from multiple sources, CSV/JSON mirror parsing, multi-mirror fetching and deduplication, VPN Gate CSV import, country/search/protocol filters, TCP/UDP alternate-port discovery, SSTP/IKE/ICMP probes, evidence-based ranking, three-round stability, native protocol Deep Test, system-associated profile opening, favorites/blacklist persistence, JSONL history, and CSV/JSON export.

The legacy Python release remains unchanged on `master`. The Go rewrite is built and tested separately before it replaces the published release.

## Diagnostics roadmap

The Go branch is being expanded in small, testable increments. The current follow-up adds bounded OpenVPN alternate-port discovery for both transports and reports the actual handshake-confirmed port. Planned next: per-probe failure classification (timeout/refused/unreachable/protocol mismatch), distinct Connectivity/Stability/Performance rankings, and scheduled monitoring with historical trend summaries. These planned items are not claimed as implemented yet.
