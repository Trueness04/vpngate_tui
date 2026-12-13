# VPN Gate TUI — Go rewrite

Native Go terminal application. The original Python implementation remains on `master` while this rewrite is validated.

## Build

Requires Go 1.23+.

```sh
go test ./...
go build -o vpngate-tui .
./vpngate-tui
```

Windows: `go build -o vpngate-tui.exe .`

## Usage

```sh
./vpngate-tui --proxy socks5://127.0.0.1:1080
./vpngate-tui --mirror http://1.2.3.4:5555/
./vpngate-tui --import servers.csv
./vpngate-tui --out ./profiles
```

## Controls

- `r`: discover mirrors and fetch VPN Gate CSV from all responding mirrors
- `t`: test selected server; `T`: test all visible servers
- `d`: run native repeated OpenVPN control-channel handshake checks (no OpenVPN CLI required)
- `n`: filter by country name or ISO code; `/`: search IP/host/country
- `s`: save selected original `.ovpn`; `f`: favorite
- `↑/↓`: select; `Esc`: clear filters; `q`: quit

## Evidence model

A dash means **not measured / unknown**, never a failed protocol. TCP OpenVPN is counted only after a valid OpenVPN hard-reset reply matching the random client session ID. UDP uses the same protocol-level validation over datagrams. A TCP connect or TLS handshake alone is not considered an OpenVPN/SSTP success. SSTP requires TLS plus a valid HTTP 200 response to the SSTP duplex request. L2TP is labeled as an IKE response check only; it does not prove IPsec authentication or an L2TP tunnel. ICMP loss is calculated only from ICMP echo replies; ICMP silence is not used to mark VPN protocols down.

The ranking is an estimate, not a guarantee of Iranian DPI compatibility. Missing ICMP measurements are treated as unknown and do not create artificial packet loss or a latency penalty. Reported VPN Gate speed and session counts are server-provided metadata, not measurements made by this app. Deep Test checks repeated protocol handshakes without requiring an OpenVPN CLI. It does not authenticate credentials or prove a data-plane tunnel. Opening a saved profile uses the operating system file association for .ovpn; an installed VPN application is required to connect.

## Scope of this first Go milestone

Mirror discovery, VPN Gate CSV parsing, multi-mirror merge, country/search filters, independent protocol probes, score, profile saving and CLI deep-test diagnostics are implemented. SQLite history, CSV/JSON export, favorites persistence, proxy support for direct server probes, multi-round stability, and the richer Python action menu are not yet ported. They remain explicit follow-up work before replacing the Python release.
