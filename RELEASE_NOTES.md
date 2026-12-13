# Go rewrite preview

This branch replaces the Python/Textual implementation with a native Go terminal application built on Bubble Tea and Lipgloss.

## Included

- Multi-source VPN Gate mirror discovery and concurrent CSV fetching/deduplication.
- OpenVPN TCP and UDP protocol handshake probes, SSTP/TLS, IKEv1 response, and ICMP latency/loss/jitter.
- Explicit evidence-based scoring with unknown ICMP treated neutrally.
- Country and protocol filters, search, sorting, favorites and blacklist.
- Three-round stability checks and native protocol Deep Test without requiring OpenVPN CLI.
- OpenVPN profile saving/opening through the operating system's registered application.
- JSONL test history and CSV/JSON exports.
- Cross-platform Go CI for Windows, Linux x64/ARM64, and macOS Intel/ARM64.

## Important limitations

A successful OpenVPN control-channel handshake is not an authenticated VPN tunnel. An IKE response does not prove L2TP/IPsec authentication. Actual VPN connection requires an installed application associated with .ovpn files. Results vary by ISP and are not a guarantee of DPI bypass.

The Python release on master is unchanged. This preview branch must pass the cross-platform build and real-network smoke tests before becoming the default release.

## UI and reliability follow-up (2026-12-13)

- Reworked the terminal dashboard with a clearer visual hierarchy, rounded panels, higher-contrast status colors, compact protocol indicators, and a selected-server inspector.
- Improved narrow/short terminal behavior and made unknown measurements visibly distinct from failed checks.
- Fixed UDP probe cancellation by using context-aware dialing and deadlines.
- Reset previous probe evidence before each test so failed follow-up tests cannot retain stale latency/protocol results.
- Fixed Deep Test attempt denominators when the configured port is already 1194.
- Added regression tests for port de-duplication, Deep Test accounting, and dashboard rendering.

Latest CI: race-enabled unit tests, go vet, and builds for Windows x64, Linux x64/ARM64, and macOS Intel/ARM64 all pass.
