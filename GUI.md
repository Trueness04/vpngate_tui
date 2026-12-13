# VPN Gate Desktop (Wails)

The desktop frontend is being introduced alongside the existing terminal interface. The scanner, protocol probes, persistence and profile export remain in the Go engine.

## Build

The GUI target uses Wails v2 and embeds the checked-in frontend assets:

```sh
go mod tidy
go run github.com/wailsapp/wails/v2/cmd/wails@v2.10.2 build -tags gui
```

On Windows, install the WebView2 Runtime. On Linux, install the GTK3 and WebKit2GTK development packages required by Wails. On macOS, use the standard Xcode command-line tools.

The original TUI remains the default build:

```sh
go build -o dist/vpngate-tui .
```

## Current GUI scope

- Mirror and snapshot discovery through the existing Go scanner.
- Server table, country/search filters and sorting.
- Concurrent endpoint diagnostics.
- Favorites and OpenVPN profile export.
- Explicit distinction between a protocol handshake and an authenticated VPN tunnel.

This is an initial GUI migration slice; it does not yet replace every TUI action.
