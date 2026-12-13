# VPN Gate Desktop (Wails)

The desktop application is a separate Wails GUI target. The original Bubble Tea terminal application remains a separate TUI target.

## Windows GUI build

Install the WebView2 Runtime, then run:

```powershell
go mod tidy
go run github.com/wailsapp/wails/v2/cmd/wails@v2.10.2 build -tags gui -clean -o vpngate-desktop.exe
```

The GUI executable is written to `build/bin/vpngate-desktop.exe`. The GUI embeds `frontend/dist/index.html`; it opens a desktop window and must not display a terminal interface.

## Download the correct artifact

From GitHub Actions, download **vpngate-desktop-GUI-windows-amd64** for the Windows desktop interface.

Do not download **vpngate-tui-windows-amd64**: that is the terminal-only build.

The desktop CI verifies the Windows PE signature and checks for embedded GUI asset markers before uploading the GUI artifact.

## Other platforms

The TUI cross-build matrix currently produces terminal binaries only. Linux and macOS desktop packaging still need their own native Wails build jobs and platform dependency setup.

## Current GUI scope

- VPN Gate mirror and snapshot discovery.
- Server explorer with search, country/protocol filters and sorting.
- Concurrent endpoint diagnostics and progress.
- Favorites and OpenVPN profile export.
- Clear distinction between protocol handshake and an authenticated VPN tunnel.

This is an initial GUI migration slice; it does not yet replace every TUI action.
