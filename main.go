//go:build !gui

package main

import (
	"flag"
	"fmt"
	"os"

	tea "github.com/charmbracelet/bubbletea"
)

func main() {
	var o options
	flag.StringVar(&o.proxy, "proxy", "", "HTTP or SOCKS5 proxy for list downloads")
	flag.StringVar(&o.mirrors, "mirror", "", "additional VPN Gate mirror URL (repeat with comma-separated URLs)")
	flag.StringVar(&o.importFile, "import", "", "import VPN Gate API-format CSV")
	flag.StringVar(&o.out, "out", defaultOut(), "profile/export directory")
	flag.IntVar(&o.timeout, "timeout", 4, "probe timeout in seconds")
	flag.IntVar(&o.concurrency, "concurrency", 32, "maximum concurrent server tests")
	flag.Parse()
	if o.timeout < 1 { o.timeout = 4 }
	if o.concurrency < 1 { o.concurrency = 32 }
	if err := os.MkdirAll(o.out, 0700); err != nil { fmt.Fprintln(os.Stderr, err); os.Exit(1) }
	m := newModel(o)
	p := tea.NewProgram(m, tea.WithAltScreen(), tea.WithMouseCellMotion())
	if _, err := p.Run(); err != nil { fmt.Fprintln(os.Stderr, "VPN Gate TUI:", err); os.Exit(1) }
}
