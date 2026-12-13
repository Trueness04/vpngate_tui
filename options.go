package main

import (
	"os"
	"path/filepath"
	"strings"
)

type options struct {
	proxy string
	mirrors string
	importFile string
	out string
	timeout int
	concurrency int
}

func defaultOut() string {
	h, err := os.UserHomeDir()
	if err != nil { return "." }
	d := filepath.Join(h, "Downloads")
	if st, err := os.Stat(d); err == nil && st.IsDir() { return d }
	return filepath.Join(h, "vpngate")
}

func joinMirrors(s string) []string {
	var out []string
	for _, v := range strings.Split(s, ",") {
		if strings.TrimSpace(v) != "" { out = append(out, strings.TrimSpace(v)) }
	}
	return out
}
