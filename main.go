//go:build !gui

package main

import (
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	tea "github.com/charmbracelet/bubbletea"
)

type options struct { proxy string; mirrors string; importFile string; out string; timeout int; concurrency int }
func main() {
	var o options
	flag.StringVar(&o.proxy,"proxy","","HTTP or SOCKS5 proxy for list downloads")
	flag.StringVar(&o.mirrors,"mirror","","additional VPN Gate mirror URL (repeat with comma-separated URLs)")
	flag.StringVar(&o.importFile,"import","","import VPN Gate API-format CSV")
	flag.StringVar(&o.out,"out",defaultOut(),"profile/export directory")
	flag.IntVar(&o.timeout,"timeout",4,"probe timeout in seconds")
	flag.IntVar(&o.concurrency,"concurrency",32,"maximum concurrent server tests")
	flag.Parse()
	if o.timeout<1 { o.timeout=4 }; if o.concurrency<1 { o.concurrency=32 }
	if err:=os.MkdirAll(o.out,0700); err!=nil { fmt.Fprintln(os.Stderr,err); os.Exit(1) }
	m:=newModel(o)
	p:=tea.NewProgram(m,tea.WithAltScreen(),tea.WithMouseCellMotion())
	if _,err:=p.Run(); err!=nil { fmt.Fprintln(os.Stderr,"VPN Gate TUI:",err); os.Exit(1) }
}
func defaultOut() string { h,e:=os.UserHomeDir(); if e!=nil{return "."}; d:=filepath.Join(h,"Downloads"); if st,e:=os.Stat(d);e==nil&&st.IsDir(){return d};return filepath.Join(h,"vpngate") }
func joinMirrors(s string) []string { var out []string; for _,v:=range strings.Split(s,","){if strings.TrimSpace(v)!=""{out=append(out,strings.TrimSpace(v))}};return out }
