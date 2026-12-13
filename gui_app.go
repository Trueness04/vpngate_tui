//go:build gui

package main

import (
	"context"
	"fmt"
	"os"
	"sort"
	"sync"
	"time"

	"github.com/wailsapp/wails/v2/pkg/runtime"
)

type GUIApp struct {
	ctx context.Context
	mu sync.RWMutex
	servers []Server
	status string
	mirrors, answered int
	completed, total int
	busy bool
	opts options
}

type ServerItem struct {
	IP string `json:"ip"`
	Host string `json:"host"`
	Country string `json:"country"`
	CC string `json:"cc"`
	Port int `json:"port"`
	Protocol string `json:"protocol"`
	Ping *float64 `json:"ping"`
	Jitter *float64 `json:"jitter"`
	Loss *float64 `json:"loss"`
	Score float64 `json:"score"`
	Speed int `json:"speed"`
	Sessions int `json:"sessions"`
	Tested bool `json:"tested"`
	TCP bool `json:"tcp"`
	UDP bool `json:"udp"`
	SSTP bool `json:"sstp"`
	Favorite bool `json:"favorite"`
	Blacklisted bool `json:"blacklisted"`
	TCPPort int `json:"tcpPort"`
	UDPPort int `json:"udpPort"`
	DeepMessage string `json:"deepMessage"`
}

type Dashboard struct {
	Servers []ServerItem `json:"servers"`
	Status string `json:"status"`
	Mirrors int `json:"mirrors"`
	Answered int `json:"answered"`
	Completed int `json:"completed"`
	Total int `json:"total"`
	Busy bool `json:"busy"`
}

func NewGUIApp() *GUIApp {
	return &GUIApp{status:"Ready — fetch VPN Gate servers to begin", opts:options{out:defaultOut(), timeout:4, concurrency:24}}
}
func (a *GUIApp) startup(ctx context.Context) { a.ctx=ctx }
func (a *GUIApp) GetDashboard() Dashboard {
	a.mu.RLock(); defer a.mu.RUnlock()
	items:=make([]ServerItem,0,len(a.servers))
	for _,s:=range a.servers {
		items=append(items,ServerItem{IP:s.IP,Host:s.Host,Country:s.Country,CC:s.CC,Port:s.Port,Protocol:s.Proto,Ping:s.Latency,Jitter:s.Jitter,Loss:s.Loss,Score:s.Score,Speed:s.Speed,Sessions:s.Sessions,Tested:s.Tested,TCP:truth(s.OVPNTCP),UDP:truth(s.OVPNUDP),SSTP:truth(s.SSTP),Favorite:s.Favorite,Blacklisted:s.Blacklisted,TCPPort:s.OVPNTCPPort,UDPPort:s.OVPNUDPPort,DeepMessage:s.DeepMessage})
	}
	return Dashboard{Servers:items,Status:a.status,Mirrors:a.mirrors,Answered:a.answered,Completed:a.completed,Total:a.total,Busy:a.busy}
}
func (a *GUIApp) setStatus(s string) { a.mu.Lock();a.status=s;a.mu.Unlock();if a.ctx!=nil{runtime.EventsEmit(a.ctx,"dashboard:changed")} }
func (a *GUIApp) Refresh() error {
	a.mu.Lock();if a.busy{a.mu.Unlock();return fmt.Errorf("another operation is already running")};a.busy=true;a.completed=0;a.total=0;a.status="Discovering mirrors and fetching server lists…";a.mu.Unlock()
	if a.ctx!=nil{runtime.EventsEmit(a.ctx,"dashboard:changed")}
	ctx,cancel:=context.WithTimeout(context.Background(),90*time.Second);defer cancel()
	servers,mirrors,answered,err:=fetchServers(ctx,a.opts,func(s string){a.setStatus(s)})
	a.mu.Lock();defer a.mu.Unlock();a.busy=false;a.mirrors=mirrors;a.answered=answered
	if err!=nil{a.status="Fetch failed: "+err.Error();return err}
	states:=loadStates();for i:=range servers{st:=states[servers[i].IP];servers[i].Favorite=st.Favorite;servers[i].Blacklisted=st.Blacklisted}
	sort.Slice(servers,func(i,j int)bool{return servers[i].ReportedScore>servers[j].ReportedScore})
	a.servers=servers;a.status=fmt.Sprintf("Loaded %d unique servers · %d/%d sources responded",len(servers),answered,mirrors)
	if a.ctx!=nil{runtime.EventsEmit(a.ctx,"dashboard:changed")}
	return nil
}
func (a *GUIApp) TestAll() error {
	a.mu.Lock();if a.busy{a.mu.Unlock();return fmt.Errorf("another operation is already running")};if len(a.servers)==0{a.mu.Unlock();return fmt.Errorf("fetch servers first")};a.busy=true;a.completed=0;a.total=len(a.servers);a.status="Running concurrent network diagnostics…";servers:=append([]Server(nil),a.servers...);a.mu.Unlock()
	if a.ctx!=nil{runtime.EventsEmit(a.ctx,"dashboard:changed")}
	ctx,cancel:=context.WithTimeout(context.Background(),time.Duration(a.opts.timeout*10)*time.Duration(len(servers)+1)*time.Second);defer cancel()
	sem:=make(chan struct{},a.opts.concurrency);var wg sync.WaitGroup
	for i:=range servers{wg.Add(1);go func(i int){defer wg.Done();select{case sem<-struct{}{}:case <-ctx.Done():return};defer func(){<-sem}();testServer(ctx,&servers[i],time.Duration(a.opts.timeout)*time.Second);a.mu.Lock();a.servers[i]=servers[i];a.completed++;a.status=fmt.Sprintf("Diagnostics running · %d/%d endpoints tested",a.completed,a.total);a.mu.Unlock();if a.ctx!=nil{runtime.EventsEmit(a.ctx,"dashboard:changed")}}(i)}
	wg.Wait()
	a.mu.Lock();a.servers=servers;a.busy=false;a.status=fmt.Sprintf("Diagnostics finished · %d/%d endpoints processed",a.completed,a.total);_ = persistStates(a.servers);a.mu.Unlock()
	if a.ctx!=nil{runtime.EventsEmit(a.ctx,"dashboard:changed")}
	return ctx.Err()
}
func (a *GUIApp) ToggleFavorite(ip string) error {
	a.mu.Lock();defer a.mu.Unlock()
	for i:=range a.servers{if a.servers[i].IP==ip{a.servers[i].Favorite=!a.servers[i].Favorite;return persistStates(a.servers)}}
	return fmt.Errorf("server not found: %s",ip)
}
func (a *GUIApp) SaveProfile(ip string) error {
	if err := os.MkdirAll(a.opts.out, 0700); err != nil { return err }
	a.mu.RLock();defer a.mu.RUnlock()
	for _,s:=range a.servers{if s.IP==ip{return saveOVPN(s,a.opts.out)}}
	return fmt.Errorf("server not found: %s",ip)
}
