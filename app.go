package main

import (
	"context"
	"fmt"
	"sort"
	"sync"
	"strings"
	"time"

	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/lipgloss"
)

type refreshedMsg struct{ servers []Server; mirrors, answered int; err error }
type testedMsg struct{ index int; server Server }
type deepMsg struct{ index int; server Server }
type model struct{
	opts options; servers []Server; selected int; status string; busy bool; mode string; query string; country string; filter string; sortBy string
	mirrors,answered int; width,height int; showAll bool
}
var titleStyle=lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("39"))
var muted=lipgloss.NewStyle().Foreground(lipgloss.Color("245"))
var good=lipgloss.NewStyle().Foreground(lipgloss.Color("42"))
var bad=lipgloss.NewStyle().Foreground(lipgloss.Color("196"))
var selectedStyle=lipgloss.NewStyle().Background(lipgloss.Color("24")).Foreground(lipgloss.Color("255"))
func newModel(o options)model{return model{opts:o,sortBy:"Score",status:"Ready — press r to fetch VPN Gate mirrors",width:110,height:32}}
func(m model)Init()tea.Cmd{return nil}
func(m model)visible()[]int{var a []int;for i,s:=range m.servers{switch m.filter{case "TCP":if s.Proto!="tcp"{continue};case "UDP":if s.Proto!="udp"{continue};case "TCP/443":if s.Proto!="tcp"||s.Port!=443{continue};case "SSTP ✔":if !truth(s.SSTP){continue};case "L2TP ✔":if !truth(s.L2TP){continue};case "OpenVPN ✔":if !truth(s.OVPNTCP)&&!truth(s.OVPNUDP){continue};case "★ Favorites":if !s.Favorite{continue};case "Blacklist":if !s.Blacklisted{continue}};if m.country!=""&&!strings.EqualFold(s.Country,m.country)&&!strings.EqualFold(s.CC,m.country){continue};q:=strings.ToLower(m.query);if q!=""&&!strings.Contains(strings.ToLower(s.IP+" "+s.Host+" "+s.Country),q){continue};a=append(a,i)};sort.SliceStable(a,func(i,j int)bool{x,y:=m.servers[a[i]],m.servers[a[j]];switch m.sortBy{case "Ping":if x.Latency==nil{return false};if y.Latency==nil{return true};return *x.Latency<*y.Latency;case "Jitter":if x.Jitter==nil{return false};if y.Jitter==nil{return true};return *x.Jitter<*y.Jitter;case "Speed":return x.Speed>y.Speed;case "Country":return x.Country<y.Country;default:return x.Score>y.Score}});return a}
func refreshCmd(o options)tea.Cmd{return func()tea.Msg{ctx,cancel:=context.WithTimeout(context.Background(),90*time.Second);defer cancel();s,n,a,e:=fetchServers(ctx,o,func(string){});return refreshedMsg{s,n,a,e}}}
func(m model)Update(msg tea.Msg)(tea.Model,tea.Cmd){
	switch x:=msg.(type){
	case tea.WindowSizeMsg:m.width=x.Width;m.height=x.Height
	case refreshedMsg:m.busy=false;m.mirrors=x.mirrors;m.answered=x.answered;if x.err!=nil{m.status="Fetch failed: "+x.err.Error()}else{m.servers=x.servers;states:=loadStates();for i:=range m.servers{st:=states[m.servers[i].IP];m.servers[i].Favorite=st.Favorite;m.servers[i].Blacklisted=st.Blacklisted};m.selected=0;m.status=fmt.Sprintf("Fetched %d unique servers from %d/%d responding mirrors",len(x.servers),x.answered,x.mirrors)}
	case testedMsg:m.servers[x.index]=x.server;m.busy=false;m.status=fmt.Sprintf("Test complete: %s · score %.0f/100",x.server.IP,x.server.Score);_ = appendHistory(x.server,"quick");_ = persistStates(m.servers)
	case batchTestMsg:m.servers=x.servers;m.busy=false;tested:=0;for _,s:=range m.servers{if s.Tested{tested++}};m.status=fmt.Sprintf("Batch finished: %d servers tested",tested);_ = persistStates(m.servers)
	case stabilityMsg:m.servers[x.index]=x.server;m.busy=false;m.status=fmt.Sprintf("Stability complete: %s · jitter %.1f ms · score %.0f",x.server.IP,floatValue(x.server.Jitter),x.server.Score);_ = appendHistory(x.server,"stability");_ = persistStates(m.servers)
	case deepMsg:m.servers[x.index]=x.server;m.busy=false;m.status=fmt.Sprintf("Deep test %s: %s",x.server.IP,x.server.DeepMessage);_ = appendHistory(x.server,"deep");_ = persistStates(m.servers)
	case tea.KeyMsg:
		k:=x.String()
		if m.mode=="search"{if k=="enter"{m.mode="";m.status="Search applied"}else if k=="esc"{m.query="";m.mode=""}else if k=="backspace"{if len(m.query)>0{m.query=m.query[:len(m.query)-1]}}else if len(k)==1{m.query+=k};if len(m.visible())==0{m.selected=0}else if m.selected>=len(m.visible()){m.selected=len(m.visible())-1};return m,nil}
		if m.mode=="country"{if k=="enter"{m.mode="";m.status="Country filter applied"}else if k=="esc"{m.country="";m.mode=""}else if k=="backspace"{if len(m.country)>0{m.country=m.country[:len(m.country)-1]}}else if len(k)==1{m.country+=k};if len(m.visible())==0{m.selected=0}else if m.selected>=len(m.visible()){m.selected=len(m.visible())-1};return m,nil}
		switch k{
		case "q","ctrl+c":return m,tea.Quit
		case "r":if !m.busy{m.busy=true;m.status="Discovering current mirrors and fetching server CSV…";return m,refreshCmd(m.opts)}
		case "up","k":if m.selected>0{m.selected--}
		case "1":m.sortBy="Score";m.selected=0
		case "2":m.sortBy="Ping";m.selected=0
		case "3":m.sortBy="Jitter";m.selected=0
		case "4":m.sortBy="Speed";m.selected=0
		case "5":m.sortBy="Country";m.selected=0
		case "down","j":if m.selected<len(m.visible())-1{m.selected++}
		case "/":m.mode="search";m.query=""
		case "n":m.mode="country";m.country=""
		case "esc":m.query="";m.country=""
		case "t":if !m.busy&&len(m.visible())>0{idx:=m.visible()[m.selected];m.busy=true;m.status="Running independent TCP/UDP/TLS/IKE/ICMP probes…";return m,testCmd(m.servers[idx],idx,m.opts.timeout)}
		case "T":if !m.busy&&len(m.visible())>0{ids:=m.visible();m.busy=true;m.status=fmt.Sprintf("Testing %d servers (24 concurrent workers)…",len(ids));return m,testAllCmd(m.servers,ids,m.opts.timeout)}
		case "d":if !m.busy&&len(m.visible())>0{idx:=m.visible()[m.selected];m.busy=true;m.status="Running native OpenVPN TCP/UDP handshake deep test…";return m,deepCmd(m.servers[idx],idx,m.opts.timeout)}
		case "u":if !m.busy&&len(m.visible())>0{idx:=m.visible()[m.selected];m.busy=true;m.status="Running 3-round stability test…";return m,stabilityCmd(m.servers[idx],idx,m.opts.timeout)}
		case "c":if len(m.visible())>0{idx:=m.visible()[m.selected];if e:=startOpenVPN(m.servers[idx],m.opts.out);e!=nil{m.status="Connect failed: "+e.Error()}else{m.status="OpenVPN started for "+m.servers[idx].IP}}
		case "e":if p,e:=exportServers(m.servers,m.opts.out);e!=nil{m.status="Export failed: "+e.Error()}else{m.status="Exported "+p}
		case "p":filters:=[]string{"All","TCP","UDP","TCP/443","SSTP ✔","L2TP ✔","OpenVPN ✔","★ Favorites","Blacklist"};for i,v:=range filters{if v==m.filter{m.filter=filters[(i+1)%len(filters)];break};if m.filter==""{m.filter="TCP";break}};m.selected=0
		case "x":if len(m.visible())>0{idx:=m.visible()[m.selected];m.servers[idx].Blacklisted=!m.servers[idx].Blacklisted;_ = persistStates(m.servers)}
		case "h":rows,e:=readHistory(3);if e!=nil{m.status="History: no saved tests yet"}else{m.status=fmt.Sprintf("History contains %d recent entries; stored in %s",len(rows),historyPath())}
		case "s":if len(m.visible())>0{idx:=m.visible()[m.selected];if e:=saveOVPN(m.servers[idx],m.opts.out);e!=nil{m.status="Save failed: "+e.Error()}else{m.status="Saved .ovpn to "+m.opts.out}}
		case "f":if len(m.visible())>0{idx:=m.visible()[m.selected];m.servers[idx].Favorite=!m.servers[idx].Favorite;_ = persistStates(m.servers)}
		case "a":if len(m.visible())>0{ids:=m.visible();var best *Server;for _,i:=range ids{s:=&m.servers[i];if s.Tested&&(truth(s.Deep)||truth(s.OVPNTCP)||truth(s.OVPNUDP)||truth(s.SSTP)){if best==nil||s.Score>best.Score{best=s}}};if best==nil{m.status="No verified candidate yet — run T to test all servers"}else if e:=startOpenVPN(*best,m.opts.out);e!=nil{m.status="Auto-best failed: "+e.Error()}else{m.status="Auto-best started "+best.IP}}
		}
	}
	if len(m.visible())==0{m.selected=0}else if m.selected>=len(m.visible()){m.selected=len(m.visible())-1}
	return m,nil
}
func testCmd(s Server,i,seconds int)tea.Cmd{return func()tea.Msg{ctx,c:=context.WithTimeout(context.Background(),time.Duration(seconds*8)*time.Second);defer c();testServer(ctx,&s,time.Duration(seconds)*time.Second);return testedMsg{i,s}}}
func testAllCmd(all []Server,ids []int,seconds int)tea.Cmd{return func()tea.Msg{ctx,c:=context.WithTimeout(context.Background(),time.Duration(seconds*10)*time.Duration(len(ids)+1)*time.Second);defer c();sem:=make(chan struct{},24);var wg sync.WaitGroup;for _,idx:=range ids{wg.Add(1);go func(i int){defer wg.Done();select{case sem<-struct{}{}:case <-ctx.Done():return};defer func(){<-sem}();testServer(ctx,&all[i],time.Duration(seconds)*time.Second)}(idx)};wg.Wait();return batchTestMsg{all}}}
type batchTestMsg struct{servers []Server}
type stabilityMsg struct{index int;server Server}
func stabilityCmd(s Server,i,seconds int)tea.Cmd{return func()tea.Msg{ctx,c:=context.WithTimeout(context.Background(),time.Duration(seconds*30)*time.Second);defer c();stabilityTest(ctx,&s,time.Duration(seconds)*time.Second);return stabilityMsg{i,s}}}
func floatValue(v *float64)float64{if v==nil{return 0};return *v}
func deepCmd(s Server,i,seconds int)tea.Cmd{return func()tea.Msg{ctx,c:=context.WithTimeout(context.Background(),time.Duration(seconds*8)*time.Second);defer c();deepTest(ctx,&s,time.Duration(seconds*8)*time.Second);return deepMsg{i,s}}}
func(m model)View()string{
	var b strings.Builder
	b.WriteString(titleStyle.Render(" VPN GATE TUI — GO EDITION "));b.WriteString(muted.Render("  native Go · protocol evidence, not guesses"));b.WriteString("\n")
	b.WriteString(fmt.Sprintf("Filter: %s / %s   Sort: %s   Search: %s   Servers: %d   Mirrors: %d/%d\n",value(m.country,"All countries"),value(m.filter,"All"),m.sortBy,value(m.query,"—"),len(m.visible()),m.answered,m.mirrors))
	b.WriteString(" #  COUNTRY              IP              PORT  TRANSPORT  PING    LOSS   OVPN-TCP OVPN-UDP SSTP L2TP SCORE\n")
	b.WriteString(strings.Repeat("─",min(m.width,112))+"\n")
	ids:=m.visible();limit:=m.height-10;if limit<5{limit=5};start:=0;if m.selected>=limit{start=m.selected-limit+1};end:=min(len(ids),start+limit)
	for row:=start;row<end;row++{i:=ids[row];s:=m.servers[i];ping,loss:="—","—";if s.Latency!=nil{ping=fmt.Sprintf("%.0fms",*s.Latency)};if s.Loss!=nil{loss=fmt.Sprintf("%.0f%%",*s.Loss)}
		line:=fmt.Sprintf("%3d %-20.20s %-15s %5d %-9s %7s %6s %-8s %-8s %-4s %-4s %5.0f",i+1,s.Country,s.IP,s.Port,strings.ToUpper(s.Proto),ping,loss,mark(s.OVPNTCP),mark(s.OVPNUDP),mark(s.SSTP),mark(s.L2TP),s.Score)
		if row==m.selected{b.WriteString(selectedStyle.Render(line))}else{b.WriteString(line)};b.WriteByte('\n')
	}
	if len(ids)==0{b.WriteString(muted.Render("No servers. Press r to refresh or use --import servers.csv."));b.WriteByte('\n')}
	b.WriteString("\n")
	if len(ids)>0{idx:=ids[min(m.selected,len(ids)-1)];s:=m.servers[idx];b.WriteString(titleStyle.Render("Selected server details")+"\n");b.WriteString(fmt.Sprintf("%s · %s (%s) · advertised %d Mbps · sessions %d\n",s.IP,s.Host,s.Country,s.Speed,s.Sessions));b.WriteString(fmt.Sprintf("Evidence: TCP=%s UDP=%s SSTP=%s TLS=%s L2TP/IKE=%s Deep=%s\n",mark(s.OVPNTCP),mark(s.OVPNUDP),mark(s.SSTP),mark(s.TLS),mark(s.L2TP),deepMark(s.Deep)));if s.DeepMessage!=""{b.WriteString("Deep: "+s.DeepMessage+"\n")};b.WriteString("Score is based only on confirmed protocol response + measured ICMP latency/jitter/loss + reported load/speed. A dash is UNKNOWN, not failure.\n")}
	if m.busy{b.WriteString(good.Render("● "+m.status))}else{b.WriteString(muted.Render(m.status))};b.WriteString("\n")
	b.WriteString(muted.Render("r Refresh  t Test selected  T Test all  d Deep OpenVPN  n Country  / Search  s Save OVPN  f Favorite  x Blacklist  p Filter  u Stability  c Connect  e Export  h History  1-5 Sort  ↑↓ Select  Esc Clear  q Quit"))
	if m.mode=="search"{b.WriteString("\nSearch: "+m.query+"▌")}else if m.mode=="country"{b.WriteString("\nCountry (name or ISO code): "+m.country+"▌")}
	return b.String()
}
func mark(p *bool)string{if p==nil{return "—"};if *p{return good.Render("YES")};return bad.Render("NO")}
func deepMark(p *bool)string{if p==nil{return "N/A"};return mark(p)}
