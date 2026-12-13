package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"crypto/tls"
	"encoding/base64"
	"encoding/csv"
	"encoding/json"
	"encoding/binary"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/net/proxy"
)

const userAgent = "Mozilla/5.0 (compatible; VPNGateTUI-Go/2.0)"
const sstpPath = "/sra_{BA195980-CD49-458b-9E23-C84EE0ADCD75}/"
var ipPortRE = regexp.MustCompile(`https?://(?:[0-9]{1,3}\.){3}[0-9]{1,3}:[0-9]{2,5}(?:/[^\s"'<>]*)?`)

type Server struct {
	IP, Host, Country, CC, Config, Proto string
	Port, ReportedPing, ReportedScore, Speed, Sessions int
	PingSamples []float64
	OVPNTCP, OVPNUDP, SSTP, TLS, L2TP *bool
	OVPNTCPPort, OVPNUDPPort int
	Deep *bool
	DeepMessage string
	Latency, Jitter, Loss *float64
	Score float64
	Tested bool
	Favorite bool
	Blacklisted bool
}
func boolp(v bool)*bool{return &v}
func fp(v float64)*float64{return &v}
func median(v []float64) float64 { if len(v)==0{return 0}; x:=append([]float64(nil),v...);sort.Float64s(x);if len(x)%2==1{return x[len(x)/2]};return (x[len(x)/2-1]+x[len(x)/2])/2 }
func parseOVPN(s string)(string,int){ p:= "tcp"; port:=443; for _,l:=range strings.Split(s,"\n"){f:=strings.Fields(strings.TrimSpace(l));if len(f)>=2&&f[0]=="proto"{p=f[1]};if len(f)>=3&&f[0]=="remote"{if n,e:=strconv.Atoi(f[2]);e==nil{port=n}}};return p,port }
func parseVPNCSV(data []byte) ([]Server,error) {
	r:=csv.NewReader(bytes.NewReader(data));r.FieldsPerRecord=-1;r.LazyQuotes=true
	var header []string; var out []Server
	for { row,e:=r.Read();if e==io.EOF{break};if e!=nil{continue};if len(row)==0{continue}
		if header==nil { if strings.Contains(strings.Join(row,","),"OpenVPN_ConfigData_Base64") {header=row};continue }
		m:=map[string]string{};for i,k:=range header{if i<len(row){m[strings.TrimSpace(strings.TrimPrefix(k,"#"))]=strings.TrimSpace(row[i])}}
		ip:=m["IP"];if net.ParseIP(ip)==nil{continue}
		cfg:="";if b,e:=base64.StdEncoding.DecodeString(m["OpenVPN_ConfigData_Base64"]);e==nil{cfg=string(b)}
		if cfg==""{continue}
		p,port:=parseOVPN(cfg);out=append(out,Server{IP:ip,Host:m["HostName"],Country:value(m["CountryLong"],"?"),CC:m["CountryShort"],Config:cfg,Proto:p,Port:port,ReportedPing:atoi(m["Ping"]),ReportedScore:atoi(m["Score"]),Speed:atoi(m["Speed"]),Sessions:atoi(m["NumVpnSessions"])})
	}
	return out,nil
}
func value(s,d string)string{if s==""{return d};return s}
func atoi(s string)int{n,_:=strconv.Atoi(s);return n}
func parseMirrors(body []byte) []string {
	seen:=map[string]bool{};var out []string
	add:=func(raw string){u,e:=url.Parse(strings.TrimRight(raw,".,);"));if e!=nil||u.Hostname()==""{return};p:=u.Port();if p==""{return};v:=u.Scheme+"://"+net.JoinHostPort(u.Hostname(),p)+"/";if !seen[v]{seen[v]=true;out=append(out,v)}}
	for _,m:=range ipPortRE.FindAllString(string(body),-1){add(m)}
	var records []map[string]any
	if json.Unmarshal(body,&records)==nil { for _,r:=range records { ip,_:=r["IP"].(string); port:=fmt.Sprint(r["PORT"]); if net.ParseIP(ip)!=nil { if n,e:=strconv.Atoi(port);e==nil&&n>0&&n<65536 { add("http://"+net.JoinHostPort(ip,strconv.Itoa(n))) } } } }
	sc:=bufio.NewScanner(bytes.NewReader(body));for sc.Scan(){f:=strings.FieldsFunc(sc.Text(),func(r rune)bool{return r==','||r==':'||r==';'||r==' '||r=='\t'});if len(f)>=2&&net.ParseIP(f[0])!=nil{if p,e:=strconv.Atoi(f[1]);e==nil&&p>0&&p<65536{add("http://"+net.JoinHostPort(f[0],strconv.Itoa(p)))}}}
	return out
}
func httpClient(proxyURL string, timeout time.Duration)(*http.Client,error){
	tr:=&http.Transport{TLSClientConfig:&tls.Config{MinVersion:tls.VersionTLS10},MaxIdleConns:64,IdleConnTimeout:20*time.Second}
	if proxyURL!="" {u,e:=url.Parse(proxyURL);if e!=nil{return nil,e};if u.Scheme=="socks5"||u.Scheme=="socks5h"{d,e:=proxy.FromURL(u,proxy.Direct);if e!=nil{return nil,e};tr.DialContext=func(ctx context.Context,network,addr string)(net.Conn,error){return d.Dial(network,addr)}}else{tr.Proxy=http.ProxyURL(u)}}
	return &http.Client{Transport:tr,Timeout:timeout,CheckRedirect:func(req *http.Request,via []*http.Request)error{if len(via)>=5{return fmt.Errorf("too many redirects")};return nil}},nil
}
func fetch(ctx context.Context,c *http.Client,raw string)([]byte,error){req,e:=http.NewRequestWithContext(ctx,"GET",raw,nil);if e!=nil{return nil,e};req.Header.Set("User-Agent",userAgent);resp,e:=c.Do(req);if e!=nil{return nil,e};defer resp.Body.Close();if resp.StatusCode!=200{return nil,fmt.Errorf("HTTP %d",resp.StatusCode)};return io.ReadAll(io.LimitReader(resp.Body,32<<20))}
func discover(ctx context.Context,o options,status func(string))([]string,error){
	c,e:=httpClient(o.proxy,15*time.Second);if e!=nil{return nil,e}
	sources:=[]string{"https://www.vpngate.net/en/sites.aspx","https://www.vpngate.net/","https://raw.githubusercontent.com/kusrabyzarc/vpngate-daily-mirrors/main/mirrors.csv","https://raw.githubusercontent.com/kusrabyzarc/vpngate-daily-mirrors/main/mirrors.json"}
	var mu sync.Mutex;set:=map[string]bool{};var wg sync.WaitGroup
	for _,u:=range joinMirrors(o.mirrors){set[u]=true}
	for _,u:=range sources{wg.Add(1);go func(u string){defer wg.Done();b,e:=fetch(ctx,c,u);if e!=nil{status("Mirror directory failed: "+u+" — "+e.Error());return};for _,m:=range parseMirrors(b){mu.Lock();set[m]=true;mu.Unlock()}}(u)}
	wg.Wait();out:=make([]string,0,len(set));for m:=range set{out=append(out,m)};sort.Strings(out)
	if len(out)==0{return nil,fmt.Errorf("no mirror addresses discovered; use --proxy, --mirror or --import")}
	return out,nil
}
type snapshotIndex struct {
	SchemaVersion int `json:"schema_version"`
	DataCommit string `json:"data_commit"`
	FetchedAt string `json:"fetched_at"`
	Files map[string]struct { SHA256 string `json:"sha256"`; Bytes int64 `json:"bytes"` } `json:"files"`
}
type snapshotServer struct {
	IP string `json:"ip"`; Hostname string `json:"hostname"`; CountryName string `json:"country_name"`; CountryCode string `json:"country_code"`
	Config string `json:"openvpn_config_base64"`; Score int `json:"score"`; Ping float64 `json:"ping_ms"`; Speed int `json:"speed_bps"`; Sessions int `json:"num_vpn_sessions"`
}
func parseSnapshotJSON(data []byte)([]Server,error){
	var doc struct{Servers []snapshotServer `json:"servers"`}
	if e:=json.Unmarshal(data,&doc);e!=nil{return nil,e}
	out:=make([]Server,0,len(doc.Servers))
	for _,v:=range doc.Servers{if net.ParseIP(v.IP)==nil||v.Config==""{continue};cfg,e:=base64.StdEncoding.DecodeString(v.Config);if e!=nil{continue};proto,port:=parseOVPN(string(cfg));out=append(out,Server{IP:v.IP,Host:v.Hostname,Country:value(v.CountryName,"?"),CC:v.CountryCode,Config:string(cfg),Proto:proto,Port:port,ReportedScore:v.Score,ReportedPing:int(v.Ping),Speed:v.Speed,Sessions:v.Sessions})}
	return out,nil
}
func fetchSnapshotServers(ctx context.Context,c *http.Client)([]Server,int,int,error){
	indexURLs:=[]string{"https://raw.githubusercontent.com/GeorgeXie2333/vpngate-list-mirror/main/latest.json","https://cdn.jsdelivr.net/gh/GeorgeXie2333/vpngate-list-mirror@main/latest.json"}
	type indexed struct{doc snapshotIndex;stamp time.Time}
	idxs:=make(chan indexed,len(indexURLs));var iwg sync.WaitGroup
	for _,u:=range indexURLs{iwg.Add(1);go func(u string){defer iwg.Done();b,e:=fetch(ctx,c,u);if e!=nil{return};var d snapshotIndex;if json.Unmarshal(b,&d)!=nil||d.SchemaVersion!=1||!regexp.MustCompile(`^[0-9a-f]{40}$`).MatchString(d.DataCommit){return};stamp,e:=time.Parse(time.RFC3339,d.FetchedAt);if e!=nil{return};age:=time.Since(stamp);if age < -5*time.Minute||age>24*time.Hour{return};file,ok:=d.Files["data/servers.json"];if !ok||!regexp.MustCompile(`^[0-9a-f]{64}$`).MatchString(file.SHA256)||file.Bytes<=0{return};idxs<-indexed{d,stamp}}(u)}
	iwg.Wait();close(idxs)
	var best *indexed;for v:=range idxs{if best==nil||v.stamp.After(best.stamp){x:=v;best=&x}}
	if best==nil{return nil,0,len(indexURLs),fmt.Errorf("no fresh, valid snapshot index (older than 24 hours is rejected)")}
	commit:=best.doc.DataCommit;desc:=best.doc.Files["data/servers.json"]
	urls:=[]string{
		"https://cdn.jsdelivr.net/gh/GeorgeXie2333/vpngate-list-mirror@"+commit+"/data/servers.json",
		"https://fastly.jsdelivr.net/gh/GeorgeXie2333/vpngate-list-mirror@"+commit+"/data/servers.json",
		"https://gcore.jsdelivr.net/gh/GeorgeXie2333/vpngate-list-mirror@"+commit+"/data/servers.json",
		"https://testingcf.jsdelivr.net/gh/GeorgeXie2333/vpngate-list-mirror@"+commit+"/data/servers.json",
		"https://quantil.jsdelivr.net/gh/GeorgeXie2333/vpngate-list-mirror@"+commit+"/data/servers.json",
		"https://raw.githubusercontent.com/GeorgeXie2333/vpngate-list-mirror/"+commit+"/data/servers.json",
		"https://raw.githubusercontent.com/AbolDev/vpngate-mirror/main/vpngate.csv",
		"https://cdn.jsdelivr.net/gh/AbolDev/vpngate-mirror@main/vpngate.csv",
	}
	var mu sync.Mutex;merged:=map[string]Server{};okCount:=0;sem:=make(chan struct{},8);var wg sync.WaitGroup
	for _,u:=range urls{wg.Add(1);go func(u string){defer wg.Done();select{case sem<-struct{}{}:case <-ctx.Done():return};defer func(){<-sem}();b,e:=fetch(ctx,c,u);if e!=nil{return};var rows []Server
		if strings.Contains(u,"GeorgeXie2333"){sum:=sha256.Sum256(b);if int64(len(b))!=desc.Bytes||hex.EncodeToString(sum[:])!=desc.SHA256{return};rows,e=parseSnapshotJSON(b)}else{rows,e=parseVPNCSV(b)}
		if e!=nil||len(rows)==0{return};mu.Lock();okCount++;for _,v:=range rows{old,exists:=merged[v.IP];if !exists||v.ReportedScore>old.ReportedScore{merged[v.IP]=v}};mu.Unlock()
	}(u)}
	wg.Wait();out:=make([]Server,0,len(merged));for _,v:=range merged{out=append(out,v)};return out,okCount,len(urls),nil
}
func fetchServers(ctx context.Context,o options,status func(string))([]Server,int,int,error){
	if o.importFile!=""{b,e:=os.ReadFile(o.importFile);if e!=nil{return nil,0,0,e};s,e:=parseVPNCSV(b);return s,1,1,e}
	c,e:=httpClient(o.proxy,18*time.Second);if e!=nil{return nil,0,0,e}
	mirrors,mirrorDiscoveryErr:=discover(ctx,o,status)
	merged:=map[string]Server{};mirrorOK:=0
	if len(mirrors)>0{
		var mu sync.Mutex;sem:=make(chan struct{},12);var wg sync.WaitGroup
		for _,base:=range mirrors{wg.Add(1);go func(base string){defer wg.Done();select{case sem<-struct{}{}:case <-ctx.Done():return};defer func(){<-sem}();u:=strings.TrimRight(base,"/")+"/api/iphone/";b,e:=fetch(ctx,c,u);if e!=nil{return};rows,e:=parseVPNCSV(b);if e!=nil||len(rows)==0{return};mu.Lock();mirrorOK++;for _,v:=range rows{old,yes:=merged[v.IP];if !yes||v.ReportedScore>old.ReportedScore{merged[v.IP]=v}};mu.Unlock()}(base)}
		wg.Wait()
	}
	snapshots,snapshotOK,snapshotTotal,snapshotErr:=fetchSnapshotServers(ctx,c)
	for _,v:=range snapshots{old,yes:=merged[v.IP];if !yes||v.ReportedScore>old.ReportedScore{merged[v.IP]=v}}
	out:=make([]Server,0,len(merged));for _,v:=range merged{out=append(out,v)};sort.Slice(out,func(i,j int)bool{return out[i].ReportedScore>out[j].ReportedScore})
	total:=len(mirrors)+snapshotTotal;answered:=mirrorOK+snapshotOK
	if len(out)==0{return nil,total,answered,fmt.Errorf("no valid VPN Gate servers: daily mirrors %d/%d answered; fresh snapshot mirrors %d/%d answered; discovery: %v; snapshot: %v",mirrorOK,len(mirrors),snapshotOK,snapshotTotal,mirrorDiscoveryErr,snapshotErr)}
	status(fmt.Sprintf("VPN Gate sources: daily mirrors %d/%d · pinned snapshots %d/%d · %d unique IPs",mirrorOK,len(mirrors),snapshotOK,snapshotTotal,len(out)))
	return out,total,answered,nil
}
func tcpProbe(ctx context.Context,ip string,port int,timeout time.Duration)bool{d:=net.Dialer{Timeout:timeout};c,e:=d.DialContext(ctx,"tcp",net.JoinHostPort(ip,strconv.Itoa(port)));if e!=nil{return false};c.Close();return true}
func udpExchange(ctx context.Context,ip string,port int,payload []byte,timeout time.Duration)([]byte,float64,error){d:=net.Dialer{Timeout:timeout};c,e:=d.DialContext(ctx,"udp",net.JoinHostPort(ip,strconv.Itoa(port)));if e!=nil{return nil,0,e};defer c.Close();deadline:=time.Now().Add(timeout);if dl,ok:=ctx.Deadline();ok&&dl.Before(deadline){deadline=dl};_ = c.SetDeadline(deadline);t:=time.Now();if _,e=c.Write(payload);e!=nil{return nil,0,e};b:=make([]byte,2048);n,e:=c.Read(b);return b[:n],float64(time.Since(t).Microseconds())/1000,e}
func ovpnReset(sid []byte,tcp bool)[]byte{b:=append([]byte{56},sid...);b=append(b,0,0,0,0);if tcp{p:=make([]byte,2);binary.BigEndian.PutUint16(p,uint16(len(b)));return append(p,b...)};return b}
func ovpnReply(b,sid []byte,tcp bool)bool{if tcp{if len(b)<2{return false};n:=int(binary.BigEndian.Uint16(b[:2]));if n<13||len(b)<n+2{return false};b=b[2:n+2]};return len(b)>=13&&b[0]>>3==8&&bytes.Equal(b[1:9],sid)}
func ovpnProbe(ctx context.Context,ip string,port int,proto string,timeout time.Duration)(bool,float64){sid:=make([]byte,8);rand.Read(sid);pkt:=ovpnReset(sid,proto=="tcp");if proto=="udp"{b,ms,e:=udpExchange(ctx,ip,port,pkt,timeout);return e==nil&&ovpnReply(b,sid,false),ms}
	d:=net.Dialer{Timeout:timeout};c,e:=d.DialContext(ctx,"tcp",net.JoinHostPort(ip,strconv.Itoa(port)));if e!=nil{return false,0};defer c.Close();c.SetDeadline(time.Now().Add(timeout));t:=time.Now();if _,e=c.Write(pkt);e!=nil{return false,0};head:=make([]byte,2);if _,e=io.ReadFull(c,head);e!=nil{return false,0};n:=int(binary.BigEndian.Uint16(head));if n<13||n>65535{return false,0};body:=make([]byte,n);if _,e=io.ReadFull(c,body);e!=nil{return false,0};return ovpnReply(append(head,body...),sid,true),float64(time.Since(t).Microseconds())/1000
}
func ping(ctx context.Context,ip string,timeout time.Duration)(float64,bool){args:=[]string{"-n","-c","1","-W",strconv.Itoa(max(1,int(timeout.Seconds()))),ip};if isWindows(){args=[]string{"-n","1","-w",strconv.Itoa(int(timeout.Milliseconds())),ip}};cmd:=exec.CommandContext(ctx,"ping",args...);b,e:=cmd.CombinedOutput();if e!=nil{return 0,false};re:=regexp.MustCompile(`time[=<]\s*([0-9.]+)\s*ms`);m:=re.FindSubmatch(b);if len(m)>1{v,_:=strconv.ParseFloat(string(m[1]),64);return v,true};return 0,false}
func isWindows()bool{return os.PathSeparator=='\\'}
func testServer(ctx context.Context,s *Server,timeout time.Duration){
	s.PingSamples=nil;s.Latency=nil;s.Jitter=nil;s.Loss=nil;s.OVPNTCP=nil;s.OVPNUDP=nil;s.OVPNTCPPort=0;s.OVPNUDPPort=0;s.SSTP=nil;s.TLS=nil;s.L2TP=nil;s.Deep=nil;s.DeepMessage="";s.Tested=false
	var mu sync.Mutex;var wg sync.WaitGroup
	for i:=0;i<3;i++{wg.Add(1);go func(){defer wg.Done();if ms,ok:=ping(ctx,s.IP,timeout);ok{mu.Lock();s.PingSamples=append(s.PingSamples,ms);mu.Unlock()}}()}
	wg.Add(1);go func(){defer wg.Done();ok,port:=probeOpenVPNPorts(ctx,s.IP,[]int{s.Port,443,1194,1195,1197,1294,8080,8443}, "tcp",timeout);s.OVPNTCP=boolp(ok);s.OVPNTCPPort=port}()
	wg.Add(1);go func(){defer wg.Done();ok,port:=probeOpenVPNPorts(ctx,s.IP,[]int{s.Port,1194,443,1195,1197,1294,8080,8443,53}, "udp",timeout);s.OVPNUDP=boolp(ok);s.OVPNUDPPort=port}()
	wg.Add(1);go func(){defer wg.Done();conn,e:=tls.DialWithDialer(&net.Dialer{Timeout:timeout}, "tcp",net.JoinHostPort(s.IP,"443"),&tls.Config{InsecureSkipVerify:true,MinVersion:tls.VersionTLS10});if e!=nil{s.TLS=boolp(false);s.SSTP=boolp(false);return};defer conn.Close();s.TLS=boolp(true);conn.SetDeadline(time.Now().Add(timeout));fmt.Fprintf(conn,"SSTP_DUPLEX_POST %s HTTP/1.1\r\nHost: %s\r\nContent-Length: 18446744073709551615\r\nSSTPCORRELATIONID: {00000000-0000-0000-0000-000000000000}\r\n\r\n",sstpPath,s.Host);buf:=make([]byte,256);n,_:=conn.Read(buf);s.SSTP=boolp(bytes.HasPrefix(buf[:n],[]byte("HTTP/1.1 200")))}()
	wg.Add(1);go func(){defer wg.Done();packet:=ikeInit();b,_,e:=udpExchange(ctx,s.IP,500,packet,timeout);s.L2TP=boolp(e==nil&&len(b)>=8&&bytes.Equal(b[:8],packet[:8]))}()
	wg.Wait();s.Tested=true
	if len(s.PingSamples)>0{avg:=0.0;for _,v:=range s.PingSamples{avg+=v};avg/=float64(len(s.PingSamples));s.Latency=fp(avg);dev:=0.0;for _,v:=range s.PingSamples{dev+=(v-avg)*(v-avg)};s.Jitter=fp(math.Sqrt(dev/float64(len(s.PingSamples))));s.Loss=fp(float64(3-len(s.PingSamples))/3*100)}
	s.Score=score(s)
}
func ikeInit()[]byte{
	cookie:=make([]byte,8);_,_=rand.Read(cookie)
	attr:=func(t,v uint16)[]byte{b:=make([]byte,4);binary.BigEndian.PutUint16(b,0x8000|t);binary.BigEndian.PutUint16(b[2:],v);return b}
	transform:=func(num byte,last bool,enc uint16)[]byte{
		attrs:=attr(1,enc)
		if enc==7{attrs=append(attrs,attr(14,128)...)}
		attrs=append(attrs,attr(2,2)...);attrs=append(attrs,attr(3,1)...);attrs=append(attrs,attr(4,2)...);attrs=append(attrs,attr(11,1)...);attrs=append(attrs,attr(12,28800)...)
		b:=make([]byte,8);if last{b[0]=0}else{b[0]=3};binary.BigEndian.PutUint16(b[2:],uint16(8+len(attrs)));b[4]=num;b[5]=1;return append(b,attrs...)
	}
	transforms:=append(transform(1,false,7),transform(2,true,5)...)
	prop:=make([]byte,8);binary.BigEndian.PutUint16(prop[2:],uint16(8+len(transforms)));prop[4]=1;prop[5]=1;prop[7]=2;prop=append(prop,transforms...)
	sa:=make([]byte,12);binary.BigEndian.PutUint16(sa[2:],uint16(12+len(prop)));binary.BigEndian.PutUint32(sa[4:],1);binary.BigEndian.PutUint32(sa[8:],1);sa=append(sa,prop...)
	h:=append(cookie,make([]byte,8)...);h=append(h,1,0x10,2,0,0,0,0,0);length:=make([]byte,4);binary.BigEndian.PutUint32(length,uint32(28+len(sa)));h=append(h,length...);return append(h,sa...)
}
func score(s *Server)float64{if !s.Tested{return 0};proto:=0.0;if truth(s.Deep)||truth(s.OVPNTCP)||truth(s.OVPNUDP){proto=100}else if truth(s.SSTP){proto=80};if proto==0{return 0};lat,jit,loss:=100.0,100.0,100.0;if s.Latency!=nil{lat=math.Max(0,100-math.Max(0,(*s.Latency-100)*.2))};if s.Jitter!=nil{jit=math.Max(0,100-*s.Jitter*2)};if s.Loss!=nil{loss=math.Max(0,100-*s.Loss)};speed:=math.Min(100,float64(s.Speed)/1e6*1.5);load:=math.Max(0,100-float64(s.Sessions)/3);return .4*proto+.2*lat+.15*jit+.15*loss+.05*speed+.05*load}
func truth(p *bool)bool{return p!=nil&&*p}
func saveOVPN(s Server,out string)error{name:=strings.NewReplacer(":","_","/","_","\\","_").Replace(s.Country+"-"+s.IP)+".ovpn";return os.WriteFile(filepath.Join(out,name),[]byte(s.Config),0600)}
func deepTest(ctx context.Context,s *Server,timeout time.Duration) {
	s.Deep=nil;s.DeepMessage="running native OpenVPN protocol handshake checks"
	ports:=[]int{s.Port,1194};if s.Port==1194{ports=[]int{1194}};ports=uniquePorts(ports)
	type result struct{proto string;port int;ok bool}
	results:=make(chan result,10);var wg sync.WaitGroup
	for _,proto:=range []string{"tcp","udp"}{for _,port:=range ports{for n:=0;n<3;n++{wg.Add(1);go func(proto string,port int){defer wg.Done();ok,_:=ovpnProbe(ctx,s.IP,port,proto,timeout);results<-result{proto,port,ok}}(proto,port)}}}
	go func(){wg.Wait();close(results)}()
	tcpOK,udpOK:=0,0
	for r:=range results{if r.ok{if r.proto=="tcp"{tcpOK++}else{udpOK++}}}
	if tcpOK+udpOK>=3{s.Deep=boolp(true);s.DeepMessage=fmt.Sprintf("OpenVPN control-channel handshake confirmed: TCP %d/%d, UDP %d/%d (not an authenticated tunnel)",tcpOK,3*len(ports),udpOK,3*len(ports))}else{s.Deep=boolp(false);s.DeepMessage=fmt.Sprintf("No reliable OpenVPN handshake: TCP %d/%d, UDP %d/%d",tcpOK,3*len(ports),udpOK,3*len(ports))}
	if ctx.Err()!=nil{s.Deep=nil;s.DeepMessage="Deep test cancelled or timed out"}
	s.Score=score(s)
}
func lastLines(s string,n int)string{a:=strings.Split(strings.TrimSpace(s),"\n");if len(a)>n{a=a[len(a)-n:]};return strings.Join(a," | ")}

func startOpenVPN(s Server,out string) error {
	if e:=saveOVPN(s,out);e!=nil{return e}
	name:=strings.NewReplacer(":","_","/","_","\\","_").Replace(s.Country+"-"+s.IP)+".ovpn"
	path:=filepath.Join(out,name)
	var cmd *exec.Cmd
	if isWindows(){cmd=exec.Command("cmd","/c","start","",path)}else if _,e:=exec.LookPath("open");e==nil{cmd=exec.Command("open",path)}else{cmd=exec.Command("xdg-open",path)}
	if e:=cmd.Start();e!=nil{return fmt.Errorf("cannot open profile in the system VPN app: %w",e)}
	go cmd.Wait()
	return nil
}
func stabilityTest(ctx context.Context,s *Server,timeout time.Duration) {
	var lats []float64
	for i:=0;i<3;i++ { testServer(ctx,s,timeout);if s.Latency!=nil{lats=append(lats,*s.Latency)} }
	if len(lats)>1 { avg:=0.0;for _,v:=range lats{avg+=v};avg/=float64(len(lats));variance:=0.0;for _,v:=range lats{variance+=(v-avg)*(v-avg)};s.Jitter=fp(math.Sqrt(variance/float64(len(lats)))) }
	s.Score=score(s)
}

func uniquePorts(in []int) []int { seen:=map[int]bool{};out:=make([]int,0,len(in));for _,p:=range in{if p>0&&p<65536&&!seen[p]{seen[p]=true;out=append(out,p)}};return out }

func probeOpenVPNPorts(ctx context.Context, ip string, ports []int, proto string, timeout time.Duration) (bool,int) {
	for _,port:=range uniquePorts(ports) {
		if ctx.Err()!=nil { return false,0 }
		ok,_:=ovpnProbe(ctx,ip,port,proto,timeout)
		if ok { return true,port }
	}
	return false,0
}
