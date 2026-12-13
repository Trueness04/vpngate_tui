package main

import (
	"context"
	"encoding/base64"
	"encoding/binary"
	"net"
	"strings"
	"testing"
	"time"
)

func TestParseMirrorsDeduplicatesOrigins(t *testing.T){got:=parseMirrors([]byte("mirror http://1.2.3.4:8080/en/ and http://1.2.3.4:8080/"));if len(got)!=1||got[0]!="http://1.2.3.4:8080/"{t.Fatalf("unexpected mirrors: %#v",got)}}
func TestParseVPNGateCSV(t *testing.T){cfg:="client\nproto udp\nremote 9.8.7.6 1194\n";enc:=base64.StdEncoding.EncodeToString([]byte(cfg));csv:="#HostName,IP,Score,Ping,Speed,CountryLong,CountryShort,NumVpnSessions,OpenVPN_ConfigData_Base64\nhost.example,1.2.3.4,90,20,1000000,Japan,JP,12,"+enc+"\n";s,e:=parseVPNCSV([]byte(csv));if e!=nil||len(s)!=1{t.Fatalf("parse: %v %#v",e,s)};if s[0].Proto!="udp"||s[0].Port!=1194||s[0].Country!="Japan"{t.Fatalf("bad server: %#v",s[0])}}
func TestOVPNResetReply(t *testing.T){sid:=[]byte("12345678");reply:=append([]byte{64},sid...);reply=append(reply,make([]byte,4)...);if !ovpnReply(reply,sid,false){t.Fatal("valid reset reply rejected")};if ovpnReply(reply,[]byte("abcdefgh"),false){t.Fatal("wrong session accepted")}}
func TestUnknownEvidenceDoesNotBecomeSuccess(t *testing.T){s:=&Server{Tested:true};if score(s)!=0{t.Fatal("untested protocol evidence must score zero")}}
func TestCSVRejectsNonVPNRows(t *testing.T){s,_:=parseVPNCSV([]byte("#IP,CountryLong\n1.2.3.4,Japan\n"));if len(s)!=0{t.Fatal(strings.TrimSpace("expected no parsed rows"))}}

func TestVerifiedProtocolWithFilteredICMPGetsNeutralMetrics(t *testing.T) {
	s:=&Server{Tested:true,OVPNTCP:boolp(true)}
	if got:=score(s);got<94 { t.Fatalf("missing ICMP data should be neutral, score=%v",got) }
}
func TestIKEProbeHasValidHeaderAndSAProposal(t *testing.T) {
	p:=ikeInit()
	if len(p)<40 { t.Fatalf("IKE packet too short: %d",len(p)) }
	if p[16]!=1 || p[17]!=0x10 || p[18]!=2 { t.Fatalf("invalid IKEv1 header: %x",p[:28]) }
	if int(binary.BigEndian.Uint32(p[24:28]))!=len(p) { t.Fatal("IKE length field mismatch") }
	if p[28]!=0 || binary.BigEndian.Uint32(p[32:36])!=1 { t.Fatal("missing SA payload") }
}

func TestParseSnapshotJSON(t *testing.T) {
	cfg:=base64.StdEncoding.EncodeToString([]byte("client\nproto udp\nremote 8.8.4.4 1194\n"))
	doc:=`{"servers":[{"ip":"1.2.3.4","hostname":"vpn.example","country_name":"Japan","country_code":"JP","openvpn_config_base64":"`+cfg+`","score":88,"ping_ms":35.5,"speed_bps":1200000,"num_vpn_sessions":9},{"ip":"invalid","openvpn_config_base64":"bad"}]}`
	rows,err:=parseSnapshotJSON([]byte(doc))
	if err!=nil||len(rows)!=1{t.Fatalf("snapshot parse: %v, rows=%d",err,len(rows))}
	if rows[0].Proto!="udp"||rows[0].Port!=1194||rows[0].ReportedScore!=88||rows[0].Country!="Japan"{t.Fatalf("bad snapshot row: %#v",rows[0])}
}

func TestUniquePorts(t *testing.T) {
	got:=uniquePorts([]int{443,1194,443,0,65536,-1})
	if len(got)!=2||got[0]!=443||got[1]!=1194 { t.Fatalf("unexpected ports: %#v",got) }
}
func TestDeepTestUsesActualAttemptDenominator(t *testing.T) {
	ctx,cancel:=context.WithTimeout(context.Background(),time.Second)
	defer cancel()
	s:=Server{IP:"127.0.0.1",Port:1194}
	deepTest(ctx,&s,10*time.Millisecond)
	if s.DeepMessage==""||!strings.Contains(s.DeepMessage,"TCP 0/3, UDP 0/3") {
		t.Fatalf("deep-test denominator is wrong: %q",s.DeepMessage)
	}
}
func TestViewRendersDashboardAndUnknownState(t *testing.T) {
	m:=newModel(options{})
	m.width=100;m.height=30
	got:=m.View()
	for _,want:=range []string{"VPN GATE","GO / NETWORK INTELLIGENCE","No servers loaded","r Refresh"} {
		if !strings.Contains(got,want) { t.Fatalf("view missing %q",want) }
	}
}

func TestProbeOpenVPNPortsFindsAlternateUDPPort(t *testing.T) {
	pc,err:=net.ListenPacket("udp","127.0.0.1:0")
	if err!=nil { t.Fatal(err) }
	defer pc.Close()
	port:=pc.LocalAddr().(*net.UDPAddr).Port
	go func(){
		buf:=make([]byte,128)
		n,addr,e:=pc.ReadFrom(buf)
		if e!=nil||n<13{return}
		reply:=append([]byte{64},buf[1:9]...)
		reply=append(reply,0,0,0,0)
		_,_=pc.WriteTo(reply,addr)
	}()
	ctx,cancel:=context.WithTimeout(context.Background(),time.Second)
	defer cancel()
	ok,found:=probeOpenVPNPorts(ctx,"127.0.0.1",[]int{1,port,port},"udp",100*time.Millisecond)
	if !ok||found!=port { t.Fatalf("expected discovered UDP port %d, got ok=%v port=%d",port,ok,found) }
}
