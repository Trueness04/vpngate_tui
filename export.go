package main

import (
	"encoding/csv"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"time"
)

func exportServers(servers []Server,out string) (string,error) {
	if e:=os.MkdirAll(out,0700);e!=nil{return "",e}
	stamp:=time.Now().Format("20060102-150405")
	jp:=filepath.Join(out,"vpngate-"+stamp+".json")
	b,e:=json.MarshalIndent(servers,"","  ");if e!=nil{return "",e};if e=os.WriteFile(jp,b,0600);e!=nil{return "",e}
	cp:=filepath.Join(out,"vpngate-"+stamp+".csv");f,e:=os.Create(cp);if e!=nil{return jp,e};w:=csv.NewWriter(f)
	_ = w.Write([]string{"ip","host","country","country_code","protocol","port","reported_speed_bps","sessions","tested","icmp_latency_ms","icmp_jitter_ms","icmp_loss_percent","openvpn_tcp","openvpn_udp","sstp","tls","ike_response","deep_openvpn","score"})
	for _,s:=range servers{_ = w.Write([]string{s.IP,s.Host,s.Country,s.CC,s.Proto,strconv.Itoa(s.Port),strconv.Itoa(s.Speed),strconv.Itoa(s.Sessions),strconv.FormatBool(s.Tested),ptrFloat(s.Latency),ptrFloat(s.Jitter),ptrFloat(s.Loss),ptrBool(s.OVPNTCP),ptrBool(s.OVPNUDP),ptrBool(s.SSTP),ptrBool(s.TLS),ptrBool(s.L2TP),ptrBool(s.Deep),fmt.Sprintf("%.2f",s.Score)})}
	w.Flush();e=w.Error();if ce:=f.Close();e==nil{e=ce};return jp+" and "+cp,e
}
func ptrFloat(v *float64)string{if v==nil{return ""};return fmt.Sprintf("%.2f",*v)}
func ptrBool(v *bool)string{if v==nil{return "unknown"};return strconv.FormatBool(*v)}
