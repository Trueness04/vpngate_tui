package main

import (
	"encoding/base64"
	"strings"
	"testing"
)

func TestParseMirrorsDeduplicatesOrigins(t *testing.T){got:=parseMirrors([]byte("mirror http://1.2.3.4:8080/en/ and http://1.2.3.4:8080/"));if len(got)!=1||got[0]!="http://1.2.3.4:8080/"{t.Fatalf("unexpected mirrors: %#v",got)}}
func TestParseVPNGateCSV(t *testing.T){cfg:="client\nproto udp\nremote 9.8.7.6 1194\n";enc:=base64.StdEncoding.EncodeToString([]byte(cfg));csv:="#HostName,IP,Score,Ping,Speed,CountryLong,CountryShort,NumVpnSessions,OpenVPN_ConfigData_Base64\nhost.example,1.2.3.4,90,20,1000000,Japan,JP,12,"+enc+"\n";s,e:=parseVPNCSV([]byte(csv));if e!=nil||len(s)!=1{t.Fatalf("parse: %v %#v",e,s)};if s[0].Proto!="udp"||s[0].Port!=1194||s[0].Country!="Japan"{t.Fatalf("bad server: %#v",s[0])}}
func TestOVPNResetReply(t *testing.T){sid:=[]byte("12345678");reply:=append([]byte{64},sid...);reply=append(reply,make([]byte,4)...);if !ovpnReply(reply,sid,false){t.Fatal("valid reset reply rejected")};if ovpnReply(reply,[]byte("abcdefgh"),false){t.Fatal("wrong session accepted")}}
func TestUnknownEvidenceDoesNotBecomeSuccess(t *testing.T){s:=&Server{Tested:true};if score(s)!=0{t.Fatal("untested protocol evidence must score zero")}}
func TestCSVRejectsNonVPNRows(t *testing.T){s,_:=parseVPNCSV([]byte("#IP,CountryLong\n1.2.3.4,Japan\n"));if len(s)!=0{t.Fatal(strings.TrimSpace("expected no parsed rows"))}}
