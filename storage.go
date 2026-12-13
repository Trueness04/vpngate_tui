package main

import (
	"bufio"
	"encoding/json"
	"os"
	"path/filepath"
	"sync"
	"time"
)

type savedState struct { Favorite bool `json:"favorite"`; Blacklisted bool `json:"blacklisted"` }
var stateMu sync.Mutex
func appDataDir() string { d,e:=os.UserConfigDir();if e!=nil{return "."};return filepath.Join(d,"vpngate-tui-go") }
func statePath()string{return filepath.Join(appDataDir(),"servers.json")}
func historyPath()string{return filepath.Join(appDataDir(),"history.jsonl")}
func loadStates()map[string]savedState{b,e:=os.ReadFile(statePath());if e!=nil{return map[string]savedState{}};var m map[string]savedState;if json.Unmarshal(b,&m)!=nil{return map[string]savedState{}};return m}
func persistStates(servers []Server)error{stateMu.Lock();defer stateMu.Unlock();if e:=os.MkdirAll(appDataDir(),0700);e!=nil{return e};m:=loadStates();for _,s:=range servers{m[s.IP]=savedState{s.Favorite,s.Blacklisted}};b,e:=json.MarshalIndent(m,"","  ");if e!=nil{return e};tmp:=statePath()+".tmp";if e=os.WriteFile(tmp,b,0600);e!=nil{return e};return os.Rename(tmp,statePath())}
func appendHistory(s Server,kind string)error{stateMu.Lock();defer stateMu.Unlock();if e:=os.MkdirAll(appDataDir(),0700);e!=nil{return e};f,e:=os.OpenFile(historyPath(),os.O_CREATE|os.O_APPEND|os.O_WRONLY,0600);if e!=nil{return e};defer f.Close();v:=map[string]any{"time":time.Now().UTC(),"kind":kind,"server":s};return json.NewEncoder(f).Encode(v)}
func readHistory(limit int)([]map[string]any,error){f,e:=os.Open(historyPath());if e!=nil{return nil,e};defer f.Close();var rows []map[string]any;sc:=bufio.NewScanner(f);sc.Buffer(make([]byte,4096),8<<20);for sc.Scan(){var v map[string]any;if json.Unmarshal(sc.Bytes(),&v)==nil{rows=append(rows,v)}};if e:=sc.Err();e!=nil{return nil,e};if len(rows)>limit{rows=rows[len(rows)-limit:]};return rows,nil}
