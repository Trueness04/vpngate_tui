//go:build gui

package main

import (
	"embed"
	"fmt"

	"github.com/wailsapp/wails/v2"
	wailsoptions "github.com/wailsapp/wails/v2/pkg/options"
	"github.com/wailsapp/wails/v2/pkg/options/assetserver"
)

//go:embed all:frontend/dist
var assets embed.FS

func main() {
	app := NewGUIApp()
	err := wails.Run(&wailsoptions.App{
		Title: "VPN Gate Desktop",
		Width: 1440, Height: 920, MinWidth: 1080, MinHeight: 700,
		AssetServer: &assetserver.Options{Assets: assets},
		OnStartup: app.startup,
		Bind: []interface{}{app},
	})
	if err != nil { fmt.Println("VPN Gate Desktop:", err) }
}
