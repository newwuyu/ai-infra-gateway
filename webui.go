package webui

import (
	"embed"
	"io/fs"
)

//go:embed all:web/dist
var distFS embed.FS

// DistFS returns the embedded frontend build directory (web/dist).
func DistFS() (fs.FS, error) {
	return fs.Sub(distFS, "web/dist")
}
