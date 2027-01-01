package dpidoctor

import (
	"embed"
	"io/fs"
)

//go:embed internal/ui/assets/*
var uiFS embed.FS

// Web returns the embedded UI assets rooted at internal/ui/assets.
func Web() fs.FS {
	sub, err := fs.Sub(uiFS, "internal/ui/assets")
	if err != nil {
		panic(err)
	}
	return sub
}
