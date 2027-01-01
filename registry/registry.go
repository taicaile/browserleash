// Package registry embeds the reviewed AI tool catalog. There are no runtime downloads.
package registry

import (
	_ "embed"
	"encoding/json"
	"io/fs"
	"strings"
)

type Tool struct {
	ID, Name, Label, Strategy string
	Detect                    struct {
		Bin, Home, Darwin, Windows, Linux []string
	}
	Config struct {
		Format, Path, Darwin, Windows, Restart string
	}
}

func (t Tool) AutoFile() bool {
	return t.Strategy == "auto_file" && (t.Config.Format == "json" || t.Config.Format == "toml")
}

//go:embed tools.json
var catalog []byte

// Tools is in display order. Guide copy and presentation fields are read by the frontend.
var Tools = load()

func load() []Tool {
	var data struct{ Tools []Tool }
	if err := json.Unmarshal(catalog, &data); err != nil {
		panic(err)
	}
	ids := make(map[string]bool)
	for i, t := range data.Tools {
		if t.ID == "" || t.ID == "other" || ids[t.ID] {
			panic("invalid tool id: " + t.ID)
		}
		ids[t.ID] = true
		if t.Label == "" {
			data.Tools[i].Label = t.Name
		}
		if t.Strategy == "auto_file" {
			if !t.AutoFile() || t.Config.Path == "" {
				panic("invalid config for " + t.ID)
			}
			for _, p := range []string{t.Config.Path, t.Config.Darwin, t.Config.Windows} {
				if p != "" && (!fs.ValidPath(p) || p == "." || strings.ContainsAny(p, ":\\*")) {
					panic("invalid config path for " + t.ID)
				}
			}
		}
	}
	return data.Tools
}

func Lookup(id string) Tool {
	for _, t := range Tools {
		if t.ID == id {
			return t
		}
	}
	return Tool{}
}
