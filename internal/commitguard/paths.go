package commitguard

import (
	"path"
	"strings"

	"github.com/lcgyl/tenetora/internal/stateformat"
	"github.com/lcgyl/tenetora/internal/textpolicy"
)

func SensitivePath(relative string, protected []string) bool {
	value := strings.ReplaceAll(relative, "\\", "/")
	for strings.HasPrefix(value, "./") {
		value = strings.TrimPrefix(value, "./")
	}
	private := strings.ToLower(value)
	if private == stateformat.Directory || strings.HasPrefix(private, stateformat.Directory+"/") || textpolicy.ContainsCredential(value) {
		return true
	}
	for _, prefix := range protected {
		if private == strings.ToLower(prefix) || strings.HasPrefix(private, strings.ToLower(prefix)+"/") {
			return true
		}
	}
	name := strings.ToLower(path.Base(value))
	if name == ".env.example" || name == ".env.sample" || name == ".env.template" {
		return false
	}
	if private == "local" || strings.HasPrefix(private, "local/") || private == "config/local" || strings.HasPrefix(private, "config/local/") {
		return true
	}
	if name == "docker-compose.override.yml" || name == "local.dev.env" || name == "local.test.env" || strings.HasPrefix(name, "local.") || strings.Contains(name, ".local.") || strings.Contains(name, "-local.") {
		return true
	}
	if name == ".env" || strings.HasPrefix(name, ".env.") || name == "claude.local.md" || name == "id_ed25519" || name == "id_rsa" || name == "settings.local.json" {
		return true
	}
	return strings.Contains("|.key|.p12|.pfx|.pem|", "|"+strings.ToLower(path.Ext(name))+"|")
}
