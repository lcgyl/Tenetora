package app

import (
	"path/filepath"
	"strings"

	"github.com/lcgyl/tenetora/internal/buildinfo"
	"github.com/lcgyl/tenetora/internal/environmentstatus"
	"github.com/lcgyl/tenetora/internal/inputguard"
	"github.com/lcgyl/tenetora/internal/installregistry"
	"github.com/lcgyl/tenetora/internal/releasefetch"
	"github.com/lcgyl/tenetora/internal/safeio"
)

type hookSkillLocation struct {
	base, tools, scope string
}

func staleSessionSkill(root, platform, lang string, env map[string]string, homes installregistry.Homes) string {
	locations := []hookSkillLocation{{filepath.Join(root, "."+platform, "skills"), platform, "--in-project"}}
	switch platform {
	case "claude":
	case "zcode":
		zcodeHome := environmentstatus.ToolConfigurationHome("zcode", "global", root, homes, env)
		agents := environmentstatus.SDKEnvironmentValue(env, "AGENT_SKILLS_HOME")
		if agents == "" {
			agents = filepath.Join(homes.UserHome, ".agents", "skills")
		}
		locations = []hookSkillLocation{
			{filepath.Join(zcodeHome, "skills"), "zcode", "--global"},
			{agents, "agents", "--global"},
			locations[0],
			{filepath.Join(root, ".agents", "skills"), "agents", "--in-project"},
		}
	default:
		return ""
	}
	for _, location := range locations {
		base, err := installregistry.NormalizePath(location.base, homes.UserHome)
		if err != nil {
			continue
		}
		store, err := safeio.Open(base)
		if err != nil {
			continue
		}
		for _, name := range []string{"tenetora", "agent-harness"} {
			body, err := store.ReadFile(name+"/VERSION", 256)
			version := strings.TrimSpace(string(body))
			if err != nil || version == "" {
				continue
			}
			store.Close()
			order, err := releasefetch.CompareNativeVersions(version, buildinfo.Version)
			if err != nil || order >= 0 {
				return ""
			}
			path := inputguard.RedactOutput(filepath.Join(base, name))
			return localized(lang,
				"Stale lifecycle skill "+path+" is version "+version+". Use the managed Go CLI for this session. Update the selected skill with `tenetora update --tools "+location.tools+" "+location.scope+"` after review.",
				"旧 lifecycle skill "+path+" 的版本为 "+version+"。当前会话请使用受管 Go CLI，复核后执行 `tenetora update --tools "+location.tools+" "+location.scope+"` 更新对应技能。")
		}
		store.Close()
	}
	return ""
}
