package environmentstatus

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"unicode/utf8"

	"github.com/lcgyl/tenetora/internal/installregistry"
	"github.com/lcgyl/tenetora/internal/safeio"
)

func digest(raw []byte) string { sum := sha256.Sum256(raw); return hex.EncodeToString(sum[:]) }
func readAbsolute(path, userHome string, limit int64) ([]byte, error) {
	parent, err := installregistry.NormalizePath(filepath.Dir(path), userHome)
	if err != nil {
		return nil, err
	}
	store, err := safeio.Open(parent)
	if err != nil {
		return nil, err
	}
	defer store.Close()
	raw, err := store.ReadFile(filepath.Base(path), limit)
	if err != nil {
		return nil, err
	}
	if !utf8.Valid(raw) {
		return nil, errors.New("status source is not valid UTF-8")
	}
	return raw, nil
}
func ordinaryDirectory(path, userHome string) bool {
	canonical, err := installregistry.NormalizePath(path, userHome)
	if err != nil {
		return false
	}
	info, err := os.Lstat(canonical)
	return err == nil && info.IsDir() && info.Mode()&os.ModeSymlink == 0
}
func absent(err error) bool { return errors.Is(err, fs.ErrNotExist) }
func envPath(env map[string]string, key, fallback, user string) string {
	raw := SDKEnvironmentValue(env, key)
	if raw == "" {
		raw = fallback
	}
	if raw == "~" {
		return user
	}
	if strings.HasPrefix(raw, "~/") || strings.HasPrefix(raw, "~\\") {
		return filepath.Join(user, raw[2:])
	}
	return raw
}
func toolHome(tool, scope, root string, homes installregistry.Homes, env map[string]string) string {
	if scope == "project" {
		return filepath.Join(root, "."+tool)
	}
	home := globalToolHome(tool, homes.UserHome, env)
	if home == "" {
		return ""
	}
	// A global locator belongs to the invoking process, even when --path
	// selects another project. Normalize before readers or SDK calls change cwd.
	if canonical, err := installregistry.NormalizePath(home, homes.UserHome); err == nil {
		return canonical
	}
	return home
}

// ToolConfigurationHome selects the configured home independently of an SDK's
// observed payload/cache path. The result is a locator, never write authority.
func ToolConfigurationHome(tool, scope, root string, homes installregistry.Homes, env map[string]string) string {
	return toolHome(tool, scope, root, homes, env)
}

func globalToolHome(tool, user string, env map[string]string) string {
	switch tool {
	case "agents":
		return filepath.Dir(envPath(env, "AGENT_SKILLS_HOME", filepath.Join(user, ".agents/skills"), user))
	case "codex":
		return envPath(env, "CODEX_HOME", filepath.Join(user, ".codex"), user)
	case "claude":
		fallback := SDKEnvironmentValue(env, "CLAUDE_HOME")
		if fallback == "" {
			fallback = filepath.Join(user, ".claude")
		}
		return envPath(env, "CLAUDE_CONFIG_DIR", fallback, user)
	case "cursor":
		return envPath(env, "CURSOR_HOME", filepath.Join(user, ".cursor"), user)
	case "opencode":
		base := envPath(env, "XDG_CONFIG_HOME", filepath.Join(user, ".config"), user)
		fallback := envPath(env, "OPENCODE_HOME", filepath.Join(base, "opencode"), user)
		return envPath(env, "OPENCODE_CONFIG_DIR", fallback, user)
	case "pi":
		return envPath(env, "PI_CODING_AGENT_DIR", filepath.Join(user, ".pi/agent"), user)
	case "zcode":
		fallback := envPath(env, "ZCODE_HOME", filepath.Join(user, ".zcode"), user)
		return envPath(env, "ZCODE_STORAGE_DIR", fallback, user)
	case "dsh":
		if explicit := env["DSH_PROFILE_DIR"]; explicit != "" {
			return envPath(env, "DSH_PROFILE_DIR", explicit, user)
		}
		name := env["DSH_PROFILE"]
		if name == "" {
			name = "desktop"
		}
		return filepath.Join(envPath(env, "DSH_HOME", filepath.Join(user, ".dsh"), user), "profiles", name)
	}
	return ""
}
func executable(name string, env map[string]string) string {
	return ResolveSDKExecutable(name, env)
}

func sourceDigest(parts ...string) string { raw, _ := json.Marshal(parts); return digest(raw) }
