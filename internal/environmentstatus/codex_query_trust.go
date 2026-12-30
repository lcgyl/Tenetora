package environmentstatus

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"path/filepath"
	"strings"

	"github.com/lcgyl/tenetora/internal/safeio"
)

// Codex scopes this SDK-owned compatibility baseline to the exact user config
// path and plugin ID. It is derived metadata, never a new hook approval.
func codexTrustBaseline(configPath, pluginID string) string {
	hash := sha256.New()
	var length [8]byte
	for _, value := range []string{configPath, pluginID} {
		binary.LittleEndian.PutUint64(length[:], uint64(len(value)))
		_, _ = hash.Write(length[:])
		_, _ = hash.Write([]byte(value))
	}
	return ".hook-trust/" + hex.EncodeToString(hash.Sum(nil))
}

// A read-only SDK query must not need to create its legacy migration baseline.
// Prefer the retained original baseline. Otherwise only an unambiguous content
// hash already recorded in the user's modern approval can seed the private
// SDK baseline. The SDK still verifies declarations and fresh plugin contents.
func (s *codexQuerySnapshot) copyTrustBaselines(ctx context.Context, profile *codexQueryRoot, config map[string]any, extraIDs map[string]bool) error {
	if profile == nil {
		return nil
	}
	plugins := map[string]bool{}
	for id := range extraIDs {
		plugins[id] = true
	}
	approved := map[string]string{}
	conflicts := map[string]bool{}
	tables := []map[string]any{config}
	if name, ok := config["profile"].(string); ok && name != "" {
		profiles, _ := config["profiles"].(map[string]any)
		if selected, ok := profiles[name].(map[string]any); ok {
			tables = append(tables, selected)
		}
	}
	effectiveStates := map[string]map[string]any{}
	for _, table := range tables {
		registered, _ := table["plugins"].(map[string]any)
		for id := range registered {
			parts := strings.Split(id, "@")
			if len(parts) == 2 && safeCodexQueryName(parts[0]) && safeCodexQueryName(parts[1]) {
				plugins[id] = true
			}
		}
		hooks, _ := table["hooks"].(map[string]any)
		states, _ := hooks["state"].(map[string]any)
		for key, raw := range states {
			state, ok := raw.(map[string]any)
			if !ok {
				continue
			}
			valid := true
			for name, value := range state {
				switch name {
				case "enabled":
					_, ok := value.(bool)
					valid = valid && ok
				case "trusted_hash", "trusted_content_hash":
					_, ok := value.(string)
					valid = valid && ok
				}
			}
			if !valid {
				continue
			}
			merged := effectiveStates[key]
			if merged == nil {
				merged = map[string]any{}
				effectiveStates[key] = merged
			}
			for name, value := range state {
				merged[name] = value
			}
		}
	}
	for key, state := range effectiveStates {
		id, _, found := strings.Cut(key, ":")
		if !found {
			continue
		}
		declaration, _ := state["trusted_hash"].(string)
		content, _ := state["trusted_content_hash"].(string)
		if declaration == "" || content == "" {
			continue
		}
		if previous, exists := approved[id]; exists && previous != content {
			conflicts[id] = true
		}
		approved[id] = content
	}
	for id := range plugins {
		original := codexTrustBaseline(filepath.Join(s.home, "config.toml"), id)
		raw, err := profile.file(ctx, original, "", 512)
		if err != nil {
			return err
		}
		if raw == nil {
			content := approved[id]
			if content == "" || conflicts[id] {
				continue
			}
			if len(content) > 512 || strings.ContainsAny(content, "\x00\r\n") {
				return safeio.ErrChanged
			}
			raw = []byte(content)
		}
		private := codexTrustBaseline(filepath.Join(s.queryHome, "config.toml"), id)
		if err := s.write(ctx, private, raw); err != nil {
			return err
		}
	}
	return nil
}
