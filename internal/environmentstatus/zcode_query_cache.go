package environmentstatus

import (
	"context"
	"encoding/json"
	"errors"
	"path/filepath"
	"strings"

	"github.com/lcgyl/tenetora/internal/safeio"
)

// Current official SDK caches can exceed 64 MiB in aggregate. Keep the
// original per-file and file-count limits; this allowance is ZCode-only.
const zcodeQueryMaxBytes = 128 * 1024 * 1024

const zcodeOfficialCache = "cli/plugins/cache/zcode-plugins-official"
const zcodeOfficialMarket = "cli/plugins/marketplaces/zcode-plugins-official"

// Existing cache contents are authored inputs, not trusted SDK output or
// installation ownership. Select and copy them before the producer starts.
// A cold/stale cache that the SDK replaces or extends still retains its scene.
func (s *codexQuerySnapshot) zcodeOfficialInputs(ctx context.Context, root *codexQueryRoot) error {
	for _, name := range []string{zcodeOfficialCache, zcodeOfficialMarket} {
		if err := s.tree(ctx, root, name, ".zcode/"+name, 0, true); err != nil {
			return err
		}
	}
	return s.zcodeDataDirectories(ctx, root)
}

// The loader ensures data directories even for a metadata query. Recreate
// only the selected directory names, never their user data or credentials.
func (s *codexQuerySnapshot) zcodeDataDirectories(ctx context.Context, root *codexQueryRoot) error {
	const name = "cli/plugins/data"
	version, err := root.store.SelectMetadata(ctx, name, safeio.MetadataObserve)
	if claudeQueryMissing(err) {
		root.missing = append(root.missing, name)
		return nil
	}
	if err != nil {
		return err
	}
	entries, err := root.store.ReadDirBounded(ctx, name, codexQueryMaxFiles)
	if err != nil {
		return errors.Join(err, version.Close())
	}
	root.directories = append(root.directories, codexQueryDirectory{path: name, version: version, names: directoryNames(entries)})
	for _, entry := range entries {
		if !entry.IsDir() {
			return safeio.ErrChanged
		}
		if err := s.zcodePrepareData(ctx, entry.Name()); err != nil {
			return err
		}
	}
	return nil
}

func (s *codexQuerySnapshot) zcodePrepareData(ctx context.Context, id string) error {
	if len(id) > 256 || strings.Count(id, "@") != 1 {
		return safeio.ErrChanged
	}
	for _, part := range strings.Split(id, "@") {
		if part == "" || part == "." || part == ".." {
			return safeio.ErrChanged
		}
		for _, c := range part {
			if !(c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' || c == '-' || c == '_' || c == '.') {
				return safeio.ErrChanged
			}
		}
	}
	return s.temp.store.EnsureDirectory(ctx, ".zcode/cli/plugins/data/"+id)
}

// Preserve the SDK's JSON bytes/order, including its write-if-different
// behavior. Only official marketplace and plugin-manifest path references
// move into the selected private storage; scripts and assets remain verbatim.
func (s *codexQuerySnapshot) zcodeProjectOfficialJSON(name string, raw []byte) ([]byte, error) {
	market := ".zcode/" + zcodeOfficialMarket + "/"
	cache := ".zcode/" + zcodeOfficialCache + "/"
	if !(strings.HasPrefix(name, market) && strings.HasSuffix(name, ".json") ||
		strings.HasPrefix(name, cache) && strings.HasSuffix(name, "/.zcode-plugin/plugin.json")) {
		return raw, nil
	}
	from := filepath.Join(s.home, filepath.FromSlash(zcodeOfficialCache)) + string(filepath.Separator)
	to := filepath.Join(s.queryHome, filepath.FromSlash(zcodeOfficialCache)) + string(filepath.Separator)
	return zcodeMapJSONStrings(raw, func(value string) (string, bool) {
		return to + strings.TrimPrefix(value, from), strings.HasPrefix(value, from)
	})
}

func zcodeMapJSONStrings(raw []byte, mapString func(string) (string, bool)) ([]byte, error) {
	if !json.Valid(raw) {
		return nil, safeio.ErrChanged
	}
	var projected []byte
	copied := 0
	// Decode complete JSON string tokens so JS HTML characters, escaped
	// slashes and Unicode escapes all name the same selected path. Preserve
	// every byte outside replaced tokens; reformatting makes the SDK rewrite.
	for i := 0; i < len(raw); i++ {
		if raw[i] != '"' {
			continue
		}
		start := i
		for i++; i < len(raw) && raw[i] != '"'; i++ {
			if raw[i] == '\\' {
				i++
			}
		}
		var value string
		if err := json.Unmarshal(raw[start:i+1], &value); err != nil {
			return nil, err
		}
		mapped, replace := mapString(value)
		if !replace {
			continue
		}
		projected = append(projected, raw[copied:start]...)
		projected = appendZCodeJSONString(projected, mapped)
		copied = i + 1
	}
	if projected == nil {
		return raw, nil
	}
	return append(projected, raw[copied:]...), nil
}

// Match JSON.stringify's path spelling: escape quotes, backslashes and control
// characters, but leave HTML characters and Unicode line separators literal.
func appendZCodeJSONString(out []byte, value string) []byte {
	out = append(out, '"')
	for _, c := range value {
		switch c {
		case '"', '\\':
			out = append(out, '\\', byte(c))
		case '\b':
			out = append(out, '\\', 'b')
		case '\f':
			out = append(out, '\\', 'f')
		case '\n':
			out = append(out, '\\', 'n')
		case '\r':
			out = append(out, '\\', 'r')
		case '\t':
			out = append(out, '\\', 't')
		default:
			if c < 0x20 {
				const hex = "0123456789abcdef"
				out = append(out, '\\', 'u', '0', '0', hex[c>>4], hex[c&15])
			} else {
				out = append(out, string(c)...)
			}
		}
	}
	return append(out, '"')
}
