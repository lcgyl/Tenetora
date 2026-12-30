package codexintegration

import (
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"slices"
	"sort"
	"strings"

	"github.com/lcgyl/tenetora/internal/strictjson"
)

const malformedOfficialSourcePrefix = `\\?\/`

const OfficialSnapshotLimit = strictjson.MaxBytes

var ErrOfficialMarketplace = errors.New("Codex official marketplace source repair requires a verified snapshot in the selected profile")

var officialSnapshots = map[string]string{
	"openai-api-curated": ".tmp/plugins/.agents/plugins/api_marketplace.json",
	"openai-curated":     ".tmp/plugins/.agents/plugins/marketplace.json",
}

// OfficialMarketplaceRepair describes only the source leaves that may be
// repaired. The actual replacement path is derived from the selected profile.
type OfficialMarketplaceRepair struct {
	ConfigSHA256 string   `json:"config_sha256"`
	IDs          []string `json:"marketplaces"`
}

func PlanOfficialMarketplaceRepair(raw []byte, profile string) (*OfficialMarketplaceRepair, error) {
	data, err := DecodeConfig(raw)
	if err != nil {
		return nil, err
	}
	markets, _ := data["marketplaces"].(map[string]any)
	expected := filepath.Join(profile, ".tmp", "plugins")
	var ids []string
	for id := range officialSnapshots {
		row, _ := markets[id].(map[string]any)
		source, _ := row["source"].(string)
		suffix, malformed := strings.CutPrefix(source, malformedOfficialSourcePrefix)
		if !malformed || row["source_type"] != "local" {
			continue
		}
		if !filepath.IsAbs(profile) || "/"+suffix != expected {
			return nil, ErrOfficialMarketplace
		}
		ids = append(ids, id)
	}
	if len(ids) == 0 {
		return nil, nil
	}
	sort.Strings(ids)
	return &OfficialMarketplaceRepair{ConfigSHA256: fmt.Sprintf("%x", sha256.Sum256(raw)), IDs: ids}, nil
}

func OfficialMarketplaceSnapshot(id string) string {
	return officialSnapshots[id]
}

func ValidateOfficialMarketplaceSnapshot(id string, raw []byte) error {
	var manifest map[string]any
	if officialSnapshots[id] == "" || strictjson.Decode(raw, &manifest) != nil || manifest["name"] != id {
		return ErrOfficialMarketplace
	}
	if _, ok := manifest["plugins"].([]any); !ok {
		return ErrOfficialMarketplace
	}
	return nil
}

// Apply reconstructs the exact byte patch from the captured config. The
// caller verifies the retained snapshot inputs before publishing these bytes.
func (p OfficialMarketplaceRepair) Apply(raw []byte, profile string) ([]byte, error) {
	observed, err := PlanOfficialMarketplaceRepair(raw, profile)
	if err != nil || observed == nil || observed.ConfigSHA256 != p.ConfigSHA256 || !slices.Equal(observed.IDs, p.IDs) {
		return nil, ErrOfficialMarketplace
	}
	paths := make(map[string][]string, len(p.IDs))
	for _, id := range p.IDs {
		paths[id] = []string{"marketplaces", id, "source"}
	}
	layout, err := nativeConfigLayout(raw, paths)
	if err != nil || len(layout.fields) != len(paths) {
		return nil, ErrConfig
	}
	spans := make([]configValueSpan, 0, len(paths))
	for _, span := range layout.fields {
		spans = append(spans, span)
	}
	sort.Slice(spans, func(i, j int) bool { return spans[i].start > spans[j].start })
	source, err := json.Marshal(filepath.Join(profile, ".tmp", "plugins"))
	if err != nil {
		return nil, ErrConfig
	}
	for _, span := range spans {
		raw = configSplice(raw, span.start, span.end, source)
	}
	if _, err := DecodeConfig(raw); err != nil {
		return nil, err
	}
	return raw, nil
}
