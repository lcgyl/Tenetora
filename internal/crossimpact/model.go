// Package crossimpact validates declared project relationships. It is advisory
// data processing, not execution evidence or a dependency-inference engine.
package crossimpact

import (
	"github.com/lcgyl/tenetora/internal/lazypattern"
	"sort"
)

const IndexPath = ".tenetora/state/modules/index.json"

type Evidence struct {
	Kind      string `json:"kind"`
	Path      string `json:"path,omitempty"`
	Locator   string `json:"locator,omitempty"`
	Reference string `json:"ref,omitempty"`
}
type Command struct {
	Module  string `json:"module"`
	Command string `json:"command"`
}
type Relation struct {
	ID                 string     `json:"id"`
	Producer           string     `json:"producer"`
	Consumers          []string   `json:"consumers"`
	Contract           string     `json:"contract"`
	Confidence         string     `json:"confidence"`
	Status             string     `json:"status"`
	Evidence           []Evidence `json:"evidence"`
	Commands           []Command  `json:"verification_commands"`
	EvidenceStatus     string     `json:"evidence_status"`
	VerificationStatus string     `json:"verification_status"`
	Problems           []string   `json:"problems"`
}
type Matrix struct {
	RelationID string   `json:"relationship_id"`
	Producer   string   `json:"producer"`
	Module     string   `json:"module"`
	Commands   []string `json:"commands"`
}
type Result struct {
	Format                string     `json:"format"`
	Status                string     `json:"status"`
	Code                  string     `json:"code"`
	Coverage              string     `json:"coverage_status"`
	Modules               []string   `json:"modules"`
	Relations             []Relation `json:"relationships"`
	Matrix                []Matrix   `json:"verification_matrix"`
	UnknownModules        []string   `json:"unknown_modules"`
	Producers             []string   `json:"producers"`
	Changed               []string   `json:"changed_files"`
	Affected              []string   `json:"affected_consumers"`
	UnknownProducers      []string   `json:"unknown_producers"`
	Codes                 []string   `json:"codes"`
	Problems              []string   `json:"problems"`
	AuthorizationEligible bool       `json:"authorization_eligible"`
	Limitations           []string   `json:"limitations"`
}

var moduleName = lazypattern.New(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)
var relationID = lazypattern.New(`^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$`)

// Old references are retained annotations only. No claim or handoff reader is
// called here; a syntactically valid annotation cannot authorize execution.
var annotation = lazypattern.New(`^(?:ah-(?:claim|align)-|gclaim-)[0-9a-f]{32}$`)

func fresh() Result {
	return Result{Format: "tenetora-go-cross-impact-v1", Status: "pass", Code: "cross-module-evidence-valid", Coverage: "unknown", Modules: []string{}, Relations: []Relation{}, Matrix: []Matrix{}, UnknownModules: []string{}, Producers: []string{}, Changed: []string{}, Affected: []string{}, UnknownProducers: []string{}, Codes: []string{}, Problems: []string{}, Limitations: []string{"explicit-relations-only-no-inference-or-transitive-closure", "recommendations-not-executed", "claim-annotations-are-not-execution-authority"}}
}
func unique(values []string) []string {
	seen := map[string]bool{}
	for _, v := range values {
		seen[v] = true
	}
	result := []string{}
	for v := range seen {
		result = append(result, v)
	}
	sort.Strings(result)
	return result
}
func has(values []string, value string) bool {
	for _, item := range values {
		if item == value {
			return true
		}
	}
	return false
}
func text(value any) string           { s, _ := value.(string); return s }
func object(value any) map[string]any { m, _ := value.(map[string]any); return m }
func list(value any) []any            { items, _ := value.([]any); return items }
