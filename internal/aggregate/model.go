// Package aggregate binds existing child evidence to parent content. A binding
// is not a completion claim and cannot expand any child's verification scope.
package aggregate

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"sort"
	"strings"

	"github.com/lcgyl/tenetora/internal/claim"
	"github.com/lcgyl/tenetora/internal/source"
	"github.com/lcgyl/tenetora/internal/stateformat"
	"github.com/lcgyl/tenetora/internal/strictjson"
)

const Format = "tenetora-go-aggregate-binding-v1"
const StatePath = stateformat.Directory + "/aggregate-binding/state.json"
const lockPath = stateformat.Directory + "/aggregate-binding/.binding.lock"

type Link struct {
	Path       string `json:"path"`
	Pointer    string `json:"pointer"`
	Head       string `json:"child_head"`
	RootSHA256 string `json:"child_root_sha256"`
}
type Child struct {
	Path     string                   `json:"path"`
	Evidence claim.RepositoryEvidence `json:"evidence"`
}
type Snapshot struct {
	Project    string                 `json:"project_sha256"`
	Parent     source.ContentSnapshot `json:"parent_source"`
	Links      []Link                 `json:"gitlinks"`
	Children   []Child                `json:"children"`
	ParentHead string                 `json:"parent_head"`
}
type State struct {
	Format    string   `json:"format"`
	Revision  uint64   `json:"revision"`
	BindingID string   `json:"aggregate_reference"`
	Snapshot  Snapshot `json:"snapshot"`
}
type Result struct {
	Format                string   `json:"format"`
	Status                string   `json:"status"`
	Code                  string   `json:"code"`
	BindingID             string   `json:"aggregate_reference,omitempty"`
	Revision              uint64   `json:"revision,omitempty"`
	ParentHead            string   `json:"parent_head,omitempty"`
	Links                 []Link   `json:"gitlinks"`
	Children              []Child  `json:"children"`
	AuthorizationEligible bool     `json:"authorization_eligible"`
	ParentVerification    string   `json:"parent_verification"`
	Limitations           []string `json:"limitations"`
}

func fresh() Result {
	return Result{Format: Format, Status: "fail", Code: "aggregate-claim-invalid", Links: []Link{}, Children: []Child{}, ParentVerification: "content-binding-only-no-parent-verification-claim", Limitations: []string{"binding-does-not-certify-completion-or-authorize-git", "each-child-keeps-its-original-scope-and-assurance", "parent-content-fingerprint-is-not-an-executed-parent-check"}}
}
func hash(raw []byte) string   { value := sha256.Sum256(raw); return hex.EncodeToString(value[:]) }
func marshal(value any) []byte { raw, _ := json.Marshal(value); return raw }
func digest(value string) bool {
	if len(value) != 64 {
		return false
	}
	_, err := hex.DecodeString(value)
	return err == nil && strings.ToLower(value) == value
}
func oid(value string) bool {
	if len(value) != 40 && len(value) != 64 || strings.Trim(value, "0") == "" {
		return false
	}
	_, err := hex.DecodeString(value)
	return err == nil && strings.ToLower(value) == value
}
func record(value string) bool {
	return strings.HasPrefix(value, "gclaim-") && len(value) == 39 && digest(value[7:]+value[7:])
}
func binding(value Snapshot) string {
	// Parent pure commits and disappearance of known tombstones are not source
	// changes. The verified content digest and immutable child facts remain bound.
	body := struct {
		Project, Parent string
		Links           []Link
		Children        []Child
	}{value.Project, value.Parent.Fingerprint, value.Links, value.Children}
	return "gaggregate-" + hash(marshal(body))[:32]
}
func ParseProofs(values []string) (map[string]string, error) {
	if len(values) == 0 {
		return nil, errors.New("at least one native child proof is required")
	}
	if len(values) > 128 {
		return nil, errors.New("too many aggregate child references")
	}
	result := map[string]string{}
	for _, raw := range values {
		split := strings.LastIndexByte(raw, '=')
		if split <= 0 {
			return nil, errors.New("child reference requires path=Go-claim-id")
		}
		path, id := raw[:split], raw[split+1:]
		if !source.CanonicalGitPath(path) || !record(id) || result[path] != "" {
			return nil, errors.New("aggregate child reference is unsafe, duplicate or not native Go")
		}
		result[path] = id
	}
	return result, nil
}
func (s State) validate(root string) error {
	if s.Format != Format || s.Revision != 1 || s.Snapshot.Project != root || s.Snapshot.Parent.ProjectSHA256 != root || len(s.Snapshot.Parent.Scope) != 0 || s.Snapshot.Parent.Validate() != nil || s.Snapshot.Links == nil || s.Snapshot.Children == nil || len(s.Snapshot.Links) == 0 || len(s.Snapshot.Links) > 128 || len(s.Snapshot.Children) != len(s.Snapshot.Links) || s.BindingID != binding(s.Snapshot) || !oid(s.Snapshot.ParentHead) {
		return errors.New("aggregate binding root, schema or content is invalid")
	}
	for i, child := range s.Snapshot.Children {
		link := s.Snapshot.Links[i]
		e := child.Evidence
		if !source.CanonicalGitPath(child.Path) || child.Path != link.Path || i > 0 && s.Snapshot.Children[i-1].Path >= child.Path || !record(e.RecordID) || !digest(e.CommandSHA256) || !oid(link.Pointer) || !oid(link.Head) || !digest(e.EvidenceSHA256) || !digest(e.SourceSHA256) || !digest(e.RootSHA256) || e.RootSHA256 != link.RootSHA256 || e.Scope == nil || e.Kind != "completion" && e.Kind != "partial-verification" || e.Assurance != "observed" && e.Assurance != "declaration" || link.Pointer != link.Head {
			return errors.New("aggregate child evidence is invalid or does not bind its exact root/HEAD")
		}
		scopes, err := source.NormalizeContentScope(e.Scope)
		if err != nil || string(marshal(scopes)) != string(marshal(e.Scope)) || e.Kind == "completion" && len(e.Scope) > 0 {
			return errors.New("aggregate child scope is invalid")
		}
	}
	return nil
}
func sortedKeys(values map[string]string) []string {
	result := []string{}
	for name := range values {
		result = append(result, name)
	}
	sort.Strings(result)
	return result
}
func encode(value State) ([]byte, error) {
	if err := value.validate(value.Snapshot.Project); err != nil {
		return nil, err
	}
	body := marshal(value)
	raw := marshal(struct {
		Format string          `json:"format"`
		Body   json.RawMessage `json:"body"`
		SHA    string          `json:"sha256"`
	}{Format, body, hash(body)})
	if len(raw) > strictjson.MaxBytes {
		return nil, errors.New("aggregate state exceeds wire limit")
	}
	return raw, nil
}
