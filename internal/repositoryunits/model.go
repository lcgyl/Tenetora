// Package repositoryunits records explicit child verification references.
// Registry data never substitutes for a fresh claim or expands its scope.
package repositoryunits

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"reflect"
	"strings"

	"github.com/lcgyl/tenetora/internal/safeio"
	"github.com/lcgyl/tenetora/internal/source"
	"github.com/lcgyl/tenetora/internal/stateformat"
	"github.com/lcgyl/tenetora/internal/strictjson"
	"github.com/lcgyl/tenetora/internal/textpolicy"
)

const RegistryPath = stateformat.Directory + "/repository-units/registry.json"
const registryFormat = "tenetora-go-repository-registry-v1"
const registryLock = stateformat.Directory + "/repository-units/.registry.lock"

type Registration struct {
	Path            string   `json:"gitlink_path"`
	Module          string   `json:"module"`
	Head            string   `json:"git_head"`
	ChildSHA256     string   `json:"child_root_sha256"`
	CommandSHA256   string   `json:"command_sha256"`
	ReferenceKind   string   `json:"reference_kind"`
	Reference       string   `json:"reference"`
	ReferenceSHA256 string   `json:"reference_sha256"`
	Assurance       string   `json:"execution_assurance"`
	Scope           []string `json:"verification_scope"`
}
type Registry struct {
	Root     string         `json:"project_sha256"`
	Revision uint64         `json:"revision"`
	Units    []Registration `json:"units"`
}
type RegisterRequest struct {
	Path, Module, Head, Command, ClaimID, File string
	Force                                      bool
}
type Result struct {
	Format                string               `json:"format"`
	Status                string               `json:"status"`
	Code                  string               `json:"code"`
	Revision              uint64               `json:"revision"`
	Registration          *Registration        `json:"registration,omitempty"`
	AuthorizationEligible bool                 `json:"authorization_eligible"`
	Limitations           []string             `json:"limitations"`
	OperationCommitted    bool                 `json:"operation_committed"`
	Publication           *safeio.FixedOutcome `json:"publication,omitempty"`
}
type Unit struct {
	source.RepositoryUnit
	EvidenceStatus string   `json:"evidence_status"`
	Assurance      string   `json:"execution_assurance"`
	Scope          []string `json:"verification_scope"`
}
type Inspection struct {
	RegistrySHA           string         `json:"-"`
	RegistryReferences    []Registration `json:"-"`
	TargetSHA             string         `json:"-"`
	Format                string         `json:"format"`
	Status                string         `json:"status"`
	Code                  string         `json:"code"`
	Subject               string         `json:"subject_sha256"`
	Units                 []Unit         `json:"units"`
	Conflicts             []string       `json:"conflicts"`
	Problems              []string       `json:"problems"`
	RegistryPresent       bool           `json:"registry_present"`
	AuthorizationEligible bool           `json:"authorization_eligible"`
	Limitations           []string       `json:"limitations"`
}

func hash(raw []byte) string   { sum := sha256.Sum256(raw); return hex.EncodeToString(sum[:]) }
func marshal(value any) []byte { raw, _ := json.Marshal(value); return raw }
func digest(value string) bool {
	if len(value) != 64 {
		return false
	}
	for _, c := range value {
		if !strings.ContainsRune("0123456789abcdef", c) {
			return false
		}
	}
	return true
}
func pointer(value string) bool {
	if len(value) != 40 && len(value) != 64 {
		return false
	}
	if strings.Trim(value, "0") == "" {
		return false
	}
	for _, c := range value {
		if !strings.ContainsRune("0123456789abcdef", c) {
			return false
		}
	}
	return true
}
func (r Registration) validate() error {
	label, err := textpolicy.Safe(r.Module, 256)
	if err != nil || label != r.Module || strings.ContainsAny(r.Module, "\n\r") || !source.CanonicalGitPath(r.Path) || !pointer(r.Head) || !digest(r.ChildSHA256) || !digest(r.CommandSHA256) || !digest(r.ReferenceSHA256) || r.Scope == nil {
		return errors.New("repository registration fields are invalid")
	}
	scope, err := source.NormalizeContentScope(r.Scope)
	if err != nil || !reflect.DeepEqual(scope, r.Scope) {
		return errors.New("repository registration scope is invalid")
	}
	switch r.ReferenceKind {
	case "native-claim":
		if !strings.HasPrefix(r.Reference, "gclaim-") || len(r.Reference) != 39 || r.Assurance != "observed" && r.Assurance != "declaration" {
			return errors.New("repository native claim reference is invalid")
		}
		if _, err := hex.DecodeString(r.Reference[7:]); err != nil {
			return errors.New("repository claim identifier is invalid")
		}
	case "file-declaration":
		if !source.CanonicalGitPath(r.Reference) || r.Reference == stateformat.Directory || strings.HasPrefix(r.Reference, stateformat.Directory+"/") || r.Assurance != "file-declaration" || len(r.Scope) != 0 {
			return errors.New("repository file declaration is invalid")
		}
	default:
		return errors.New("unknown repository verification reference kind")
	}
	return nil
}
func (r Registry) validate(root string) error {
	if r.Root != root || !digest(root) || r.Revision == 0 || r.Revision > 1_000_000 || r.Units == nil || len(r.Units) > 128 {
		return errors.New("repository registry root or shape is invalid")
	}
	for i, value := range r.Units {
		if err := value.validate(); err != nil {
			return err
		}
		if i > 0 && r.Units[i-1].Path >= value.Path {
			return errors.New("repository registry paths are duplicate or unsorted")
		}
	}
	return nil
}
func encode(r Registry) ([]byte, error) {
	if err := r.validate(r.Root); err != nil {
		return nil, err
	}
	body := marshal(r)
	raw := marshal(struct {
		Format string          `json:"format"`
		Body   json.RawMessage `json:"body"`
		SHA    string          `json:"sha256"`
	}{registryFormat, body, hash(body)})
	if len(raw) > strictjson.MaxBytes {
		return nil, errors.New("repository registry exceeds wire limit")
	}
	return raw, nil
}
