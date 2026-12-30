package verificationplan

type Request struct {
	GitPath string
	Scope   []string
	Staged  bool
	Subject string
}
type RequiredCheck struct {
	Kind    string   `json:"kind"`
	Paths   []string `json:"paths"`
	Argv    []string `json:"argv"`
	Command *string  `json:"command"`
	Reason  string   `json:"reason"`
}
type PathReuse struct {
	Path      string `json:"path"`
	Decision  string `json:"decision"`
	Eligible  bool   `json:"eligible"`
	RecordID  string `json:"claim_record_id,omitempty"`
	Freshness string `json:"freshness"`
	Reason    string `json:"reason"`
}
type ReuseSummary struct {
	Eligible   bool        `json:"eligible"`
	RecordIDs  []string    `json:"claim_record_ids"`
	PathClaims []PathReuse `json:"path_claims"`
	Freshness  string      `json:"freshness"`
	Reason     string      `json:"reason"`
	Known      bool        `json:"post_claim_paths_known"`
}
type Plan struct {
	Format      string            `json:"format"`
	Status      string            `json:"status"`
	Code        string            `json:"code"`
	Decision    string            `json:"decision"`
	Mode        string            `json:"mode"`
	Project     string            `json:"project_sha256"`
	Target      string            `json:"target_sha256"`
	Subject     string            `json:"subject_sha256"`
	Scope       []string          `json:"scope"`
	Changed     []string          `json:"changed_paths"`
	InScope     []string          `json:"in_scope_paths"`
	External    []string          `json:"external_paths"`
	After       []string          `json:"changed_after_claim_paths"`
	Categories  map[string]string `json:"categories"`
	Impact      []string          `json:"verification_impact_paths"`
	NonImpact   []string          `json:"non_verification_paths"`
	Reuse       ReuseSummary      `json:"claim_reuse"`
	Checks      []RequiredCheck   `json:"required_checks"`
	Limitations []string          `json:"limitations"`
	Fence       string            `json:"-"`
}
