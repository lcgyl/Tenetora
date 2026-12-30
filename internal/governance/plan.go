package governance

import "slices"

type MigrationPlan struct {
	Eligible              bool   `json:"eligible_without_override"`
	Action                string `json:"action"`
	SourceDisposition     string `json:"source_disposition"`
	BackupPolicy          string `json:"backup_policy"`
	PublishPolicy         string `json:"publish_policy"`
	AdapterPolicy         string `json:"adapter_policy"`
	MixedPolicy           string `json:"mixed_policy"`
	RollbackPolicy        string `json:"rollback_policy"`
	AuthorizationEligible bool   `json:"authorization_eligible"`
}

func Plan(value Classification) MigrationPlan {
	result := MigrationPlan{Action: "blocked", SourceDisposition: "preserve", BackupPolicy: "machine-local external exact bytes and directory-mode inventory before application", PublishPolicy: "bounded native file transaction; canonical references and manifest last; old native-looking state quarantined", AdapterPolicy: "backup and rewrite only matching Tenetora entrypoints and exact ignore rules", MixedPolicy: "copy recognized non-ephemeral top-level surfaces and preserve .harness", RollbackPolicy: "restore only owned publications; preserve foreign edits; authenticated directory-retirement recovery"}
	switch {
	case slices.Contains([]string{"canonical", "canonical-with-foreign", "canonical-with-preserved-legacy"}, value.Status):
		result.Action = "none"
		result.Eligible = true
	case value.Status == "legacy-owned":
		result.Action = "migrate-owned"
		result.Eligible = true
		result.SourceDisposition = "remove-after-validated-publish"
	case value.Status == "legacy-mixed" || value.Status == "legacy-ambiguous":
		result.Action = "review-required"
	}
	return result
}
