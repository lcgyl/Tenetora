package governance

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"strings"

	"github.com/lcgyl/tenetora/internal/safeio"
)

func privateInitArtifact(relative string) bool {
	return strings.HasPrefix(relative, Canonical+"/local/") || relative == Canonical+"/agents/claude-local.md" || strings.HasPrefix(relative, Canonical+"/changes/backups/") || strings.HasPrefix(relative, Canonical+"/changes/update-candidates/") || strings.HasPrefix(relative, changesRoot+"/archive/update-candidates/") || strings.HasPrefix(relative, Canonical+"/changes/") && strings.HasSuffix(relative, "-update-diff.patch")
}
func appendInitArtifact(ctx context.Context, store *safeio.Store, artifact initUpdateArtifact, project *InitProjectPreview, writes *[]initWrite, actions *[]InitFileResult) (bool, error) {
	if err := ctx.Err(); err != nil {
		return false, err
	}
	if !initTargetAllowed(artifact.Path) {
		return false, errors.New("update artifact escaped initialization namespace")
	}
	if artifact.Private != privateInitArtifact(artifact.Path) {
		return false, errors.New("update artifact privacy classification differs from its path")
	}
	if candidatePath(artifact.Path) {
		project.candidateRefs = uniqueSorted(append(project.candidateRefs, artifact.Path))
	}
	for _, write := range *writes {
		if write.Path == artifact.Path {
			if bytes.Equal(write.After, artifact.Content) {
				return false, nil
			}
			return false, errors.New("conflicting generated update artifacts")
		}
	}
	before, _, exists, err := readInitVersion(store, artifact.Path)
	if err != nil {
		return false, err
	}
	if exists {
		if bytes.Equal(before, artifact.Content) || strings.HasPrefix(artifact.Path, Canonical+"/changes/update-candidates/") && normalizedGeneratedUpdate(string(before)) == normalizedGeneratedUpdate(string(artifact.Content)) {
			if project.metadataLimits == nil {
				project.metadataLimits = map[string]int64{}
			}
			project.metadataInputs[artifact.Path] = digest(before)
			project.metadataLimits[artifact.Path] = maxInitFileBytes
			if artifact.Private {
				project.reusedPrivateArtifacts = append(project.reusedPrivateArtifacts, artifact.Path)
			}
			return false, nil
		}
		return false, errors.New("existing user update artifact differs; preserve it before retrying")
	}
	*writes = append(*writes, initWrite{Path: artifact.Path, After: artifact.Content, AfterMode: 0600})
	*actions = append(*actions, InitFileResult{artifact.Path, "create-update-artifact"})
	return true, nil
}
func updateReportArtifacts(id string, records []initUpdateRecord, patch []byte) []initUpdateArtifact {
	if len(records) == 0 {
		return nil
	}
	var markdown strings.Builder
	markdown.WriteString("# Harness Update Report\n\nGenerated changes require semantic review; this report is not execution or approval evidence.\n\n| File | Strategy | Outcome | Artifact |\n| --- | --- | --- | --- |\n")
	for _, record := range records {
		fmt.Fprintf(&markdown, "| %s | %s | %s | %s |\n", sourceCodeSpan(record.Path), record.Strategy, record.Outcome, sourceCodeSpan(record.Artifact))
	}
	prefix := Canonical + "/changes/" + id
	result := []initUpdateArtifact{{prefix + "-update-report.md", []byte(markdown.String()), false}, {prefix + "-update-report.json", jsonDocument(map[string]any{"version": 1, "update_id": id, "semantic_review": "required; not established by file generation", "records": records}), false}}
	if len(patch) > 0 {
		result = append(result, initUpdateArtifact{prefix + "-update-diff.patch", patch, true})
	}
	return result
}
