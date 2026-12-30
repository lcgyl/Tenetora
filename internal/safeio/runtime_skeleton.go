package safeio

// WindowsRuntimeSkeletonProof records only original fixed directory creations.
// It is persisted by the enclosing fresh-install journal before adding data.
// A completed skeleton is still inactive and contains no executable or receipt.
type WindowsRuntimeSkeletonProof struct {
	Format         string                `json:"format"`
	Root           string                `json:"root"`
	Path           string                `json:"path"`
	ParentID       string                `json:"parent_id"`
	ParentSecurity string                `json:"parent_security"`
	Nodes          []runtimePreparedNode `json:"nodes"`
	Security       []string              `json:"security"`
}

func (p WindowsRuntimeSkeletonProof) NativeRootID() string {
	if len(p.Nodes) == 0 {
		return ""
	}
	return p.Nodes[0].ID
}
