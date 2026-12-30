package safeio

// RuntimeAliasProof binds one fixed native-runtime alias inode. It authorizes
// no directory traversal or arbitrary symlink target. The domain separately
// verifies the complete release selected by current before changing aliases.
type RuntimeAliasProof struct {
	Format            string `json:"format"`
	Root              string `json:"root"`
	Path              string `json:"path"`
	ParentID          string `json:"parent_id"`
	FileID            string `json:"file_id"`
	Target            string `json:"target"`
	Anchor            string `json:"anchor"`
	Temporary         string `json:"temporary"`
	PreviousTemporary string `json:"previous_temporary"`
}
