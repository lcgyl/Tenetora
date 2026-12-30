package installunit

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"path"
	"sort"
	"strconv"
	"strings"

	"github.com/lcgyl/tenetora/internal/safeio"
	"github.com/lcgyl/tenetora/internal/strictjson"
)

const zcodeCheckpointFormat = "tenetora-go-zcode-transfer-prefix-v1"
const zcodeCheckpointKeep = 16
const zcodeCheckpointThreshold = maxTransactions - 16

type zcodeCheckpointDrop struct {
	ID          string `json:"id"`
	Revision    uint64 `json:"revision"`
	IntentSHA   string `json:"intent_sha256"`
	DirectoryID string `json:"directory_id"`
	TreeSHA     string `json:"tree_sha256"`
}
type zcodePrefixCheckpoint struct {
	Format                string                `json:"format"`
	Principal             string                `json:"principal"`
	HomeSHA               string                `json:"home_sha256"`
	HomeID                string                `json:"home_id"`
	PreviousCheckpointSHA string                `json:"previous_checkpoint_sha256,omitempty"`
	Through               uint64                `json:"through_revision"`
	LastIntentSHA         string                `json:"last_intent_sha256"`
	WitnessID             string                `json:"witness_id"`
	WitnessIntentSHA      string                `json:"witness_intent_sha256"`
	Drops                 []zcodeCheckpointDrop `json:"drops"`
	ObsoleteCheckpoints   []zcodeCheckpointTree `json:"obsolete_checkpoints,omitempty"`
}
type zcodeCheckpointTree struct {
	Name        string `json:"name"`
	DirectoryID string `json:"directory_id"`
	TreeSHA     string `json:"tree_sha256"`
}
type zcodeCheckpointInput struct {
	value   zcodePrefixCheckpoint
	raw     []byte
	name    string
	inputs  []*wire
	pending bool
}
type zcodeCheckpointPublication struct {
	Format string                  `json:"format"`
	SHA256 string                  `json:"sha256"`
	Proof  safeio.PublicationProof `json:"proof"`
}

func checkpointFileName(through uint64, raw []byte) string {
	return fmt.Sprintf("checkpoint-%020d-%s", through, digest(raw))
}
func checkpointName(name string) (uint64, string, bool) {
	if len(name) != len("checkpoint-")+20+1+64 || !strings.HasPrefix(name, "checkpoint-") {
		return 0, "", false
	}
	parts := strings.Split(strings.TrimPrefix(name, "checkpoint-"), "-")
	if len(parts) != 2 || len(parts[0]) != 20 || !hashPattern.MatchString(parts[1]) {
		return 0, "", false
	}
	n, err := strconv.ParseUint(parts[0], 10, 64)
	if err != nil || n == 0 || n == ^uint64(0) || fmt.Sprintf("%020d", n) != parts[0] {
		return 0, "", false
	}
	return n, parts[1], true
}
func (s *selected) validCheckpoint(c zcodePrefixCheckpoint) bool {
	if c.Format != zcodeCheckpointFormat || c.Principal != s.zcodePrincipal() || c.HomeSHA != s.binding.HomeSHA256 || c.HomeID != s.binding.HomeID || c.Through == 0 || c.Through == ^uint64(0) || !hashPattern.MatchString(c.LastIntentSHA) || !idPattern.MatchString(c.WitnessID) || !hashPattern.MatchString(c.WitnessIntentSHA) || len(c.Drops) == 0 || len(c.Drops) > maxTransactions || c.PreviousCheckpointSHA != "" && !hashPattern.MatchString(c.PreviousCheckpointSHA) {
		return false
	}
	seen := map[string]bool{}
	var prior uint64
	for n, d := range c.Drops {
		if !idPattern.MatchString(d.ID) || seen[d.ID] || d.ID == c.WitnessID || !hashPattern.MatchString(d.IntentSHA) || !nativeIDPattern.MatchString(d.DirectoryID) || !hashPattern.MatchString(d.TreeSHA) || d.Revision == 0 || n > 0 && d.Revision != prior+1 {
			return false
		}
		seen[d.ID] = true
		prior = d.Revision
	}
	last := c.Drops[len(c.Drops)-1]
	if last.Revision != c.Through || last.IntentSHA != c.LastIntentSHA || len(c.ObsoleteCheckpoints) > 1 {
		return false
	}
	for _, old := range c.ObsoleteCheckpoints {
		revision, _, ok := checkpointName(old.Name)
		if !ok || revision >= c.Through || !nativeIDPattern.MatchString(old.DirectoryID) || !hashPattern.MatchString(old.TreeSHA) {
			return false
		}
	}
	return true
}

// Checkpoints are immutable exclusive publications. A mutable maintenance
// controller lives in a separate child, so its fixed-pending state never has
// to be settled before the ordinary route can select and lock its real unit.
func (s *selected) readPrefixCheckpoints(ctx context.Context) ([]zcodeCheckpointInput, error) {
	root := s.zcodePrincipal() + "/.checkpoints"
	entries, err := s.home.ReadDirBounded(ctx, root, 3)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var values []zcodeCheckpointInput
	fail := func(err error) ([]zcodeCheckpointInput, error) {
		for _, v := range values {
			for _, w := range v.inputs {
				w.close()
			}
		}
		return nil, err
	}
	for _, entry := range entries {
		revision, sha, ok := checkpointName(entry.Name())
		if !ok || !entry.IsDir() {
			return fail(ErrConflict)
		}
		name := root + "/" + entry.Name() + "/checkpoint.json"
		descriptor, err := readWire(ctx, s.home, path.Join(root, entry.Name(), "publication.json"))
		if err != nil {
			return fail(err)
		}
		var publication zcodeCheckpointPublication
		if !descriptor.present || strictjson.Decode(descriptor.raw, &publication) != nil || publication.Format != zcodeCheckpointFormat || publication.SHA256 != sha || !s.validCheckpointPublication(name, publication.Proof) {
			descriptor.close()
			return fail(ErrRecovery)
		}
		if err := s.home.CheckPublicationFile(ctx, publication.Proof, publication.Proof.Anchor); err != nil {
			descriptor.close()
			return fail(err)
		}
		w, err := readWire(ctx, s.home, name)
		if err != nil {
			descriptor.close()
			return fail(err)
		}
		pending := !w.present
		if pending {
			w.close()
			w, err = readWire(ctx, s.home, publication.Proof.Anchor)
			if err != nil {
				descriptor.close()
				return fail(err)
			}
		} else if err := s.home.CheckPublication(ctx, publication.Proof); err != nil {
			w.close()
			descriptor.close()
			return fail(err)
		}
		var c zcodePrefixCheckpoint
		if !w.present || strictjson.Decode(w.raw, &c) != nil || !bytes.Equal(w.raw, encode(c)) || digest(w.raw) != sha || c.Through != revision || !s.validCheckpoint(c) {
			w.close()
			descriptor.close()
			return fail(ErrConflict)
		}
		facts, err := w.version.Facts()
		if err != nil || facts.NativeID != publication.Proof.FileID || facts.SHA256 != publication.Proof.SHA {
			w.close()
			descriptor.close()
			return fail(errors.Join(ErrRecovery, err))
		}
		values = append(values, zcodeCheckpointInput{value: c, raw: append([]byte(nil), w.raw...), name: name, inputs: []*wire{descriptor, w}, pending: pending})
	}
	if len(values) > 3 {
		return fail(ErrRecovery)
	}
	sort.Slice(values, func(a, b int) bool { return values[a].value.Through < values[b].value.Through })
	for n := 1; n < len(values); n++ {
		if values[n-1].value.Through >= values[n].value.Through || values[n].value.PreviousCheckpointSHA != digest(values[n-1].raw) {
			return fail(ErrConflict)
		}
	}
	return values, nil
}

func (s *selected) validCheckpointPublication(name string, p safeio.PublicationProof) bool {
	return p.Format == "tenetora-go-publication-v1" && p.Root == s.home.Fingerprint() && p.Path == name && p.Mode == 0600 && nativeIDPattern.MatchString(p.ParentID) && nativeIDPattern.MatchString(p.FileID) && hashPattern.MatchString(p.SHA) && path.Dir(p.Anchor) == path.Dir(name) && path.Dir(p.Temporary) == path.Dir(name) && strings.HasPrefix(path.Base(p.Anchor), ".tenetora-init-pub-") && idPattern.MatchString(strings.TrimPrefix(path.Base(p.Anchor), ".tenetora-init-pub-")) && strings.HasPrefix(path.Base(p.Temporary), ".tenetora-write-") && idPattern.MatchString(strings.TrimPrefix(path.Base(p.Temporary), ".tenetora-write-"))
}

// The route certificate remains an original input throughout both fresh and
// resumed collection. A stored digest cannot substitute for these carriers.
func (s *selected) checkPrefixCheckpointInput(ctx context.Context, value zcodeCheckpointInput) error {
	if len(value.inputs) != 2 {
		return ErrRecovery
	}
	for _, input := range value.inputs {
		if input == nil || !input.present || input.version == nil {
			return ErrRecovery
		}
		if err := input.version.Check(ctx, s.home, input.path); err != nil {
			return err
		}
	}
	var publication zcodeCheckpointPublication
	if strictjson.Decode(value.inputs[0].raw, &publication) != nil || publication.Format != zcodeCheckpointFormat || publication.SHA256 != digest(value.raw) || !s.validCheckpointPublication(value.name, publication.Proof) {
		return ErrRecovery
	}
	if value.pending {
		return s.home.CheckPublicationFile(ctx, publication.Proof, publication.Proof.Anchor)
	}
	return s.home.CheckPublication(ctx, publication.Proof)
}

// Every certificate that remains routable is an original input, including
// the retained predecessor. Only explicitly retired certificates can leave
// this set; a fresh selection must not adopt same-byte replacements.
func (s *selected) checkPrefixCheckpointInputs(ctx context.Context, inputs []zcodeCheckpointInput) error {
	for _, input := range inputs {
		if err := s.checkPrefixCheckpointInput(ctx, input); err != nil {
			return err
		}
	}
	return nil
}

func (s *selected) checkRetainedPrefixInputs(ctx context.Context, latest zcodeCheckpointInput, inputs []zcodeCheckpointInput) error {
	found := false
	for _, input := range inputs {
		obsolete := false
		for _, old := range latest.value.ObsoleteCheckpoints {
			if path.Base(path.Dir(input.name)) == old.Name {
				obsolete = true
			}
		}
		if input.name == latest.name {
			if obsolete || found || !bytes.Equal(input.raw, latest.raw) {
				return ErrRecovery
			}
			found = true
		}
		if !obsolete {
			if err := s.checkPrefixCheckpointInput(ctx, input); err != nil {
				return err
			}
		}
	}
	if !found {
		return ErrRecovery
	}
	return nil
}

func (s *selected) publishPrefixCheckpoint(ctx context.Context, c zcodePrefixCheckpoint, check func() error) (published safeio.PublicationProof, returned error) {
	if !s.validCheckpoint(c) {
		return published, ErrConflict
	}
	raw := encode(c)
	name := path.Join(s.zcodePrincipal(), ".checkpoints", checkpointFileName(c.Through, raw), "checkpoint.json")
	if err := check(); err != nil {
		return published, err
	}
	returned = s.home.PublishModeContext(ctx, name, raw, 0600, func(proof safeio.PublicationProof) error {
		if err := check(); err != nil {
			return err
		}
		if !s.validCheckpointPublication(name, proof) || proof.SHA != digest(raw) {
			return ErrRecovery
		}
		published = proof
		descriptor := encode(zcodeCheckpointPublication{zcodeCheckpointFormat, digest(raw), proof})
		description := path.Join(path.Dir(name), "publication.json")
		if err := s.home.PublishModeContext(ctx, description, descriptor, 0600); err != nil {
			return err
		}
		return s.home.ConfirmFileDurable(ctx, description, digest(descriptor), maxMetadataBytes)
	})
	return published, returned
}

func checkpointDrop(c *zcodePrefixCheckpoint, id string) (zcodeCheckpointDrop, bool) {
	if c != nil {
		for _, d := range c.Drops {
			if d.ID == id {
				return d, true
			}
		}
	}
	return zcodeCheckpointDrop{}, false
}

func (s *selected) checkCoveredTransfer(ctx context.Context, d zcodeCheckpointDrop) error {
	name := s.zcodePrincipal() + "/" + d.ID
	metadata, err := s.home.SelectMetadata(ctx, name, safeio.MetadataPrivateOwned)
	if errors.Is(err, fs.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	defer metadata.Close()
	facts, err := metadata.Facts()
	if err != nil || !privateFactsMatch(facts, "directory", 0700) || facts.NativeID != d.DirectoryID {
		return errors.Join(ErrRecovery, err)
	}
	return metadata.CheckDirectory(ctx, s.home, name)
}

func (s *selected) checkpointWitness(c *zcodePrefixCheckpoint, records []zcodeTransferRecord) error {
	if c == nil {
		return nil
	}
	if len(records) == 0 {
		return ErrRecovery
	}
	first := records[0]
	if first.intent.Revision != c.Through+1 || first.intent.ID != c.WitnessID || digest(first.raw) != c.WitnessIntentSHA || first.intent.Previous != c.LastIntentSHA {
		return ErrRecovery
	}
	return nil
}

func lastTransferRevision(records []zcodeTransferRecord) uint64 {
	if len(records) == 0 {
		return 0
	}
	return records[len(records)-1].intent.Revision
}

func checkpointCanonicalTreeHash(files []zcodePrivateFile, directories []zcodePrivateDirectory) string {
	// Progress/publication/removal fields are deliberately excluded. Only the
	// original private input identities, names and hashes define the tree.
	type file struct {
		Path, NativeID, SHA256 string
		Mode                   uint32
	}
	var plain []file
	for _, f := range files {
		plain = append(plain, file{f.Path, f.NativeID, f.SHA256, f.Mode})
	}
	raw, _ := json.Marshal(struct {
		Files       []file
		Directories []zcodePrivateDirectory
	}{plain, directories})
	return digest(raw)
}

func transferRootPath(principal, id string) string { return path.Join(principal, id) }

func (s *selected) assessZcodePrefixMaintenance(ctx context.Context) (eligible bool, returned error) {
	if s.zcode == nil {
		return false, nil
	}
	values, err := s.readPrefixCheckpoints(ctx)
	if err != nil {
		return false, err
	}
	defer func() {
		for _, c := range values {
			for _, w := range c.inputs {
				returned = errors.Join(returned, closeTransferWire(w))
			}
		}
		if returned != nil {
			eligible = false
		}
	}()
	var latest *zcodeCheckpointInput
	for n := range values {
		if values[n].pending {
			return true, nil
		}
		latest = &values[n]
	}
	if latest == nil {
		return false, nil
	}
	check := func(source, retired, id string) (bool, error) {
		for _, name := range []string{source, retired} {
			metadata, err := s.home.SelectMetadata(ctx, name, safeio.MetadataPrivateOwned)
			if errors.Is(err, fs.ErrNotExist) {
				continue
			}
			if err != nil {
				return false, err
			}
			facts, err := metadata.Facts()
			checked := metadata.CheckDirectory(ctx, s.home, name)
			closed := metadata.Close()
			if err != nil || checked != nil || closed != nil || facts.NativeID != id || !privateFactsMatch(facts, "directory", 0700) {
				return false, errors.Join(ErrRecovery, err, checked, closed)
			}
			return true, nil
		}
		return false, nil
	}
	for _, drop := range latest.value.Drops {
		yes, err := check(transferRootPath(s.zcodePrincipal(), drop.ID), path.Join(s.zcodePrincipal(), ".maintenance/retired", drop.ID), drop.DirectoryID)
		if err != nil || yes {
			return yes, err
		}
	}
	for _, old := range latest.value.ObsoleteCheckpoints {
		yes, err := check(path.Join(s.zcodePrincipal(), ".checkpoints", old.Name), path.Join(s.zcodePrincipal(), ".maintenance/retired", old.Name), old.DirectoryID)
		if err != nil || yes {
			return yes, err
		}
	}
	if _, err := s.home.EntryKind(s.compactionControl()); errors.Is(err, safeio.ErrFixedPending) {
		return true, nil
	} else if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return false, err
	}
	return false, nil
}
