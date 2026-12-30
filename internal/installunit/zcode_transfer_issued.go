package installunit

import (
	"bytes"
	"context"
	"errors"
	"io/fs"
	"path"
	"strings"

	"github.com/lcgyl/tenetora/internal/safeio"
	"github.com/lcgyl/tenetora/internal/strictjson"
)

// Published exclusively from the removal authorizer, before capture. Mutable
// progress is only a cursor; it cannot invent or redirect an issued proof.
type zcodeIssuedRemoval struct {
	Format    string                  `json:"format"`
	IntentSHA string                  `json:"intent_sha256"`
	CommitSHA string                  `json:"commit_sha256"`
	Original  safeio.PublicationProof `json:"original"`
	Removal   safeio.RemovalProof     `json:"removal"`
}
type zcodeIssuedWire struct {
	path string
	wire *wire
}

func issuedRemovalKey(p safeio.RemovalProof) string { return digest(encode(p)) }
func (s *selected) issuedRemovals(ctx context.Context, base string, record zcodeTransferRecord, commitRaw []byte, p safeio.PublicationProof, retain bool) (map[string]safeio.RemovalProof, error) {
	root := base + "/captures/" + digest([]byte(p.Path))
	entries, err := s.home.ReadDirBounded(ctx, root, maxTransactions+8)
	if errors.Is(err, fs.ErrNotExist) {
		return map[string]safeio.RemovalProof{}, nil
	}
	if err != nil {
		return nil, err
	}
	values := map[string]safeio.RemovalProof{}
	for _, entry := range entries {
		if entry.IsDir() || !strings.HasSuffix(entry.Name(), ".json") || !hashPattern.MatchString(strings.TrimSuffix(entry.Name(), ".json")) {
			// The immutable publisher may leave only its exact known private
			// temporary. It grants no issued-proof membership or cleanup right.
			temporary := false
			for _, prefix := range []string{".tenetora-write-", ".tenetora-init-pub-"} {
				if !entry.IsDir() && strings.HasPrefix(entry.Name(), prefix) && idPattern.MatchString(strings.TrimPrefix(entry.Name(), prefix)) {
					temporary = true
				}
			}
			if temporary {
				continue
			}
			return nil, ErrRecovery
		}
		name := root + "/" + entry.Name()
		w, err := readWire(ctx, s.home, name)
		if err != nil {
			return nil, err
		}
		var issued zcodeIssuedRemoval
		if !w.present || strictjson.Decode(w.raw, &issued) != nil || !bytes.Equal(w.raw, encode(issued)) || digest(w.raw) != strings.TrimSuffix(entry.Name(), ".json") || issued.Format != zcodeTransferFormat || issued.IntentSHA != digest(record.raw) || issued.CommitSHA != digest(commitRaw) || issued.Original != p || safeio.ValidateRemovalProof(issued.Removal) != nil || issued.Removal.Original != p.Path || issued.Removal.SHA256 != p.SHA || issued.Removal.MaxBytes != maxFileBytes || path.Dir(issued.Removal.PrivatePath) != path.Dir(p.Path) {
			w.close()
			return nil, ErrRecovery
		}
		values[issuedRemovalKey(issued.Removal)] = issued.Removal
		if retain {
			s.zcode.transfer.issued = append(s.zcode.transfer.issued, zcodeIssuedWire{name, w})
		} else {
			checkErr := w.version.Check(ctx, s.home, name)
			w.close()
			if checkErr != nil {
				return nil, checkErr
			}
		}
	}
	if len(values) > maxTransactions {
		return nil, ErrRecovery
	}
	return values, nil
}

func (s *selected) issueRemoval(ctx context.Context, base string, commitRaw []byte, p safeio.PublicationProof, removal safeio.RemovalProof) error {
	t := s.zcode.transfer
	issued := zcodeIssuedRemoval{zcodeTransferFormat, digest(t.record.raw), digest(commitRaw), p, removal}
	raw := encode(issued)
	root := base + "/captures/" + digest([]byte(p.Path))
	name := root + "/" + digest(raw) + ".json"
	if err := s.home.EnsureDirectory(ctx, root); err != nil {
		return err
	}
	if err := s.home.PublishModeContext(ctx, name, raw, 0600); err != nil {
		return err
	}
	w, err := readWire(ctx, s.home, name)
	if err != nil {
		return err
	}
	if !w.present || !bytes.Equal(w.raw, raw) {
		w.close()
		return ErrRecovery
	}
	t.issued = append(t.issued, zcodeIssuedWire{name, w})
	return s.home.ConfirmFileDurable(ctx, name, digest(raw), maxMetadataBytes)
}

func (s *selected) checkIssuedRemovals(ctx context.Context) error {
	for _, held := range s.zcode.transfer.issued {
		if held.wire == nil || held.wire.version == nil {
			return ErrRecovery
		}
		if err := held.wire.version.Check(ctx, s.home, held.path); err != nil {
			return err
		}
	}
	return nil
}
