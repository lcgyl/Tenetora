package history

import (
	"context"
	"errors"

	"github.com/lcgyl/tenetora/internal/safeio"
)

type Compaction struct {
	Archived int    `json:"archived"`
	Kept     int    `json:"kept"`
	Retained int    `json:"retained"`
	Archive  string `json:"archive,omitempty"`
}

// Compact archives the older active records without dropping retained
// obligations or changing the derived view's event sequence.
func Compact(ctx context.Context, store *safeio.Store, keep int) (Compaction, error) {
	return compact(ctx, store, keep, nil)
}

// CompactAndRead rereads the persisted journal and reuses decoded records
// for segments whose exact bytes still match the compaction inputs.
func CompactAndRead(ctx context.Context, store *safeio.Store, keep int) (*Compaction, Snapshot, error) {
	var proof compactedViewProof
	result, err := compact(ctx, store, keep, &proof)
	if err != nil {
		return nil, Snapshot{}, err
	}
	value, err := read(ctx, store, false, &proof)
	return &result, value, err
}

func compact(ctx context.Context, store *safeio.Store, keep int, proof *compactedViewProof) (result Compaction, returned error) {
	if keep < 1 {
		return result, errors.New("keep-events must be positive")
	}
	present, err := existing(ctx, store)
	if err != nil || !present {
		return result, err
	}
	release, err := store.LockExisting(ctx, lockPath)
	if err != nil {
		return result, err
	}
	defer func() { returned = errors.Join(returned, release()) }()
	if err := recoverHistoryWrites(ctx, store); err != nil {
		return result, err
	}
	value, err := load(ctx, store)
	if err != nil || value.viewErr != nil {
		return result, errors.Join(err, value.viewErr)
	}
	result.Retained = len(value.records)
	result.Kept = len(value.active)
	if len(value.active) <= keep {
		return result, ctx.Err()
	}
	prefix := len(value.active) - keep
	var publication archivePublication
	offset := 0
	for _, row := range value.active[:prefix] {
		offset += len(row.raw) + 1
	}
	var publicationDestination *archivePublication
	if proof != nil {
		publicationDestination = &publication
	}
	kept := value.activeRaw[offset:]
	archivedBytes := value.activeRaw[:offset]
	activeSHA := value.activeSHA
	if proof != nil {
		proof.view = snapshot(value)
		proof.archives = make(map[string]string, value.archives+1)
		for _, part := range value.segments {
			if part.path != activePath {
				proof.archives[part.path] = part.sha
			}
		}
		proof.activeSHA, proof.viewSHA = sum(kept), value.viewSHA
	}
	archived, err := archiveWithProof(ctx, store, archivedBytes, publicationDestination)
	if err != nil {
		return result, err
	}
	if err := writeLoadedHistory(ctx, store, activePath, activeSHA, kept); err != nil {
		return result, err
	}
	result.Archived, result.Kept = prefix, keep
	result.Archive = archived
	if proof != nil {
		if _, present := proof.archives[publication.path]; !present {
			proof.view.Archives++
		}
		proof.archives[publication.path] = publication.sha
	}

	return result, nil
}

type archivePublication struct {
	path, sha string
}

type compactedViewProof struct {
	archives           map[string]string
	activeSHA, viewSHA string
	view               Snapshot
}

// The client may reuse the already validated view only when the same inputs
// can all be read from the journal after compaction under the journal lock.
func (p *compactedViewProof) matches(ctx context.Context, store *safeio.Store) bool {
	if p.activeSHA == "" || p.viewSHA == "" {
		return false
	}
	entries, err := store.ReadDir(Directory + "/archive")
	if err != nil || len(entries) > 10000 {
		return false
	}
	match := func(path, digest string) bool {
		if ctx.Err() != nil || digest == "" {
			return false
		}
		raw, err := store.ReadFile(path, MaxSegmentBytes)
		return err == nil && sum(raw) == digest
	}
	count := 0
	for _, entry := range entries {
		if temporaryPattern.MatchString(entry.Name()) && entry.Type().IsRegular() {
			continue
		}
		path := Directory + "/archive/" + entry.Name()
		if !archivePattern.MatchString(entry.Name()) || !entry.Type().IsRegular() || !match(path, p.archives[path]) {
			return false
		}
		count++
	}
	return count == len(p.archives) && match(activePath, p.activeSHA) && match(viewPath, p.viewSHA)
}
