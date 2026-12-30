package runlog

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"github.com/lcgyl/tenetora/internal/lazypattern"
	"io/fs"
	"unicode/utf8"

	"github.com/lcgyl/tenetora/internal/safeio"
	"github.com/lcgyl/tenetora/internal/stateformat"
	"github.com/lcgyl/tenetora/internal/strictjson"
)

type Record struct {
	Path          string `json:"path"`
	SHA256        string `json:"sha256"`
	Bytes         int64  `json:"bytes"`
	ObservedBytes int64  `json:"observed_bytes"`
	Truncated     bool   `json:"truncated"`
}
type Pair struct {
	Stdout Record `json:"stdout"`
	Stderr Record `json:"stderr"`
}

var runID = lazypattern.New(`^vrg-[0-9a-f]{32}$`)
var digest = lazypattern.New(`^[0-9a-f]{64}$`)

func Directory(id string) string { return stateformat.Directory + "/verification-runs/" + id + "/logs" }
func sum(raw []byte) string      { value := sha256.Sum256(raw); return hex.EncodeToString(value[:]) }

func ValidateMetadata(id string, pair Pair) error {
	if !runID.MatchString(id) {
		return errors.New("verification log run identity is invalid")
	}
	for name, record := range map[string]Record{"stdout": pair.Stdout, "stderr": pair.Stderr} {
		if record.Path != Directory(id)+"/"+name+".txt" || !digest.MatchString(record.SHA256) || record.Bytes < 0 || record.Bytes > MaxStoredBytes || record.ObservedBytes < 0 || record.Truncated != (record.ObservedBytes > MaxStreamBytes) || !record.Truncated && record.Bytes > MaxStreamBytes || record.Truncated && record.Bytes < int64(len(Notice)) || record.ObservedBytes == 0 && record.Bytes != 0 {
			return errors.New("verification log metadata is inconsistent")
		}
	}
	return nil
}

func DecodePair(raw []byte) (Pair, error) {
	var pair Pair
	if err := strictjson.DecodeFields(raw, &pair, "stdout", "stderr"); err != nil {
		return pair, err
	}
	var fields map[string]json.RawMessage
	if err := strictjson.Decode(raw, &fields); err != nil {
		return pair, err
	}
	for _, name := range []string{"stdout", "stderr"} {
		var record Record
		if err := strictjson.DecodeFields(fields[name], &record, "path", "sha256", "bytes", "observed_bytes", "truncated"); err != nil {
			return pair, err
		}
		if name == "stdout" {
			pair.Stdout = record
		} else {
			pair.Stderr = record
		}
	}
	return pair, nil
}

func Publish(ctx context.Context, store *safeio.Store, id string, policy *Policy, stdout, stderr *Capture) (Pair, error) {
	var pair Pair
	if !runID.MatchString(id) || policy == nil || stdout == nil || stderr == nil {
		return pair, errors.New("verification log publication inputs are invalid")
	}
	if _, err := store.EntryKind(Directory(id)); !errors.Is(err, fs.ErrNotExist) {
		return pair, errors.New("verification log directory is already occupied or unsafe")
	}
	for index, name := range []string{"stdout", "stderr"} {
		capture := stdout
		if index == 1 {
			capture = stderr
		}
		if err := ctx.Err(); err != nil {
			return pair, err
		}
		data, observed, truncated, err := policy.Finish(capture)
		if err != nil {
			return pair, err
		}
		path := Directory(id) + "/" + name + ".txt"
		record := Record{Path: path, SHA256: sum(data), Bytes: int64(len(data)), ObservedBytes: observed, Truncated: truncated}
		publicationErr := store.PublishNew(path, data)
		if publicationErr != nil {
			outcome, ok := safeio.FixedOutcomeFromError(publicationErr)
			if !ok || !outcome.Committed {
				return pair, publicationErr
			}
		}
		if name == "stdout" {
			pair.Stdout = record
		} else {
			pair.Stderr = record
		}
		if publicationErr != nil {
			return pair, publicationErr
		}
	}
	return pair, ValidateFiles(ctx, store, id, pair)
}

// ValidateFiles binds the exact stored sanitized bytes and privacy proof to
// receipt metadata. Decode alone is never enough to clear an execution start.
func ValidateFiles(ctx context.Context, store *safeio.Store, id string, pair Pair) error {
	return validateFiles(ctx, store, id, pair, nil)
}

func validateFiles(ctx context.Context, store *safeio.Store, id string, pair Pair, beforeFinal func() error) error {
	if err := ValidateMetadata(id, pair); err != nil {
		return err
	}
	if err := validatePrivateModes(ctx, store, id, pair); err != nil {
		return err
	}
	directory, err := store.SelectMetadata(ctx, Directory(id), safeio.MetadataPrivateOwned)
	if err != nil {
		return err
	}
	defer directory.Close()
	if err := directory.CheckDirectory(ctx, store, Directory(id)); err != nil {
		return err
	}
	selected := make([]*safeio.InputVersion, 0, 2)
	defer func() {
		for _, input := range selected {
			input.Close()
		}
	}()
	for _, record := range []Record{pair.Stdout, pair.Stderr} {
		if err := ctx.Err(); err != nil {
			return err
		}
		mode, err := store.EntryKind(record.Path)
		if err != nil || !mode.IsRegular() {
			return errors.New("verification log is missing, redirected or has unsafe permissions")
		}
		metadata, err := store.SelectMetadata(ctx, record.Path, safeio.MetadataPrivateOwned)
		if err != nil {
			return err
		}
		data, input, readErr := store.SelectInputFromMetadata(ctx, record.Path, MaxStoredBytes, metadata)
		closeErr := metadata.Close()
		if input != nil {
			selected = append(selected, input)
		}
		err = errors.Join(readErr, closeErr)
		if err != nil || int64(len(data)) != record.Bytes || sum(data) != record.SHA256 || !utf8.Valid(data) {
			return errors.New("verification log bytes changed or exceed supported bounds")
		}
		if record.Truncated && (!bytes.HasSuffix(data, []byte(Notice)) || len(data)-len(Notice) > MaxStreamBytes) {
			return errors.New("verification log truncation metadata contradicts stored bytes")
		}
	}
	if beforeFinal != nil {
		if err := beforeFinal(); err != nil {
			return err
		}
	}
	// The original private selections stay live until the final use. A later
	// path, matching bytes or Windows display mode cannot replace their DACL,
	// identity, original parent chain or content proof.
	if err := directory.CheckDirectory(ctx, store, Directory(id)); err != nil {
		return err
	}
	for index, record := range []Record{pair.Stdout, pair.Stderr} {
		if err := selected[index].Check(ctx, store, record.Path); err != nil {
			return err
		}
	}
	if err := validatePrivateModes(ctx, store, id, pair); err != nil {
		return err
	}
	if err := directory.CheckDirectory(ctx, store, Directory(id)); err != nil {
		return err
	}
	return ctx.Err()
}
