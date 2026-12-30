package safeio

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"io/fs"
	"os"
	"strings"
)

// SameDirectoryPublicationArtifacts names the reserved carriers used for an
// authored publication. A caller whose files may be indexed can protect their
// exact parent namespace before any private content is staged.
func SameDirectoryPublicationArtifacts(name string) ([]string, error) {
	if err := ValidateComponent(name); err != nil {
		return nil, err
	}
	return []string{".tenetora-init-pub-*", ".tenetora-write-*", ".tenetora-remove-*", fixedMarker(name) + "*"}, nil
}

// AnchorExisting retains the exact selected inode for an explicitly planned
// recoverable operation. The caller must journal this proof before mutation.
// This primitive grants no authority to delete arbitrary paths.
func (s *Store) AnchorExisting(ctx context.Context, path, expected string, mode fs.FileMode, input fs.FileInfo) (PublicationProof, error) {
	return s.anchorExistingInput(ctx, path, expected, mode, input, nil, nil, nil)
}
func (s *Store) anchorExistingInput(ctx context.Context, path, expected string, mode fs.FileMode, input fs.FileInfo, typed *inputPin, prior *PublicationProof, authorize func(PublicationProof) error) (PublicationProof, error) {
	var proof PublicationProof
	if typed == nil && (input == nil || !input.Mode().IsRegular()) || !removalDigest.MatchString(expected) || mode > 0777 {
		return proof, errors.New("invalid retained input version")
	}
	if err := ctx.Err(); err != nil {
		return proof, err
	}
	if typed == nil {
		if err := mutationSupported(ctx); err != nil {
			return proof, err
		}
	} else {
		op := privatePublicationOperation
		if inputProfileSeal(typed.state.input) != "" {
			op = authoredReplacementOperation
		}
		if err := operationSupported(ctx, op, mode); err != nil {
			return proof, err
		}
	}
	directory, name, err := s.parent(path, false)
	if err != nil {
		return proof, err
	}
	defer directory.Close()
	check := func() error {
		if typed != nil {
			return typed.checkAt(ctx, directory, name)
		}
		raw, actual, err := readRegularAt(directory, name, 64*1024*1024)
		if err != nil || !os.SameFile(actual, input) || contentDigest(raw) != expected || actual.Mode().Perm() != mode {
			return ErrChanged
		}
		live, _, err := s.parent(path, false)
		if err != nil {
			return ErrChanged
		}
		defer live.Close()
		before, err := directory.Stat(".")
		after, afterErr := live.Stat(".")
		if err != nil || afterErr != nil || !os.SameFile(before, after) {
			return ErrChanged
		}
		return ctx.Err()
	}
	if err := check(); err != nil {
		return proof, err
	}
	parent, _ := splitRelative(path)
	var token string
	if prior == nil {
		var nonce [16]byte
		if _, err := rand.Read(nonce[:]); err != nil {
			return proof, err
		}
		nonceID := hex.EncodeToString(nonce[:])
		token = nonceID
	} else {
		_, leaf := splitRelative(prior.Anchor)
		var matched bool
		token, matched = strings.CutPrefix(leaf, ".tenetora-init-pub-")
		raw, err := hex.DecodeString(token)
		if !matched || err != nil || len(raw) != 16 || strings.ToLower(token) != token {
			return proof, ErrChanged
		}
	}
	anchor := ".tenetora-init-pub-" + token
	temporary := ".tenetora-write-" + token
	generation := ""
	if typed != nil && (prior == nil || prior.Generation != "") {
		generation, err = retainedFileGeneration(typed.state.input.file)
		if err != nil {
			return proof, err
		}
	}
	if prior != nil || authorize != nil {
		parentID, err := removalDirectoryID(directory)
		if err != nil {
			return proof, err
		}
		fileID, err := publicationFileIDAt(directory, name, typed.state.input.file)
		if err != nil {
			return proof, err
		}
		proof = PublicationProof{Format: "tenetora-go-publication-v1", Root: s.Fingerprint(), Path: path, Temporary: relativeJoin(parent, temporary), Anchor: relativeJoin(parent, anchor), ParentID: parentID, FileID: fileID, SHA: expected, Mode: uint32(mode), NativeProfile: inputProfileSeal(typed.state.input), Generation: generation}
		if prior != nil {
			if *prior != proof {
				return PublicationProof{}, ErrChanged
			}
			if _, err := directory.Lstat(anchor); err == nil {
				return proof, errors.Join(check(), s.CheckPublication(ctx, proof), syncDirectory(directory))
			} else if !errors.Is(err, fs.ErrNotExist) {
				return PublicationProof{}, err
			}
		} else if err := authorize(proof); err != nil {
			return PublicationProof{}, err
		}
		if err := check(); err != nil {
			return PublicationProof{}, err
		}
	}
	if err := checkReplacementArtifacts(ctx, path, name, temporary, anchor); err != nil {
		return proof, err
	}
	if typed != nil {
		if err := platformProfiledNamespaceHeld(directory, directory, name, anchor, typed.state.input.file, typed.state.input.id, inputProfileSeal(typed.state.input), true); err != nil {
			return proof, err
		}
	} else if err := directory.Link(name, anchor); err != nil {
		return proof, err
	}
	retained := false
	defer func() {
		if !retained {
			if typed != nil {
				if _, err := publicationFileIDAt(directory, anchor, typed.state.input.file); err == nil {
					_ = removeProfiledPublication(directory, anchor, typed.state.input.file, typed.state.input.id, inputProfileSeal(typed.state.input))
				}
			} else if current, err := directory.Lstat(anchor); err == nil && os.SameFile(input, current) {
				_ = directory.Remove(anchor)
			}
		}
	}()
	if err := check(); err != nil {
		return proof, err
	}
	actual, err := directory.Lstat(anchor)
	if typed != nil {
		if err := typed.checkAt(ctx, directory, anchor); err != nil {
			return proof, err
		}
	} else if err != nil || !os.SameFile(input, actual) {
		return proof, ErrChanged
	}
	parentID, err := removalDirectoryID(directory)
	if err != nil {
		return proof, err
	}
	var fileID string
	if typed != nil {
		fileID, err = publicationFileIDAt(directory, anchor, typed.state.input.file)
	} else {
		fileID, err = publicationFileID(actual)
	}
	if err != nil {
		return proof, err
	}
	seal := ""
	if typed != nil {
		seal = inputProfileSeal(typed.state.input)
	} else {
		file, err := directory.Open(anchor)
		if err != nil {
			return proof, err
		}
		if err = checkNamedHeldFile(directory, anchor, file, fileID); err == nil {
			generation, err = retainedFileGeneration(file)
		}
		if err = errors.Join(err, file.Close()); err != nil {
			return proof, err
		}
	}
	proof = PublicationProof{Format: "tenetora-go-publication-v1", Root: s.Fingerprint(), Path: path, Temporary: relativeJoin(parent, temporary), Anchor: relativeJoin(parent, anchor), ParentID: parentID, FileID: fileID, SHA: expected, Mode: uint32(mode), NativeProfile: seal, Generation: generation}
	if err := syncDirectory(directory); err != nil {
		return PublicationProof{}, err
	}
	if err := s.CheckPublication(ctx, proof); err != nil {
		return PublicationProof{}, err
	}
	if typed != nil {
		if err := typed.checkAt(ctx, directory, name); err != nil {
			return PublicationProof{}, err
		}
		if err := typed.checkAt(ctx, directory, anchor); err != nil {
			return PublicationProof{}, err
		}
	}
	retained = true
	return proof, nil
}
