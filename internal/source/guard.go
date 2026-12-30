package source

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"io"
	"maps"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/lcgyl/tenetora/internal/textpolicy"
)

const GuardFormat = "tenetora-go-git-guard-subject-v1"
const maxGuardBytes = 64 * 1024 * 1024
const maxGuardGitOutput = 16 * 1024 * 1024
const guardPatchGroupLimit = 64

// GuardObject hashes actual Git object bytes, independently of worktree bytes
// and of the Git SHA-1/SHA-256 object identity. Deletions are explicit obligations.
type GuardObject struct {
	Kind   string `json:"kind"`
	Mode   string `json:"git_mode"`
	OID    string `json:"git_object"`
	SHA256 string `json:"content_sha256"`
}

// GuardSubject is an observation, not a proof or authorization. No absolute
// path, blob bytes, diff lines, or command output enters its public form.
type GuardSubject struct {
	Root             string                 `json:"-"`
	Format           string                 `json:"format"`
	ProjectSHA256    string                 `json:"project_sha256"`
	TargetSHA256     string                 `json:"target_sha256"`
	CommonSHA256     string                 `json:"git_common_sha256"`
	Operation        string                 `json:"operation"`
	Review           ReviewSubject          `json:"review_subject"`
	Paths            []string               `json:"changed_paths"`
	Objects          map[string]GuardObject `json:"changed_objects"`
	Inventory        map[string]GuardObject `json:"-"`
	PreviousObjects  map[string]GuardObject `json:"-"`
	AddedSecretPaths []string               `json:"added_secret_paths"`
	WhitespaceClean  bool                   `json:"whitespace_clean"`
}

func canonicalDirectory(path string) (string, error) {
	path, err := filepath.Abs(path)
	if err != nil {
		return "", err
	}
	return filepath.EvalSymlinks(path)
}

// guardRoots permits a linked worktree only when its actual Git common
// directory equals the governed repository's. Being below the project is not
// sufficient: independent nested repositories need their own governance.
func guardRoots(ctx context.Context, project, requested string) (string, string, string, error) {
	project, err := canonicalDirectory(project)
	if err != nil {
		return "", "", "", errors.New("governed project directory is unavailable")
	}
	if requested == "" || requested == "." {
		raw, err := gitContext(ctx, project, "rev-parse", "--path-format=absolute", "--show-toplevel", "--git-common-dir")
		if err == nil {
			lines := strings.Split(strings.TrimSuffix(string(raw), "\n"), "\n")
			if len(lines) == 2 && filepath.IsAbs(lines[0]) && filepath.IsAbs(lines[1]) {
				top, topErr := canonicalDirectory(lines[0])
				common, commonErr := canonicalDirectory(lines[1])
				if topErr == nil && commonErr == nil && top == project {
					return project, project, common, nil
				}
			}
		}
	}
	projectTop, err := gitContext(ctx, project, "rev-parse", "--show-toplevel")
	if err != nil {
		return "", "", "", err
	}
	top, err := canonicalDirectory(strings.TrimSpace(string(projectTop)))
	if err != nil || top != project {
		return "", "", "", errors.New("governance must select the Git worktree root")
	}
	if requested == "" {
		requested = project
	} else if !filepath.IsAbs(requested) {
		requested = filepath.Join(project, requested)
	}
	candidate, err := canonicalDirectory(requested)
	if err != nil {
		return "", "", "", errors.New("Git guard target is unavailable")
	}
	raw, err := gitContext(ctx, candidate, "rev-parse", "--show-toplevel")
	if err != nil {
		return "", "", "", err
	}
	target, err := canonicalDirectory(strings.TrimSpace(string(raw)))
	if err != nil {
		return "", "", "", errors.New("Git guard target cannot be resolved")
	}
	common := func(root string) (string, error) {
		raw, err := gitContext(ctx, root, "rev-parse", "--path-format=absolute", "--git-common-dir")
		if err != nil {
			return "", err
		}
		return canonicalDirectory(strings.TrimSpace(string(raw)))
	}
	governedCommon, err := common(project)
	if err != nil {
		return "", "", "", errors.New("governed Git common directory is unavailable")
	}
	targetCommon, err := common(target)
	if err != nil || governedCommon != targetCommon {
		return "", "", "", errors.New("Git guard target belongs to an independent repository")
	}
	return project, target, governedCommon, nil
}

func guardIndexRepository(ctx context.Context, project, requested string) (string, string, string, []string, error) {
	if requested == "" || requested == "." {
		root, rootErr := canonicalDirectory(project)
		if rootErr == nil {
			raw, err := gitContext(ctx, root, "rev-parse", "--path-format=absolute", "--verify", "--show-toplevel", "--git-common-dir", "--git-path", "MERGE_HEAD", "HEAD")
			if err == nil {
				lines := strings.Split(strings.TrimSuffix(string(raw), "\n"), "\n")
				if len(lines) == 4 && filepath.IsAbs(lines[0]) && filepath.IsAbs(lines[1]) && filepath.IsAbs(lines[2]) && objectID.MatchString(lines[3]) {
					top, topErr := canonicalDirectory(lines[0])
					common, commonErr := canonicalDirectory(lines[1])
					if topErr == nil && commonErr == nil && top == root {
						parents, err := appendMergeParents(lines[2], []string{lines[3]})
						return root, root, common, parents, err
					}
				}
			}
		}
	}
	project, target, common, err := guardRoots(ctx, project, requested)
	if err != nil {
		return "", "", "", nil, err
	}
	parents, err := reviewParentsContext(ctx, target, "index")
	return project, target, common, parents, err
}

// guardInventory uses the same complete tree/parents fingerprint as T20 review
// binding while retaining exact object IDs for staged-content verification.
func guardInventory(ctx context.Context, target, kind string) (ReviewSubject, map[string]GuardObject, error) {
	objects, err := readGuardObjects(ctx, target, kind)
	if err != nil {
		return ReviewSubject{}, nil, err
	}
	parents, err := reviewParentsContext(ctx, target, kind)
	if err != nil {
		return ReviewSubject{}, nil, err
	}
	review, err := guardReview(target, kind, objects, parents)
	return review, objects, err
}

func guardReview(target, kind string, objects map[string]GuardObject, parents []string) (ReviewSubject, error) {
	value := ReviewSubject{ProjectSHA256: reviewHash([]byte(target)), GitPath: ".", Kind: kind, Entries: make(map[string]string, len(objects)), Scope: []string{}, Parents: parents}
	for path, object := range objects {
		value.Entries[path] = reviewHash([]byte(object.Mode + " " + object.OID + "\t" + path + "\x00"))
	}
	value.ScopeSHA256 = reviewScopeHash(value.Scope, value.Entries)
	value.Fingerprint = value.subjectHash()
	return value, value.Validate()
}

func readGuardObjects(ctx context.Context, target, kind string) (map[string]GuardObject, error) {
	if kind == "head" {
		return readGuardTree(ctx, target, "HEAD")
	}
	raw, err := gitContext(ctx, target, "ls-files", "--stage", "-z")
	if err != nil {
		return nil, err
	}
	return parseGuardObjects(ctx, raw, false)
}

func readGuardTree(ctx context.Context, target, revision string) (map[string]GuardObject, error) {
	raw, err := gitContext(ctx, target, "ls-tree", "-r", "-z", "--full-tree", revision)
	if err != nil {
		return nil, err
	}
	return parseGuardObjects(ctx, raw, true)
}

func parseGuardObjects(ctx context.Context, raw []byte, tree bool) (map[string]GuardObject, error) {
	objects := map[string]GuardObject{}
	for _, record := range bytes.Split(raw, []byte{0}) {
		if len(record) == 0 {
			continue
		}
		header, path, ok := strings.Cut(string(record), "\t")
		fields := strings.Fields(header)
		if !ok || len(fields) != 3 || !reviewPath(path) || len(objects) >= 10000 {
			return nil, errors.New("invalid or oversized Git guard inventory")
		}
		mode, oid := fields[0], fields[1]
		if tree {
			oid = fields[2]
		} else if fields[2] != "0" {
			return nil, errors.New("unmerged index cannot be a guard subject")
		}
		object := GuardObject{Mode: mode, OID: oid}
		switch mode {
		case "100644", "100755":
			object.Kind = "file"
		case "120000":
			object.Kind = "symlink"
		case "160000":
			object.Kind = "submodule"
		default:
			return nil, errors.New("unsupported Git guard object mode")
		}
		if _, exists := objects[path]; exists || !objectID.MatchString(oid) {
			return nil, errors.New("duplicate or invalid Git guard object")
		}
		objects[path] = object
	}
	return objects, ctx.Err()
}

func guardDiffArgs(operation string) []string {
	if operation == "commit" {
		return []string{"diff", "--cached"}
	}
	// -m observes every parent of a merge; --root includes initial commits.
	return []string{"diff-tree", "--root", "-r", "-m", "--no-commit-id", "HEAD"}
}

func guardChangedPaths(ctx context.Context, target, operation string) ([]string, error) {
	args := append(guardDiffArgs(operation), "--no-renames", "--ignore-submodules=none", "--name-only", "-z", "--")
	raw, err := gitContext(ctx, target, args...)
	if err != nil {
		return nil, err
	}
	seen := map[string]bool{}
	for _, record := range bytes.Split(raw, []byte{0}) {
		if len(record) == 0 {
			continue
		}
		if !reviewPath(string(record)) || len(seen) >= 10000 {
			return nil, errors.New("Git guard changed-path set is unsafe or exceeds its bound")
		}
		seen[string(record)] = true
	}
	paths := []string{}
	for path := range seen {
		paths = append(paths, path)
	}
	sort.Strings(paths)
	return paths, nil
}

// CaptureGuardSubject reads immutable objects and the final index/HEAD twice.
// A worktree edit cannot substitute for staged bytes. The operation never
// stages, commits, pushes, invokes a diff driver, or writes governance state.
func CaptureGuardSubject(ctx context.Context, project, requested, operation string) (GuardSubject, error) {
	ctx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	value, err := captureGitSubject(ctx, project, requested, operation)
	if err != nil {
		return GuardSubject{}, err
	}
	consumed, err := readGuardBlobs(ctx, &value)
	if err != nil {
		return GuardSubject{}, err
	}
	if err := scanGuardDiff(ctx, &value, consumed); err != nil {
		return GuardSubject{}, err
	}
	if err := ConfirmGitSubject(ctx, project, requested, value); err != nil {
		return GuardSubject{}, err
	}
	return value, nil
}

// CapturePlanningGitSubject captures staged content for advisory planning,
// without running the commit guard's patch and whitespace checks.
func CapturePlanningGitSubject(ctx context.Context, project, requested, operation string) (GuardSubject, error) {
	ctx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	value, err := captureGitSubject(ctx, project, requested, operation)
	if err != nil {
		return GuardSubject{}, err
	}
	if _, err := readGuardBlobs(ctx, &value); err != nil {
		return GuardSubject{}, err
	}
	return value, nil
}

func captureGitSubject(ctx context.Context, project, requested, operation string) (GuardSubject, error) {
	if operation != "commit" && operation != "push" {
		return GuardSubject{}, errors.New("Git guard operation must be commit or push")
	}
	if selected := guardIndexContext(ctx); selected != nil {
		if operation != "commit" {
			return GuardSubject{}, errors.New("explicit Git index selection only supports commit")
		}
		if err := selected.Validate(ctx); err != nil {
			return GuardSubject{}, err
		}
	}
	var target, common string
	var parents []string
	var err error
	kind := "index"
	if operation == "commit" {
		project, target, common, parents, err = guardIndexRepository(ctx, project, requested)
	} else {
		kind = "head"
		project, target, common, err = guardRoots(ctx, project, requested)
	}
	if err != nil {
		return GuardSubject{}, err
	}
	if selected := guardIndexContext(ctx); selected != nil && (selected.project != project || selected.target != target || selected.common != common) {
		return GuardSubject{}, errGuardIndex
	}
	var review ReviewSubject
	var inventory map[string]GuardObject
	if operation == "commit" {
		inventory, err = readGuardObjects(ctx, target, kind)
		if err == nil {
			review, err = guardReview(target, kind, inventory, parents)
		}
	} else {
		review, inventory, err = guardInventory(ctx, target, kind)
	}
	if err != nil {
		return GuardSubject{}, err
	}
	paths, err := guardChangedPaths(ctx, target, operation)
	if err != nil {
		return GuardSubject{}, err
	}
	value := GuardSubject{Root: target, Format: GuardFormat, ProjectSHA256: reviewHash([]byte(project)), TargetSHA256: reviewHash([]byte(target)), CommonSHA256: reviewHash([]byte(common)), Operation: operation, Review: review, Paths: paths, Objects: make(map[string]GuardObject, len(paths)), AddedSecretPaths: []string{}}
	value.Inventory = inventory
	value.PreviousObjects = map[string]GuardObject{}
	if operation == "commit" && len(review.Parents) > 0 {
		previous, err := readGuardTree(ctx, target, review.Parents[0]+"^{commit}")
		if err != nil {
			return GuardSubject{}, err
		}
		for _, path := range paths {
			if object, ok := previous[path]; ok {
				value.PreviousObjects[path] = object
			}
		}
	}
	for _, path := range paths {
		object, exists := inventory[path]
		if !exists {
			object = GuardObject{Kind: "missing"}
		}
		value.Objects[path] = object
	}
	return value, ctx.Err()
}

func scanGuardDiff(ctx context.Context, value *GuardSubject, consumed int) error {
	// A clean cohort can be decided from the same patch Git would emit per
	// path. Hits and oversized output use individual pathspecs for attribution
	// and accounting. Leave merge pushes and nested gitlink patches separate.
	args := append(guardDiffArgs(value.Operation), "--no-renames", "--ignore-submodules=none", "--text", "--unified=0", "--no-color", "--no-ext-diff", "--no-textconv", "--src-prefix=a/", "--dst-prefix=b/", "--")
	count := func(diff []byte) error {
		consumed += len(diff)
		if consumed > maxGuardBytes {
			return errors.New("Git guard diff bytes exceed their aggregate bound")
		}
		return nil
	}
	scan := func(paths []string) error {
		if len(paths) > 1 {
			diff, err := gitContext(ctx, value.Root, append(args, paths...)...)
			if err == nil && !guardDiffHasCredential(diff) {
				return count(diff)
			}
			if err != nil && !errors.Is(err, errGitOutputLimit) {
				return err
			}
		}
		for _, path := range paths {
			diff, err := gitContext(ctx, value.Root, append(args, path)...)
			if err != nil {
				return err
			}
			if err := count(diff); err != nil {
				return err
			}
			if guardDiffHasCredential(diff) {
				value.AddedSecretPaths = append(value.AddedSecretPaths, path)
			}
		}
		return nil
	}
	whole, err := wholeGuardPatch(ctx, *value, false, args)
	if err != nil {
		return err
	}
	if whole != nil && !guardDiffHasCredential(whole) {
		if err := count(whole); err != nil {
			return err
		}
	} else if err := forGuardPatchGroup(*value, false, scan); err != nil {
		return err
	}
	value.WhitespaceClean = true
	if value.Operation == "commit" {
		// --check has a separate status channel. A Git failure is unclean.
		_, err := gitContext(ctx, value.Root, "diff", "--cached", "--check", "--no-ext-diff", "--no-textconv", "--")
		value.WhitespaceClean = err == nil
	}
	return ctx.Err()
}

// A complete patch avoids passing thousands of pathspecs to Git. Use it
// only when all changes belong to one ordinary commit cohort. The caller
// falls back to explicit paths for attribution or larger output.
func wholeGuardPatch(ctx context.Context, value GuardSubject, includeDeleted bool, args []string) ([]byte, error) {
	if value.Operation != "commit" || len(value.Paths) <= guardPatchGroupLimit {
		return nil, nil
	}
	for _, path := range value.Paths {
		if (!includeDeleted && value.Objects[path].Kind == "missing") || guardPatchRequiresScope(value, path) {
			return nil, nil
		}
	}
	patch, err := gitContext(ctx, value.Root, args...)
	if errors.Is(err, errGitOutputLimit) && ctx.Err() == nil {
		return nil, nil
	}
	return patch, err
}

func guardPatchRequiresScope(value GuardSubject, path string) bool {
	if value.Objects[path].Kind == "submodule" || value.PreviousObjects[path].Kind == "submodule" {
		return true
	}
	prefix := path + "/"
	next, _ := slices.BinarySearch(value.Paths, prefix)
	return next < len(value.Paths) && strings.HasPrefix(value.Paths[next], prefix)
}

func forGuardPatchGroup(value GuardSubject, includeDeleted bool, scan func([]string) error) error {
	var cohort []string
	argvBytes := 0
	for _, path := range value.Paths {
		if value.Objects[path].Kind == "missing" && !includeDeleted {
			continue
		}
		single := value.Operation != "commit" || guardPatchRequiresScope(value, path)
		quotedBytes := 2*len(path) + 3
		if single || len(cohort) == guardPatchGroupLimit || argvBytes+quotedBytes > 8192 {
			if err := scan(cohort); err != nil {
				return err
			}
			cohort, argvBytes = cohort[:0], 0
		}
		if single {
			if err := scan([]string{path}); err != nil {
				return err
			}
			continue
		}
		cohort = append(cohort, path)
		argvBytes += quotedBytes
	}
	return scan(cohort)
}

func guardDiffHasCredential(diff []byte) bool {
	inHunk := false
	for line := range bytes.SplitSeq(diff, []byte{'\n'}) {
		if bytes.HasPrefix(line, []byte("diff --git ")) {
			inHunk = false
		}
		if bytes.HasPrefix(line, []byte("@@ ")) {
			inHunk = true
		}
		if inHunk && len(line) > 0 && line[0] == '+' && textpolicy.ContainsHighConfidenceCredential(string(line[1:])) {
			return true
		}
	}
	return false
}

// ConfirmGitSubject rechecks the exact index or HEAD, its path set and its
// repository binding after the caller finishes using the captured subject.
func ConfirmGitSubject(ctx context.Context, project, requested string, value GuardSubject) error {
	finalObjects, err := readGuardObjects(ctx, value.Root, value.Review.Kind)
	if err != nil || !maps.Equal(finalObjects, value.Inventory) {
		return errors.New("Git guard subject changed while being inspected")
	}
	finalPaths, err := guardChangedPaths(ctx, value.Root, value.Operation)
	if err != nil || !slices.Equal(value.Paths, finalPaths) {
		return errors.New("Git guard changed-path set changed while being inspected")
	}
	var finalProject, finalTarget, finalCommon string
	var parents []string
	if value.Review.Kind == "index" {
		finalProject, finalTarget, finalCommon, parents, err = guardIndexRepository(ctx, project, requested)
	} else {
		parents, err = reviewParentsContext(ctx, value.Root, value.Review.Kind)
		if err == nil {
			finalProject, finalTarget, finalCommon, err = guardRoots(ctx, project, requested)
		}
	}
	if err != nil || value.Root != finalTarget || value.ProjectSHA256 != reviewHash([]byte(finalProject)) || value.CommonSHA256 != reviewHash([]byte(finalCommon)) {
		return errors.New("Git guard repository boundary changed during inspection")
	}
	if !slices.Equal(parents, value.Review.Parents) {
		return errors.New("Git guard subject changed while being inspected")
	}
	if selected := guardIndexContext(ctx); selected != nil {
		if err := selected.Validate(ctx); err != nil {
			return err
		}
	}
	return ctx.Err()
}

// ConfirmPlanningGitSubject also rechecks blob availability, which the
// Git index and path listings alone cannot detect.
func ConfirmPlanningGitSubject(ctx context.Context, project, requested string, value GuardSubject) error {
	if err := confirmGuardBlobAvailability(ctx, value); err != nil {
		return err
	}
	return ConfirmGitSubject(ctx, project, requested, value)
}

// ConfirmGuardContent verifies the previously checked objects at a later
// boundary, including the comparison against the previous Git tree.
func ConfirmGuardContent(ctx context.Context, project, requested string, value GuardSubject) error {
	current := value
	current.Objects = maps.Clone(value.Objects)
	consumed, err := readGuardBlobs(ctx, &current)
	if err != nil {
		return err
	}
	if !maps.Equal(current.Objects, value.Objects) {
		return errors.New("Git guard object bytes changed while being inspected")
	}
	if value.Operation == "commit" && len(value.Review.Parents) != 0 {
		previous, err := readGuardObjects(ctx, value.Root, "head")
		if err != nil {
			return err
		}
		for _, path := range value.Paths {
			if previous[path] != value.PreviousObjects[path] {
				return errors.New("Git guard previous objects changed while being inspected")
			}
		}
	}
	// A name-only diff can succeed after a compared blob disappears. Read
	// the same patches as the initial guard to verify both sides still exist.
	current.AddedSecretPaths = nil
	if err := scanGuardDiff(ctx, &current, consumed); err != nil {
		return err
	}
	if current.WhitespaceClean != value.WhitespaceClean || !slices.Equal(current.AddedSecretPaths, value.AddedSecretPaths) {
		return errors.New("Git guard patch findings changed while being inspected")
	}
	return ConfirmGitSubject(ctx, project, requested, value)
}

func guardBlobPaths(subject GuardSubject) ([]string, map[string][]string, error) {
	paths := map[string][]string{}
	var ids []string
	for _, path := range subject.Paths {
		object := subject.Objects[path]
		if object.Kind != "file" && object.Kind != "symlink" {
			continue
		}
		if !objectID.MatchString(object.OID) {
			return nil, nil, errors.New("invalid staged blob identity")
		}
		if _, exists := paths[object.OID]; !exists {
			ids = append(ids, object.OID)
		}
		paths[object.OID] = append(paths[object.OID], path)
	}
	sort.Strings(ids)
	return ids, paths, nil
}

func confirmGuardBlobAvailability(ctx context.Context, subject GuardSubject) error {
	ids, paths, err := guardBlobPaths(subject)
	if err != nil || len(ids) == 0 {
		return errors.Join(err, ctx.Err())
	}
	report, err := gitInputContext(ctx, subject.Root, []byte(strings.Join(ids, "\n")+"\n"), "cat-file", "--batch-check")
	if err != nil {
		return err
	}
	consumed := 0
	for _, oid := range ids {
		header, rest, ok := bytes.Cut(report, []byte{'\n'})
		if !ok {
			return errors.New("truncated staged object inventory")
		}
		size, err := guardBlobSize(header, oid, (maxGuardBytes-consumed)/len(paths[oid]))
		if err != nil {
			return err
		}
		consumed += size * len(paths[oid])
		report = rest
	}
	if len(report) != 0 {
		return errors.New("unexpected bytes after staged object inventory")
	}
	return ctx.Err()
}

func readGuardBlobs(parent context.Context, subject *GuardSubject) (int, error) {
	ids, paths, err := guardBlobPaths(*subject)
	if err != nil || len(ids) == 0 {
		return 0, errors.Join(err, parent.Err())
	}
	return readGitBlobStream(parent, subject.Root, ids, maxGuardBytes, func(oid string) int {
		return len(paths[oid])
	}, func(oid string, raw []byte) {
		setGuardBlobDigest(subject, paths[oid], raw)
	})
}

// The visitor must consume bytes synchronously. The read buffer is reused.
func readGitBlobStream(parent context.Context, root string, ids []string, limit int, weight func(string) int, visit func(string, []byte)) (int, error) {
	if len(ids) == 0 {
		return 0, parent.Err()
	}
	ctx, cancel := context.WithTimeout(parent, 30*time.Second)
	defer cancel()
	args := []string{"cat-file", "--batch"}
	command := gitInventoryCommand(ctx, root, inventoryEnv(), args)
	finishIndex, err := prepareGuardIndexCommand(ctx, root, command, args)
	if err != nil {
		return 0, err
	}
	command.Stdin = strings.NewReader(strings.Join(ids, "\n") + "\n")
	output, err := command.StdoutPipe()
	if err != nil {
		return 0, errors.Join(errors.New("staged object stream is unavailable"), finishIndex())
	}
	if err := command.Start(); err != nil {
		_ = output.Close()
		return 0, errors.Join(errors.New("staged object reader could not start"), finishIndex())
	}
	reader := bufio.NewReaderSize(output, 128)
	consumed, readErr := consumeGitBlobs(reader, ids, limit, weight, visit)
	if readErr != nil {
		cancel()
		_ = output.Close()
	}
	waitErr := command.Wait()
	if fenceErr := finishIndex(); fenceErr != nil {
		return 0, fenceErr
	}
	if readErr != nil {
		return 0, readErr
	}
	if waitErr != nil {
		return 0, errors.New("staged object reader failed")
	}
	return consumed, ctx.Err()
}

func consumeGitBlobs(reader *bufio.Reader, ids []string, limit int, weight func(string) int, visit func(string, []byte)) (int, error) {
	consumed := 0
	var raw []byte
	for _, oid := range ids {
		header, err := reader.ReadSlice('\n')
		if err != nil {
			return 0, errors.New("invalid staged blob header")
		}
		copies := weight(oid)
		if copies <= 0 {
			return 0, errors.New("invalid staged blob accounting")
		}
		size, err := guardBlobSize(header[:len(header)-1], oid, (limit-consumed)/copies)
		if err != nil {
			return 0, err
		}
		if cap(raw) < size {
			raw = make([]byte, size)
		}
		raw = raw[:size]
		if _, err := io.ReadFull(reader, raw); err != nil {
			return 0, errors.New("truncated staged blob content")
		}
		if next, err := reader.ReadByte(); err != nil || next != '\n' {
			return 0, errors.New("invalid staged blob delimiter")
		}
		visit(oid, raw)
		consumed += size * copies
	}
	if _, err := reader.ReadByte(); err != io.EOF {
		return 0, errors.New("unexpected bytes after staged blobs")
	}
	return consumed, nil
}

func guardBlobSize(header []byte, oid string, remaining int) (int, error) {
	if len(header) > 127 {
		return 0, errors.New("invalid staged blob header")
	}
	fields := strings.Split(string(header), " ")
	if len(fields) != 3 || fields[0] != oid || fields[1] != "blob" {
		return 0, errors.New("staged blob is unavailable")
	}
	size, err := strconv.Atoi(fields[2])
	if err != nil || size < 0 || size > maxGuardGitOutput || size > remaining {
		return 0, errors.New("staged blob exceeds its size bound")
	}
	return size, nil
}

func setGuardBlobDigest(subject *GuardSubject, paths []string, raw []byte) {
	digest := contentHash(raw)
	for _, path := range paths {
		object := subject.Objects[path]
		object.SHA256 = digest
		subject.Objects[path] = object
	}
}

// MatchGuardContent compares selected final Git objects to verified source
// bytes. Callers must independently validate claim freshness/authority first.
// It cannot transform a declaration into an observed verification receipt.
// Submodule content needs T24 child-source evidence and is never guessed from
// a Gitlink alone. Absence must be present in both snapshots, not inferred.
func MatchGuardContent(subject GuardSubject, verified ContentSnapshot, selected []string) ([]string, error) {
	if err := verified.Validate(); err != nil {
		return nil, err
	}
	kind := map[string]string{"commit": "index", "push": "head"}[subject.Operation]
	if subject.Format != GuardFormat || subject.TargetSHA256 != verified.ProjectSHA256 || subject.Review.Validate() != nil || subject.Review.ProjectSHA256 != subject.TargetSHA256 || !reviewDigest.MatchString(subject.ProjectSHA256) || !reviewDigest.MatchString(subject.CommonSHA256) || kind == "" || subject.Review.Kind != kind || subject.Paths == nil || subject.Objects == nil || len(subject.Objects) != len(subject.Paths) || len(subject.Paths) > 10000 {
		return nil, errors.New("Git guard subject does not match the verified source root or shape")
	}
	known := map[string]bool{}
	for _, path := range subject.Paths {
		if !contentPath(path) || known[path] {
			return nil, errors.New("Git guard paths are unsafe or duplicated")
		}
		known[path] = true
	}
	if selected == nil {
		selected = subject.Paths
	}
	mismatches := []string{}
	seen := map[string]bool{}
	for _, path := range selected {
		if !known[path] || seen[path] {
			return nil, errors.New("selected Git subject path is absent or duplicated")
		}
		seen[path] = true
		actual, ok := subject.Objects[path]
		expected, covered := verified.Entries[path]
		match := ok && covered && actual.Kind == expected.Kind
		switch actual.Kind {
		case "missing":
			match = match && actual.Mode == "" && actual.OID == "" && actual.SHA256 == "" && subject.Review.Entries[path] == ""
		case "file", "symlink":
			match = match && objectID.MatchString(actual.OID) && actual.SHA256 == expected.SHA256 && reviewDigest.MatchString(actual.SHA256) && subject.Review.Entries[path] == reviewHash([]byte(actual.Mode+" "+actual.OID+"\t"+path+"\x00"))
			if actual.Kind == "symlink" {
				match = match && actual.Mode == "120000"
			} else {
				mode := "100644"
				if expected.Mode&0o100 != 0 {
					mode = "100755"
				}
				match = match && actual.Mode == mode
			}
		default:
			match = false
		}
		if !match {
			mismatches = append(mismatches, path)
		}
	}
	sort.Strings(mismatches)
	return mismatches, nil
}
