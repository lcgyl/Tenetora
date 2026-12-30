package hook

import (
	"bytes"
	"context"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"unicode/utf8"

	"github.com/lcgyl/tenetora/internal/safeio"
)

const precommitMessageLimit = 128 * 1024

// Message source errors contain only fixed codes. They must never expose a
// message, command, selected path, or underlying filesystem/Git diagnostic.
type precommitMessageError struct{ Code string }

func (e *precommitMessageError) Error() string { return e.Code }

func precommitMessageFailure(ctx context.Context, code string) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	return &precommitMessageError{Code: code}
}

// precommitMessage retains the selected file and parent until the caller's
// final check/output boundary. Close must run on every successful load path,
// including later preparation/output failures. Text is nil for no source and
// non-nil for an explicitly empty inline/file/HEAD message.
type precommitMessage struct {
	Text      *string
	original  string
	locator   string
	resolved  string
	parent    *safeio.Store
	file      *os.File
	fileInfo  fs.FileInfo
	protected []string
	readHead  func(context.Context) ([]byte, error)
	closed    bool
}

func loadPrecommitMessage(ctx context.Context, invocation GitInvocation, protected []string, readHead func(context.Context) ([]byte, error)) (*precommitMessage, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	m := &precommitMessage{}
	if invocation.Operation != "commit" {
		return m, nil
	}
	if invocation.MessageProvided {
		if len(invocation.Message) > precommitMessageLimit || !utf8.ValidString(invocation.Message) {
			return nil, precommitMessageFailure(ctx, "commit-message-invalid-text")
		}
		m.setText([]byte(invocation.Message))
		return m, nil
	}
	if invocation.MessageFile != "" {
		if !filepath.IsAbs(invocation.MessageFile) || len(protected) > 8192 {
			return nil, precommitMessageFailure(ctx, "commit-message-source-unavailable")
		}
		resolved, err := filepath.EvalSymlinks(invocation.MessageFile)
		if err != nil || !filepath.IsAbs(resolved) {
			return nil, precommitMessageFailure(ctx, "commit-message-source-unavailable")
		}
		m.locator, m.resolved, m.protected = invocation.MessageFile, resolved, slices.Clone(protected)
		if err := m.checkProtected(ctx, nil); err != nil {
			return nil, err
		}
		m.parent, err = safeio.Open(filepath.Dir(resolved))
		if err != nil {
			return nil, precommitMessageFailure(ctx, "commit-message-source-unavailable")
		}
		m.file, err = m.parent.OpenReadFile(filepath.Base(resolved), precommitMessageLimit)
		if err != nil {
			m.Close()
			return nil, precommitMessageFailure(ctx, "commit-message-source-unavailable")
		}
		// This is eager metadata from the retained actual file descriptor;
		// pathname Stat is not used as the selected source identity proof.
		m.fileInfo, err = m.file.Stat()
		if err != nil || !m.fileInfo.Mode().IsRegular() {
			m.Close()
			return nil, precommitMessageFailure(ctx, "commit-message-source-unavailable")
		}
		if err := m.checkProtected(ctx, m.fileInfo); err != nil {
			m.Close()
			return nil, err
		}
		raw, err := m.readFile(ctx)
		if err != nil {
			m.Close()
			return nil, err
		}
		m.setText(raw)
		return m, nil
	}
	if invocation.NoEdit {
		if readHead == nil {
			return nil, precommitMessageFailure(ctx, "commit-message-source-unavailable")
		}
		raw, err := readHead(ctx)
		if err != nil {
			return nil, precommitMessageFailure(ctx, "commit-message-source-unavailable")
		}
		if len(raw) > precommitMessageLimit || !utf8.Valid(raw) {
			return nil, precommitMessageFailure(ctx, "commit-message-invalid-text")
		}
		m.readHead = readHead
		m.setText(raw)
	}
	return m, ctx.Err()
}

func (m *precommitMessage) setText(raw []byte) {
	value := string(raw)
	m.original, m.Text = value, &value
}

// checkProtected inspects only locators and file metadata. The selected file
// may be opened for eager metadata before the hard-link check, but no bytes
// are read until all protected aliases and physical identities are excluded.
func (m *precommitMessage) checkProtected(ctx context.Context, selected fs.FileInfo) error {
	for _, path := range m.protected {
		if err := ctx.Err(); err != nil {
			return err
		}
		if !filepath.IsAbs(path) {
			return precommitMessageFailure(ctx, "commit-message-source-unavailable")
		}
		if filepath.Clean(path) == m.resolved || filepath.Clean(path) == filepath.Clean(m.locator) {
			return precommitMessageFailure(ctx, "commit-message-protected-source")
		}
		resolved, err := filepath.EvalSymlinks(path)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return precommitMessageFailure(ctx, "commit-message-source-unavailable")
		}
		if resolved == m.resolved {
			return precommitMessageFailure(ctx, "commit-message-protected-source")
		}
		info, err := os.Stat(path)
		if errors.Is(err, fs.ErrNotExist) {
			continue
		}
		if err != nil {
			return precommitMessageFailure(ctx, "commit-message-source-unavailable")
		}
		if selected != nil && os.SameFile(selected, info) {
			return precommitMessageFailure(ctx, "commit-message-protected-source")
		}
	}
	return ctx.Err()
}

func (m *precommitMessage) readFile(ctx context.Context) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	resolved, err := filepath.EvalSymlinks(m.locator)
	if err != nil || resolved != m.resolved {
		return nil, precommitMessageFailure(ctx, "commit-message-source-changed")
	}
	// Reopen the current parent only to compare it with the retained parent.
	// A renamed/replaced directory cannot silently select another message.
	current, err := os.OpenRoot(filepath.Dir(resolved))
	if err != nil {
		return nil, precommitMessageFailure(ctx, "commit-message-source-changed")
	}
	actual, actualErr := current.Stat(".")
	current.Close()
	held, heldErr := m.parent.RootInfo()
	if actualErr != nil || heldErr != nil || !os.SameFile(actual, held) {
		return nil, precommitMessageFailure(ctx, "commit-message-source-changed")
	}
	if err := m.checkProtected(ctx, m.fileInfo); err != nil {
		return nil, err
	}
	before, err := m.file.Stat()
	if err != nil || !os.SameFile(before, m.fileInfo) {
		return nil, precommitMessageFailure(ctx, "commit-message-source-changed")
	}
	raw, err := m.parent.ReadFileExpected(filepath.Base(resolved), precommitMessageLimit, m.fileInfo)
	if err != nil {
		return nil, precommitMessageFailure(ctx, "commit-message-source-changed")
	}
	after, err := m.file.Stat()
	if err != nil || !os.SameFile(before, after) || before.Size() != after.Size() || !before.ModTime().Equal(after.ModTime()) {
		return nil, precommitMessageFailure(ctx, "commit-message-source-changed")
	}
	if len(raw) > precommitMessageLimit || !utf8.Valid(raw) {
		return nil, precommitMessageFailure(ctx, "commit-message-invalid-text")
	}
	return raw, ctx.Err()
}

func (m *precommitMessage) Check(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if m == nil || m.closed {
		return precommitMessageFailure(ctx, "commit-message-source-closed")
	}
	if m.Text != nil && *m.Text != m.original {
		return precommitMessageFailure(ctx, "commit-message-source-changed")
	}
	var raw []byte
	var err error
	switch {
	case m.parent != nil:
		raw, err = m.readFile(ctx)
	case m.readHead != nil:
		raw, err = m.readHead(ctx)
		if err != nil {
			return precommitMessageFailure(ctx, "commit-message-source-unavailable")
		}
		if len(raw) > precommitMessageLimit || !utf8.Valid(raw) {
			return precommitMessageFailure(ctx, "commit-message-invalid-text")
		}
	default:
		return ctx.Err()
	}
	if err != nil {
		return err
	}
	if !bytes.Equal(raw, []byte(m.original)) {
		return precommitMessageFailure(ctx, "commit-message-source-changed")
	}
	return ctx.Err()
}

func (m *precommitMessage) Close() error {
	if m == nil || m.closed {
		return nil
	}
	m.closed = true
	var fileErr, parentErr error
	if m.file != nil {
		fileErr = m.file.Close()
	}
	if m.parent != nil {
		parentErr = m.parent.Close()
	}
	if fileErr != nil || parentErr != nil {
		return &precommitMessageError{Code: "commit-message-source-close-unavailable"}
	}
	return nil
}
