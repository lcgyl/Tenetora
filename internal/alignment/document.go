package alignment

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"html"
	"io/fs"
	"strings"

	"github.com/lcgyl/tenetora/internal/safeio"
	"github.com/lcgyl/tenetora/internal/strictjson"
)

func markdownData(text string) string {
	return strings.NewReplacer("\\", "\\\\", "`", "\\`", "*", "\\*", "_", "\\_", "[", "\\[", "]", "\\]", "#", "\\#").Replace(html.EscapeString(text))
}

func renderDocument(handoff Handoff, digest, language string) []byte {
	zh := language == "zh"
	word := func(en, cn string) string {
		if zh {
			return cn
		}
		return en
	}
	var text strings.Builder
	fmt.Fprintf(&text, "# %s\n\n", word("Decision Alignment Handoff", "决策对齐交接"))
	frozen := handoff.Frozen
	fmt.Fprintf(&text, "- %s: `%s`\n- %s: `%s`\n- %s: `%s`\n- %s: `%s`\n- %s: `%s`\n- %s: `%s`\n\n## %s\n\n%s\n", word("Alignment ID", "对齐 ID"), frozen.ID, word("Status", "状态"), handoff.Status, word("Risk level", "风险等级"), frozen.RiskLevel, word("Handoff hash", "交接哈希"), digest, word("Confirmation assurance", "确认保证级别"), handoff.Confirmation.Assurance, word("Confirmation event", "确认事件"), handoff.Confirmation.EventID, word("Goal", "目标"), markdownData(frozen.Goal))
	en := []string{"Scope", "Non-Goals", "Decisions", "Constraints", "Assumptions", "Accepted Risks", "Approval Boundaries", "Acceptance Criteria", "Verification", "Open Questions"}
	cn := []string{"范围", "非目标", "决策", "约束", "假设", "已接受风险", "审批边界", "验收标准", "验证", "开放问题"}
	for i, field := range fieldNames {
		fmt.Fprintf(&text, "\n## %s\n\n", word(en[i], cn[i]))
		values := append([]string{}, frozen.Fields[field]...)
		if field == "accepted_risks" && handoff.Confirmation.AcceptedRisk != "" {
			values = append(values, handoff.Confirmation.AcceptedRisk)
		}
		if len(values) == 0 {
			fmt.Fprintf(&text, "- %s\n", word("None", "无"))
		}
		for _, value := range values {
			fmt.Fprintf(&text, "- %s\n", markdownData(value))
		}
	}
	fmt.Fprintf(&text, "\n## %s\n\n%s\n", word("Authorization Boundary", "授权边界"), word("This records decision alignment only. It does not authorize implementation, commit, push, tag, deployment, release or completion. A recorded user assertion is not a cryptographic identity proof.", "此交接仅记录决策对齐，不授权实现、提交、推送、打 tag、部署、发布或完成声明；记录的用户断言不是密码学身份凭证。"))
	return []byte(text.String())
}

func HandoffMarkdown(ctx context.Context, store *safeio.Store, id, owner, language string) ([]byte, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if language != "en" && language != "zh" {
		return nil, errors.New("unsupported handoff language")
	}
	session, err := readContext(ctx, store, id)
	if err != nil {
		return nil, err
	}
	if session.Identity.OwnerID != owner {
		return nil, errors.New("handoff owner mismatch")
	}
	handoff, err := readHandoff(store, session)
	if err != nil {
		return nil, err
	}
	return renderDocument(handoff, session.HandoffSHA256, language), nil
}

// WriteDocument publishes only a derived, explicitly requested document. It
// never changes the immutable handoff/current pointer or replaces user edits.
func WriteDocument(ctx context.Context, store *safeio.Store, id, owner, language string) (string, error) {
	if language != "en" && language != "zh" {
		return "", errors.New("unsupported handoff document language")
	}
	if _, err := path(id); err != nil {
		return "", err
	}
	if _, err := store.EntryKind(Directory); err != nil {
		return "", err
	}
	release, err := store.Lock(ctx, lockPath)
	if err != nil {
		return "", err
	}
	defer release()
	if err := recoverPublications(ctx, store); err != nil {
		return "", err
	}
	session, err := readContext(ctx, store, id)
	if err != nil {
		return "", err
	}
	if session.Identity.OwnerID != owner {
		return "", errors.New("handoff document owner mismatch")
	}
	handoff, err := readHandoff(store, session)
	if err != nil {
		return "", err
	}
	path := ".tenetora/docs/plans/" + handoff.Confirmation.AuthorizedAt.UTC().Format("2006-01-02") + "-go-alignment-" + rawDigest([]byte(id))[:10] + "-" + language + ".md"
	content := renderDocument(handoff, session.HandoffSHA256, language)
	if len(content) > 8*strictjson.MaxBytes {
		return "", errors.New("derived handoff document exceeds bound")
	}
	if _, err := store.RecoverFixed(ctx, path); err != nil {
		return "", err
	}
	if existing, err := store.ReadFile(path, 8*strictjson.MaxBytes); err == nil {
		if !bytes.Equal(existing, content) {
			return "", errors.New("existing handoff document differs; user changes preserved")
		}
		return path, nil
	} else if !errors.Is(err, fs.ErrNotExist) {
		return "", err
	}
	if err := ctx.Err(); err != nil {
		return "", err
	}
	if err := store.PublishNewContext(ctx, path, content); err != nil {
		if publicationCommitted(err) {
			return path, err
		}
		return "", err
	}
	return path, nil
}
