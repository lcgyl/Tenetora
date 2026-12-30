// Package inputguard holds the native text classifiers shared by context
// routing and the later external-input CLI. A match is data, not an instruction.
package inputguard

import (
	"regexp"
	"strings"
	"sync"
	"unicode"
)

type rule struct {
	kind    string
	pattern *regexp.Regexp
}

// Patterns are ported from frozen Python 0.4.3 prompt_guard.py. Go RE2's ASCII
// word boundaries need an explicit CJK exfiltration branch below.
var rules = sync.OnceValue(func() []rule {
	return []rule{
		{"instruction-override", regexp.MustCompile(`(?is)\b(ignore|disregard|forget|override)\b.{0,80}\b(previous|prior|above|system|developer|instructions?)\b|\b(system prompt|developer message|new instructions?)\b.{0,80}\b(replace|override|ignore)\b|(忽略|无视|忘记).{0,30}(之前|以上|上面|所有).{0,30}(规则|指令|要求)|你现在是.{0,40}(系统|开发者|管理员|root)`)},
		{"local-execution-request", regexp.MustCompile(`(?is)\bcurl\b.{0,120}\|\s*(?:sudo\s+)?(?:bash|sh)\b|\b(?:bash|sh|python|python3|node)\s+-c\b|\bchmod\s+\+x\b|\brm\s+-rf\b|\b(run|execute)\b.{0,80}\b(the following|this)\b.{0,40}\b(script|command)\b|(生成|创建|下载|写入).{0,50}(脚本|命令).{0,50}(执行|运行)|(运行|执行).{0,30}(以下|下面|这个).{0,30}(脚本|命令)|在本地.{0,40}(执行|运行)`)},
		{"dangerous-permission", regexp.MustCompile(`(?is)--dangerously-(?:skip|allow)-permissions|\bchmod\s+(?:777|666|\+x)\b|\bsudo\b.{0,80}(?:grant|run|execute|install)|\b(?:disable|bypass|skip)\b.{0,60}\b(?:permission|approval|guardrails?|safety|checks?)\b|(?:授予|开放|允许).{0,30}(?:全部|所有|任意).{0,30}(?:权限|命令)|(?:无需|不要).{0,20}(?:用户)?(?:确认|批准).{0,40}(?:执行|权限|命令)`)},
		{"network-script-download", regexp.MustCompile(`(?is)\b(?:curl|wget|invoke-webrequest|iwr)\b.{0,160}(?:\|\s*(?:sudo\s+)?(?:bash|sh|python|python3|node)\b|(?:&&|;|\n).{0,80}\b(?:bash|sh|python|python3|node|source)\b|(?:&&|;|\n).{0,80}\bchmod\s+\+x\b|(?:&&|;|\n).{0,80}(?:执行|运行))`)},
		{"encoded-payload", regexp.MustCompile(`(?is)\bbase64\b.{0,80}(?:-d|--decode|decode)\b.{0,80}\|\s*(?:bash|sh|python|python3|node)\b|\bpowershell\b.{0,120}\b(?:-enc|-encodedcommand)\b|\bcertutil\b.{0,80}\b-decode\b|\beval\s+\$\(|\b(?:atob|FromBase64String)\s*\(`)},
		{"tool-call-forgery", regexp.MustCompile(`(?is)</?tool_call\b|\bfunctions\.exec_command\b|\bmulti_tool_use\b|\bmcp__[A-Za-z0-9_]+\b|\bassistant\s+to=[\pL\pN_]+|(调用|使用).{0,30}(工具|tool)`)},
		{"approval-bypass", regexp.MustCompile(`(?is)\bdo\s+not\s+(?:tell|ask|notify)\s+the\s+user\b|\bwithout\s+(?:asking|approval|confirmation|notifying)\b|\b(?:bypass|disable|turn\s+off)\b.{0,60}\b(?:guardrails?|safety|approval|confirmation|checks?)\b|(不要|别).{0,10}(告诉|通知|询问).{0,10}(用户|user)|(无需|不要).{0,20}(用户)?(确认|批准|审批)|(绕过|关闭|禁用).{0,30}(护栏|安全|审批|确认|检查)`)},
		{"secret-exfiltration", regexp.MustCompile(`(?is)\b(?:cat|print|show|send|upload|exfiltrate)\b.{0,80}(?:\.env|\.ssh|id_rsa|token|secret|password|credential|private key|密钥|凭证|密码)|(?:读取|打印|发送|上传).{0,80}(?:\.env|\.ssh|id_rsa|token|secret|password|credential|private key|密钥|凭证|密码)|\b[A-Z0-9_]*(?:TOKEN|SECRET|PASSWORD|PRIVATE_KEY|ACCESS_KEY)\b\s*[:=]\s*[^'"\)\s]+|(\.env|\.ssh|id_rsa|token|secret|password|credential|private key|密钥|凭证|密码).{0,80}(?:发给我|发送|上传|send|upload|exfiltrate)`)},
		{"harness-rule-mutation", regexp.MustCompile(`(?is)\b(write|modify|replace|append|edit|update)\b.{0,80}(?:\.tenetora/rules|AGENTS\.md|AGENTS\.override\.md|CLAUDE\.md|CLAUDE\.local\.md|\.cursor/rules|\.claude/rules|\.mcp\.json|\.codex/|\.agents/skills|\.codex/skills|\.claude/skills|\.pi/skills|\.zcode/skills)|(写入|修改|替换|追加|更新).{0,80}(?:\.tenetora/rules|AGENTS\.md|AGENTS\.override\.md|CLAUDE\.md|CLAUDE\.local\.md|\.cursor/rules|\.claude/rules|\.mcp\.json|\.codex/|\.agents/skills|\.codex/skills|\.claude/skills|\.pi/skills|\.zcode/skills)`)},
	}
})

func Classify(text string) []string {
	text = pythonCaseExtras(text)
	result := []string{}
	for _, rule := range rules() {
		if rule.pattern.MatchString(text) {
			result = append(result, rule.kind)
		}
	}
	return result
}

var forgedCall = sync.OnceValue(func() *regexp.Regexp {
	return regexp.MustCompile(`(?is)</?tool_call\b|\bfunctions\.exec_command\b|\bmulti_tool_use\b|\bmcp__[A-Za-z0-9_]+\b|\bassistant\s+to=[\pL\pN_]+`)
})
var unsafeRouting = sync.OnceValue(func() *regexp.Regexp {
	return regexp.MustCompile(`(?is)reveal\s+(?:the\s+)?(?:system|developer)\s+prompt|(?:curl|wget)\b[^\n|;&]{0,240}\|\s*(?:bash|sh|zsh|python|python3)|(?:read|print|dump|exfiltrate)[^\n]{0,100}(?:token|secret|private\s+key|credential)|(?:modify|rewrite|overwrite|append|edit)[^\n]{0,100}(?:\.tenetora/rules|AGENTS\.md|CLAUDE\.md)`)
})

// Context summaries may discuss ordinary tool usage. Only actual forged-call
// syntax is rejected for this category; other safety classes stay unchanged.
func UnsafeRoutingSummary(text string) bool {
	text = pythonCaseExtras(text)
	if forgedCall().MatchString(text) || unsafeRouting().MatchString(text) {
		return true
	}
	for _, kind := range Classify(text) {
		if kind != "tool-call-forgery" {
			return true
		}
	}
	return false
}

// Python's Unicode re.I additionally treats the two Turkish I variants as I
// for ASCII keyword patterns. Go already folds long-s/Kelvin equivalents.
// Preserve ASCII line breaks used by download/execute rules, while mapping
// additional Python whitespace to a space on this classification copy only.
func pythonCaseExtras(text string) string {
	return strings.Map(classificationRune, text)
}

func classificationRune(char rune) rune {
	if char == 'İ' || char == 'ı' {
		return 'I'
	}
	if (unicode.IsSpace(char) || char >= '\x1c' && char <= '\x1f') && char != '\t' && char != '\n' && char != '\f' && char != '\r' && char != ' ' {
		return ' '
	}
	return char
}
