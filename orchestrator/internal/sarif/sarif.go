// Package sarif разбирает результаты статических анализаторов в формате
// SARIF 2.1.0 (OASIS) и приводит их к общей модели domain.Finding.
//
// Это общий путь приёма результатов: любой анализатор, умеющий выдавать
// SARIF (semgrep, Clang Static Analyzer, CodeQL, gosec, Svace и др.),
// подключается без отдельного парсера (ГОСТ Р 71207-2024, п. 8.11 —
// открытый документированный формат результатов).
package sarif

import (
	"encoding/json"
	"fmt"
	"net/url"
	"path"
	"path/filepath"
	"regexp"
	"strings"
)

// Log — корневой объект SARIF (подмножество полей, нужное модулю).
type Log struct {
	Version string `json:"version"`
	Runs    []Run  `json:"runs"`
}

type Run struct {
	Tool               Tool                        `json:"tool"`
	Results            []Result                    `json:"results"`
	OriginalURIBaseIDs map[string]ArtifactLocation `json:"originalUriBaseIds"`
}

type Tool struct {
	Driver Driver `json:"driver"`
}

type Driver struct {
	Name            string `json:"name"`
	Version         string `json:"version"`
	SemanticVersion string `json:"semanticVersion"`
	Rules           []Rule `json:"rules"`
}

type Rule struct {
	ID                   string `json:"id"`
	DefaultConfiguration *struct {
		Level string `json:"level"`
	} `json:"defaultConfiguration"`
	Name             string         `json:"name"`
	ShortDescription *Message       `json:"shortDescription"`
	Properties       map[string]any `json:"properties"`
}

type Result struct {
	RuleID              string            `json:"ruleId"`
	RuleIndex           *int              `json:"ruleIndex"`
	Level               string            `json:"level"`
	Message             Message           `json:"message"`
	Locations           []Location        `json:"locations"`
	CodeFlows           []CodeFlow        `json:"codeFlows"`
	PartialFingerprints map[string]string `json:"partialFingerprints"`
	Properties          map[string]any    `json:"properties"`
}

type Message struct {
	Text     string `json:"text"`
	Markdown string `json:"markdown"`
}

type Location struct {
	PhysicalLocation *PhysicalLocation `json:"physicalLocation"`
	Message          *Message          `json:"message"`
}

type PhysicalLocation struct {
	ArtifactLocation ArtifactLocation `json:"artifactLocation"`
	Region           *Region          `json:"region"`
}

type ArtifactLocation struct {
	URI       string `json:"uri"`
	URIBaseID string `json:"uriBaseId"`
}

type Region struct {
	StartLine   int      `json:"startLine"`
	StartColumn int      `json:"startColumn"`
	EndLine     int      `json:"endLine"`
	EndColumn   int      `json:"endColumn"`
	Snippet     *Snippet `json:"snippet"`
}

type Snippet struct {
	Text string `json:"text"`
}

type CodeFlow struct {
	ThreadFlows []ThreadFlow `json:"threadFlows"`
}

type ThreadFlow struct {
	Locations []ThreadFlowLocation `json:"locations"`
}

type ThreadFlowLocation struct {
	Location Location `json:"location"`
}

// Parse разбирает SARIF-документ.
func Parse(data []byte) (*Log, error) {
	var l Log
	if err := json.Unmarshal(data, &l); err != nil {
		return nil, fmt.Errorf("разбор SARIF: %w", err)
	}
	if len(l.Runs) == 0 {
		return nil, fmt.Errorf("разбор SARIF: нет ни одного run")
	}
	return &l, nil
}

// rule возвращает описание правила для результата (по ruleIndex или ruleId).
func (r *Run) rule(res *Result) *Rule {
	rules := r.Tool.Driver.Rules
	if res.RuleIndex != nil && *res.RuleIndex >= 0 && *res.RuleIndex < len(rules) {
		return &rules[*res.RuleIndex]
	}
	for i := range rules {
		if rules[i].ID == res.RuleID {
			return &rules[i]
		}
	}
	return nil
}

// Level — уровень результата; если у результата он не задан, берётся
// defaultConfiguration.level правила (так делает, например, semgrep).
func (r *Run) Level(res *Result) string {
	if res.Level != "" {
		return res.Level
	}
	if rl := r.rule(res); rl != nil && rl.DefaultConfiguration != nil {
		return rl.DefaultConfiguration.Level
	}
	return ""
}

var cweRe = regexp.MustCompile(`(?i)cwe[-/_ ]?0*([0-9]+)`)

// CWE ищет идентификатор CWE в свойствах результата и правила
// (tags и поле cwe). Разные анализаторы кладут его по-разному:
// semgrep — "CWE-78: ...", CodeQL — "external/cwe/cwe-078".
// Возвращает строку вида "CWE-78" или пустую строку.
func (r *Run) CWE(res *Result) string {
	var props []map[string]any
	props = append(props, res.Properties)
	if rl := r.rule(res); rl != nil {
		props = append(props, rl.Properties)
	}
	for _, p := range props {
		for _, key := range []string{"cwe", "tags"} {
			for _, s := range stringsOf(p[key]) {
				if m := cweRe.FindStringSubmatch(s); m != nil {
					return "CWE-" + m[1]
				}
			}
		}
	}
	return ""
}

func stringsOf(v any) []string {
	switch t := v.(type) {
	case string:
		return []string{t}
	case []any:
		out := make([]string, 0, len(t))
		for _, x := range t {
			if s, ok := x.(string); ok {
				out = append(out, s)
			}
		}
		return out
	}
	return nil
}

// RelPath приводит URI артефакта к пути относительно корня репозитория:
// снимает схему file://, декодирует %XX и отрезает префикс root.
func RelPath(uri, root string) string {
	p := uri
	if strings.HasPrefix(p, "file:") {
		if u, err := url.Parse(p); err == nil {
			p = u.Path
		} else {
			p = strings.TrimPrefix(p, "file://")
		}
	} else if dec, err := url.PathUnescape(p); err == nil {
		p = dec
	}
	if root != "" {
		root = strings.TrimSuffix(filepath.ToSlash(root), "/") + "/"
		p = strings.TrimPrefix(p, root)
	}
	p = strings.TrimPrefix(p, "./")
	return path.Clean(p)
}
