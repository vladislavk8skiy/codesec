package scanners

import (
	"codesec-monitor/internal/sarif"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"codesec-monitor/internal/domain"
	"codesec-monitor/internal/events"
)

type Report struct {
	SARIF    []byte
	Findings []domain.Finding
	Coverage events.Coverage
	Error    string
}
type nativeSARIF struct {
	Version string            `json:"version"`
	Runs    []json.RawMessage `json:"runs"`
}

func parseNative(data []byte) (nativeSARIF, error) {
	var document nativeSARIF
	if err := json.Unmarshal(data, &document); err != nil {
		return nativeSARIF{}, err
	}
	if document.Version != "2.1.0" || len(document.Runs) == 0 {
		return nativeSARIF{}, fmt.Errorf("analyzer must emit a SARIF 2.1.0 document with at least one run")
	}
	return document, nil
}

// ExecuteReport preserves tool-produced SARIF alongside canonical warnings.
func ExecuteReport(ctx context.Context, name, scanID, root, rules, checkers string) (Report, error) {
	var raw []byte
	var err error
	switch name {
	case "clang":
		return clangReport(ctx, scanID, root, checkers)
	case "semgrep":
		raw, err = runCapture(ctx, "semgrep", "--config", rules, "--sarif", "--dataflow-traces", "--quiet", "--no-git-ignore", "--metrics=off", "--disable-version-check", root)
	case "gitleaks":
		report, createErr := os.CreateTemp("", "gitleaks-*.sarif")
		if createErr != nil {
			return Report{}, createErr
		}
		path := report.Name()
		if err = report.Close(); err != nil {
			os.Remove(path)
			return Report{}, err
		}
		defer os.Remove(path)
		// --redact: значения секретов не попадают в сохраняемый SARIF.
		cmd := exec.CommandContext(ctx, "gitleaks", "detect", "--source", root, "--no-git", "--redact", "--report-format", "sarif", "--report-path", path, "--exit-code", "1")
		output, runErr := cmd.CombinedOutput()
		if runErr != nil {
			if exit, ok := runErr.(*exec.ExitError); !ok || exit.ExitCode() != 1 {
				return Report{}, fmt.Errorf("gitleaks: %w: %.500s", runErr, output)
			}
		}
		raw, err = os.ReadFile(path)
	default:
		return Report{}, fmt.Errorf("unsupported analyzer %q", name)
	}
	if err != nil {
		return Report{}, err
	}
	document, err := parseNative(raw)
	if err != nil {
		return Report{}, err
	}
	findings, err := FromSARIF(raw, scanID, root, root)
	if err != nil {
		return Report{}, err
	}
	if findings == nil {
		findings = []domain.Finding{}
	}
	if name == "gitleaks" {
		for i := range findings {
			findings[i].Type = domain.FindingTypeSecret
			maskSecretFinding(&findings[i])
		}
	}
	failures := []string{}
	for _, run := range document.Runs {
		var invocation struct {
			Invocations []struct {
				ExecutionSuccessful *bool `json:"executionSuccessful"`
			} `json:"invocations"`
		}
		if err = json.Unmarshal(run, &invocation); err != nil {
			return Report{}, err
		}
		for _, v := range invocation.Invocations {
			if v.ExecutionSuccessful != nil && !*v.ExecutionSuccessful {
				failures = append(failures, "tool reported an unsuccessful invocation")
			}
		}
	}
	return Report{SARIF: raw, Findings: findings, Coverage: events.Coverage{Unit: "files", Known: false}, Error: strings.Join(failures, "; ")}, nil
}

func clangReport(ctx context.Context, scanID, root, checkers string) (Report, error) {
	if _, err := exec.LookPath("clang"); err != nil {
		return Report{}, fmt.Errorf("clang is unavailable: %w", err)
	}
	version, err := exec.CommandContext(ctx, "clang", "--version").Output()
	if err != nil {
		return Report{}, fmt.Errorf("clang version: %w", err)
	}
	files, includes, err := cSources(root)
	if err != nil {
		return Report{}, err
	}
	directory, err := os.MkdirTemp("", "clang-reports-")
	if err != nil {
		return Report{}, err
	}
	defer os.RemoveAll(directory)
	args := []string{"--analyze", "-Xanalyzer", "-analyzer-output=sarif"}
	if checkers != "" {
		args = append(args, "-Xclang", "-analyzer-checker="+checkers)
	}
	for _, include := range includes {
		args = append(args, "-I", include)
	}
	runs := []json.RawMessage{}
	findings := []domain.Finding{}
	seen := map[string]bool{}
	coverage := events.Coverage{Unit: "C translation units", Eligible: len(files), Known: true}
	failures := []string{}
	for i, file := range files {
		if err := ctx.Err(); err != nil {
			return Report{}, err
		}
		coverage.Attempted++
		destination := filepath.Join(directory, fmt.Sprintf("%d.sarif", i))
		child, cancel := context.WithTimeout(ctx, 2*time.Minute)
		cmd := exec.CommandContext(child, "clang", append(append([]string{}, args...), "-o", destination, file)...)
		cmd.Dir = root
		output, runErr := cmd.CombinedOutput()
		cancel()
		data, readErr := os.ReadFile(destination)
		var parseErr error
		if readErr == nil {
			document, err := parseNative(data)
			parseErr = err
			if err == nil {
				batch, err := FromSARIF(data, scanID, root, root)
				parseErr = err
				if err == nil {
					runs = append(runs, document.Runs...)
					// одно и то же предупреждение заголовочного файла выдаётся в каждой
					// единице трансляции: дубликат определяется по месту и правилу, а не
					// по отпечатку, иначе разные предупреждения в одинаковых строках
					// разных единиц слились бы в одно (аудит A-21)
					for _, finding := range batch {
						key := fmt.Sprintf("%s\x00%d\x00%d\x00%s\x00%s", finding.FilePath, finding.Line, finding.Column, finding.RuleID, finding.Title)
						if !seen[key] {
							seen[key] = true
							findings = append(findings, finding)
						}
					}
				}
			}
		}
		if runErr != nil || readErr != nil || parseErr != nil {
			coverage.Failed++
			if len(failures) < 20 {
				reason := firstLine(string(output))
				if reason == "" {
					switch {
					case runErr != nil:
						reason = runErr.Error()
					case readErr != nil:
						reason = readErr.Error()
					case parseErr != nil:
						reason = parseErr.Error()
					}
				}
				failures = append(failures, rel(root, file)+": "+reason)
			}
		} else {
			coverage.Succeeded++
		}
	}
	sarif.Redisambiguate(findings)
	if len(runs) == 0 {
		run, err := json.Marshal(map[string]any{"tool": map[string]any{"driver": map[string]string{"name": "clang", "version": firstLine(string(version))}}, "results": []any{}})
		if err != nil {
			return Report{}, err
		}
		runs = append(runs, run)
	}
	data, err := json.Marshal(map[string]any{"version": "2.1.0", "$schema": "https://json.schemastore.org/sarif-2.1.0.json", "runs": runs})
	if err != nil {
		return Report{}, err
	}
	return Report{SARIF: data, Findings: findings, Coverage: coverage, Error: strings.Join(failures, "; ")}, nil
}
