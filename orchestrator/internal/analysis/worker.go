package analysis

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"sort"
	"time"

	"codesec-monitor/internal/domain"
	"codesec-monitor/internal/durable"
	"codesec-monitor/internal/events"
	"codesec-monitor/internal/platform"
	"codesec-monitor/internal/scanners"
	"codesec-monitor/internal/source"
	"github.com/google/uuid"
)

func Worker(r *platform.Runtime, name string) func(context.Context, events.Event) error {
	return func(ctx context.Context, event events.Event) error {
		var job events.AnalyzerJob
		if err := platform.Decode(event.Data, &job); err != nil {
			return durable.Reject(err)
		}
		if job.Analyzer != name || event.Type != events.AnalyzerRequested+"."+name || event.CorrelationID != job.Scan.ScanID {
			return durable.Reject(fmt.Errorf("wrong analyzer route"))
		}
		if _, err := uuid.Parse(job.Scan.ScanID); err != nil {
			return durable.Reject(err)
		}
		if _, err := uuid.Parse(job.TaskID); err != nil {
			return durable.Reject(err)
		}
		if !source.ValidCommit(job.Scan.CommitSHA) || job.Scan.RequestedAt.IsZero() {
			return durable.Reject(fmt.Errorf("job requires exact commit and request timestamp"))
		}
		outID := uuid.NewSHA1(uuid.NameSpaceOID, []byte(events.AnalyzerCompleted+":"+job.Scan.ScanID+":"+job.TaskID)).String()
		var published bool
		if err := r.DB.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM event_outbox WHERE id=$1)`, outID).Scan(&published); err != nil {
			return err
		}
		if published {
			return nil
		}
		result := events.AnalyzerResult{Job: job, Status: "COMPLETED"}
		jobCtx, cancel := context.WithTimeout(ctx, taskTimeout())
		defer cancel()
		dir, cleanup, err := source.Checkout(jobCtx, job.Scan.RepoURL, job.Scan.CommitSHA, platform.Env("WORKSPACE_DIR", "/tmp/codesec-workspace"))
		if err != nil {
			result.Status = "FAILED"
			result.Error = err.Error()
		} else {
			defer cleanup()
			report, err := scanners.ExecuteReport(jobCtx, name, job.Scan.ScanID, dir, platform.Env("SEMGREP_RULES_CONFIG", "rules/semgrep/custom-rules.yaml"), os.Getenv("CLANG_CHECKERS"))
			if err != nil {
				result.Status = "FAILED"
				result.Error = err.Error()
			} else {
				result.Coverage = report.Coverage
				result.Error = report.Error
				if report.Coverage.Failed > 0 || report.Error != "" {
					result.Status = "PARTIAL"
					if report.Coverage.Known && report.Coverage.Succeeded == 0 && report.Coverage.Attempted > 0 {
						result.Status = "FAILED"
					}
				}
				ref, err := r.Objects.Put(ctx, "analyzer-results", job.Scan.ScanID+"/"+name+"/sarif", "analyzer-sarif", "application/sarif+json", report.SARIF)
				if err != nil {
					return err
				}
				result.Reports = []events.Artifact{ref}
				for i := range report.Findings {
					finding := &report.Findings[i]
					if finding.Fingerprint == "" {
						return durable.Reject(fmt.Errorf("canonical finding has no fingerprint"))
					}
					finding.ID = uuid.NewSHA1(uuid.NameSpaceOID, []byte(job.Scan.ScanID+":"+name+":"+finding.Fingerprint)).String()
					finding.ScanID = job.Scan.ScanID
					finding.CreatedAt = job.Scan.RequestedAt
					finding.Label = domain.LabelNone
					finding.LabelSource = domain.LabelSourceNone
					finding.LabelComment = ""
					finding.MLScored = false
					finding.MLSuggestion = domain.LabelNone
					finding.ModelVersion = ""
					finding.MLPTrue = 0
					// Tool names are canonicalized to the configured analyzer identity.
					finding.Analyzer = name
				}
				if report.Findings == nil {
					report.Findings = []domain.Finding{}
				}
				sort.Slice(report.Findings, func(i, j int) bool { return report.Findings[i].ID < report.Findings[j].ID })
				data, err := json.Marshal(report.Findings)
				if err != nil {
					return err
				}
				result.Findings, err = r.Objects.Put(ctx, "analyzer-results", job.Scan.ScanID+"/"+name+"/normalized", "normalized-findings", "application/json", data)
				if err != nil {
					return err
				}
			}
		}
		if ctx.Err() != nil {
			return ctx.Err()
		}
		result.FinishedAt = time.Now().UTC()
		out, err := events.New(events.AnalyzerCompleted, r.Role, job.Scan.ScanID, job.TaskID, result)
		if err != nil {
			return err
		}
		return durable.Enqueue(ctx, r.DB, out)
	}
}
