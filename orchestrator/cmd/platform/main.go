// Command platform runs one independently persisted service of the monitoring system.
package main

import (
	"context"
	"encoding/json"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"syscall"
	"time"

	"codesec-monitor/internal/analysis"
	"codesec-monitor/internal/api"
	"codesec-monitor/internal/artifacts"
	"codesec-monitor/internal/db"
	"codesec-monitor/internal/events"
	"codesec-monitor/internal/expert"
	"codesec-monitor/internal/gitlab"
	"codesec-monitor/internal/messaging"
	"codesec-monitor/internal/modelregistry"
	"codesec-monitor/internal/platform"
	"codesec-monitor/internal/ui"
)

func main() {
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	if err := run(ctx); err != nil {
		log.Fatal(err)
	}
}
func run(ctx context.Context) error {
	role := platform.Env("SERVICE_ROLE", "expert")
	if role == "init" {
		objects, err := artifacts.New(platform.Env("S3_ENDPOINT", "http://s3:8333"), os.Getenv("S3_ACCESS_KEY"), os.Getenv("S3_SECRET_KEY"))
		if err != nil {
			return err
		}
		bus := messaging.New(strings.Split(platform.Env("KAFKA_BROKERS", "kafka:9092"), ","))
		defer bus.Close()
		for attempt := 0; attempt < 90; attempt++ {
			c, cancel := context.WithTimeout(ctx, 10*time.Second)
			err = bus.Init(c)
			if err == nil {
				err = objects.Ensure(c, "analyzer-results", "business-reports", "ml-models")
			}
			cancel()
			if err == nil {
				log.Println("Kafka topics and S3 buckets ready")
				return nil
			}
			log.Printf("initialization: %v", err)
			select {
			case <-ctx.Done():
				return ctx.Err()
			case <-time.After(2 * time.Second):
			}
		}
		return fmt.Errorf("infrastructure initialization failed: %w", err)
	}
	r, err := platform.Open(ctx, role)
	if err != nil {
		return err
	}
	defer r.Close()
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", r.Health)
	switch {
	case role == "coordinator":
		if _, err = r.DB.ExecContext(ctx, analysis.Schema); err != nil {
			return err
		}
		r.Start(ctx, []string{events.ScanRequested, events.AnalyzerCompleted}, analysis.Coordinator(r))
		go analysis.Recover(ctx, r)
		mux.HandleFunc("GET /runs/{id}", func(w http.ResponseWriter, q *http.Request) {
			var request json.RawMessage
			var state string
			if err := r.DB.QueryRowContext(q.Context(), `SELECT request,state FROM analysis_runs WHERE id=$1`, q.PathValue("id")).Scan(&request, &state); err != nil {
				platform.JSON(w, 404, map[string]string{"error": "run not found"})
				return
			}
			platform.JSON(w, 200, map[string]any{"request": request, "state": state})
		})
	case strings.HasPrefix(role, "analyzer-"):
		name := strings.TrimPrefix(role, "analyzer-")
		if name != "clang" && name != "semgrep" && name != "gitleaks" {
			return fmt.Errorf("invalid analyzer role")
		}
		r.Start(ctx, []string{events.AnalyzerRequested + "." + name}, analysis.Worker(r, name))
	case role == "expert":
		if err = db.Migrate(r.DB); err != nil {
			return err
		}
		if _, err = r.DB.ExecContext(ctx, expert.Schema); err != nil {
			return err
		}
		repo := db.NewExpertRepository(r.DB)
		service := &expert.Service{R: r, Repo: repo}
		server := api.NewServer(service, repo, nil)
		server.SetHealthHandler(r.Health)
		web, err := ui.New(repo, service)
		if err != nil {
			return err
		}
		web.Register(server.Mux())
		service.Reports(server.Mux())
		r.Start(ctx, []string{events.ScanStarted, events.AnalysisCompleted, events.ScoreCompleted}, service.Handle)
		return platform.Serve(ctx, server.Mux())
	case role == "model-registry":
		if os.Getenv("REGISTRY_READ_TOKEN") == "" || os.Getenv("REGISTRY_WRITE_TOKEN") == "" {
			return fmt.Errorf("registry read and write credentials required")
		}
		if _, err = r.DB.ExecContext(ctx, modelregistry.Schema); err != nil {
			return err
		}
		service := &modelregistry.Registry{R: r}
		service.Register(mux)
		r.Start(ctx, []string{events.LabelChanged}, service.Handle)
	case role == "integration":
		if _, err = r.DB.ExecContext(ctx, gitlab.Schema); err != nil {
			return err
		}
		service := &gitlab.Service{R: r}
		service.Register(mux)
		r.Start(ctx, []string{events.ScanStarted, events.AnalysisCompleted, events.ScoreCompleted}, service.Handle)
	default:
		return fmt.Errorf("unknown SERVICE_ROLE %q", role)
	}
	return platform.Serve(ctx, mux)
}
