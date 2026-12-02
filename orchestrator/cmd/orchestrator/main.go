// Command orchestrator — ядро модуля: HTTP API, запуск анализаторов,
// PostgreSQL, обращение к ML-сервису разметки по gRPC.
package main

import (
	"codesec-monitor/internal/httpguard"
	"fmt"
	"log"
	"net/http"

	"codesec-monitor/internal/api"
	"codesec-monitor/internal/config"
	"codesec-monitor/internal/db"
	"codesec-monitor/internal/mlclient"
	"codesec-monitor/internal/orchestrator"
	"codesec-monitor/internal/scanners"
	"codesec-monitor/internal/triage"
	"codesec-monitor/internal/ui"
)

func main() {
	cfg := config.Load()

	conn, err := db.Open(cfg.PostgresDSN)
	if err != nil {
		log.Fatalf("PostgreSQL: %v", err)
	}
	defer conn.Close()

	if err := db.Migrate(conn); err != nil {
		log.Fatalf("миграции БД: %v", err)
	}
	log.Println("миграции БД применены")

	repo := db.NewRepository(conn)

	mlClient, err := mlclient.Dial(cfg.MLServiceAddr, cfg.MLServiceTimeout)
	if err != nil {
		log.Fatalf("подключение к ML-сервису: %v", err)
	}
	defer mlClient.Close()

	registry, err := buildRegistry(cfg)
	if err != nil {
		log.Fatalf("адаптеры анализаторов: %v", err)
	}

	orch := orchestrator.New(registry, triage.New(mlClient), repo, cfg.WorkspaceDir)

	server := api.NewServer(orch, repo, mlClient)
	webUI, err := ui.New(repo, orch)
	if err != nil {
		log.Fatalf("интерфейс: %v", err)
	}
	webUI.Register(server.Mux())

	log.Printf("orchestrator слушает %s (интерфейс: /ui/, ML-сервис: %s, БД: подключена)", cfg.HTTPAddr, cfg.MLServiceAddr)
	if err := http.ListenAndServe(cfg.HTTPAddr, httpguard.SameOrigin(server)); err != nil {
		log.Fatalf("HTTP-сервер: %v", err)
	}
}

// buildRegistry собирает реестр адаптеров из списка SCANNERS.
func buildRegistry(cfg config.Config) (*scanners.Registry, error) {
	var list []scanners.Scanner
	for _, name := range cfg.Scanners {
		switch name {
		case "semgrep":
			list = append(list, scanners.NewSemgrepScanner(cfg.SemgrepRulesConfig))
		case "gitleaks":
			list = append(list, scanners.NewGitleaksScanner())
		case "clang":
			list = append(list, scanners.NewClangScanner(cfg.ClangCheckers))
		default:
			return nil, fmt.Errorf("неизвестный адаптер %q", name)
		}
	}
	if len(list) == 0 {
		return nil, fmt.Errorf("не включён ни один адаптер (SCANNERS)")
	}
	log.Printf("включённые адаптеры: %v", cfg.Scanners)
	return scanners.NewRegistry(list...), nil
}
