// Package config собирает конфигурацию сервиса из переменных окружения.
package config

import (
	"os"
	"strings"
	"time"
)

// Config — конфигурация оркестратора.
type Config struct {
	HTTPAddr           string
	PostgresDSN        string
	MLServiceAddr      string
	MLServiceTimeout   time.Duration
	WorkspaceDir       string // директория для клонирования репозиториев на анализ
	SemgrepRulesConfig string // путь к правилам Semgrep (по умолчанию — локальный набор, см. rules/semgrep)
	// Scanners — включённые адаптеры через запятую: clang (Clang Static
	// Analyzer, C), semgrep, gitleaks.
	Scanners []string
	// ClangCheckers — проверки Clang Static Analyzer сверх включённых по
	// умолчанию: переполнения и анализ помеченных данных — те же, что при
	// подготовке обучающего набора (code/experiments/juliet/build_dataset.sh).
	ClangCheckers string
}

// Load читает конфигурацию из окружения; значения по умолчанию — для
// локального запуска (см. docker-compose.yml).
func Load() Config {
	return Config{
		HTTPAddr:           getEnv("HTTP_ADDR", ":8080"),
		PostgresDSN:        getEnv("POSTGRES_DSN", "postgres://codesec:codesec@localhost:5432/codesec?sslmode=disable"),
		MLServiceAddr:      getEnv("ML_SERVICE_ADDR", "localhost:50051"),
		MLServiceTimeout:   getEnvDuration("ML_SERVICE_TIMEOUT", 15*time.Second),
		WorkspaceDir:       getEnv("WORKSPACE_DIR", "/tmp/codesec-workspace"),
		SemgrepRulesConfig: getEnv("SEMGREP_RULES_CONFIG", "rules/semgrep/custom-rules.yaml"),
		Scanners:           splitList(getEnv("SCANNERS", "clang,semgrep,gitleaks")),
		ClangCheckers: getEnv("CLANG_CHECKERS",
			"alpha.security.taint.TaintPropagation,alpha.security.ArrayBoundV2,alpha.unix.cstring.OutOfBounds"),
	}
}

func getEnv(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}

func getEnvDuration(key string, def time.Duration) time.Duration {
	if v := os.Getenv(key); v != "" {
		if d, err := time.ParseDuration(v); err == nil {
			return d
		}
	}
	return def
}

func splitList(v string) []string {
	var out []string
	for _, p := range strings.Split(v, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}
