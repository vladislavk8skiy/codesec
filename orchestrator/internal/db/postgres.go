// Package db — слой доступа к PostgreSQL на database/sql и lib/pq, без ORM:
// запросов немного, SQL пишется явно.
package db

import (
	"database/sql"
	"embed"
	"fmt"
	"sort"

	_ "github.com/lib/pq"
)

//go:embed migrations/*.sql
var migrationsFS embed.FS

// Open открывает пул соединений с PostgreSQL по DSN вида
// "postgres://user:pass@host:5432/dbname?sslmode=disable".
func Open(dsn string) (*sql.DB, error) {
	conn, err := sql.Open("postgres", dsn)
	if err != nil {
		return nil, fmt.Errorf("не удалось открыть соединение с PostgreSQL: %w", err)
	}
	conn.SetMaxOpenConns(20)
	conn.SetMaxIdleConns(5)
	if err := conn.Ping(); err != nil {
		return nil, fmt.Errorf("PostgreSQL недоступен: %w", err)
	}
	return conn, nil
}

// Migrate применяет все SQL-миграции из migrations/ в лексикографическом
// порядке имён файлов. Миграции идемпотентны (IF [NOT] EXISTS) и
// выполняются при каждом старте.
func Migrate(conn *sql.DB) error {
	entries, err := migrationsFS.ReadDir("migrations")
	if err != nil {
		return fmt.Errorf("не удалось прочитать директорию миграций: %w", err)
	}

	names := make([]string, 0, len(entries))
	for _, e := range entries {
		if !e.IsDir() {
			names = append(names, e.Name())
		}
	}
	sort.Strings(names)

	for _, name := range names {
		content, err := migrationsFS.ReadFile("migrations/" + name)
		if err != nil {
			return fmt.Errorf("не удалось прочитать миграцию %s: %w", name, err)
		}
		if _, err := conn.Exec(string(content)); err != nil {
			return fmt.Errorf("ошибка применения миграции %s: %w", name, err)
		}
	}
	return nil
}
