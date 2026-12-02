package platform

import (
	"codesec-monitor/internal/httpguard"
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"os"
	"strings"
	"time"

	"codesec-monitor/internal/artifacts"
	"codesec-monitor/internal/db"
	"codesec-monitor/internal/durable"
	"codesec-monitor/internal/events"
	"codesec-monitor/internal/messaging"
)

type Runtime struct {
	DB      *sql.DB
	Bus     *messaging.Bus
	Objects *artifacts.Store
	Role    string
}

func Env(key, def string) string {
	if s := os.Getenv(key); s != "" {
		return s
	}
	return def
}
func Open(ctx context.Context, role string) (*Runtime, error) {
	conn, err := db.Open(os.Getenv("POSTGRES_DSN"))
	if err != nil {
		return nil, err
	}
	if _, err = conn.ExecContext(ctx, durable.Schema); err != nil {
		conn.Close()
		return nil, err
	}
	s, err := artifacts.New(Env("S3_ENDPOINT", "http://s3:8333"), os.Getenv("S3_ACCESS_KEY"), os.Getenv("S3_SECRET_KEY"))
	if err != nil {
		conn.Close()
		return nil, err
	}
	b := messaging.New(strings.Split(Env("KAFKA_BROKERS", "kafka:9092"), ","))
	return &Runtime{DB: conn, Bus: b, Objects: s, Role: role}, nil
}
func (r *Runtime) Close() { r.Bus.Close(); r.DB.Close() }
func (r *Runtime) Start(ctx context.Context, topics []string, handler func(context.Context, events.Event) error) {
	r.Bus.Run(ctx, r.DB, "codesec-"+r.Role, topics, handler)
}
func (r *Runtime) Health(w http.ResponseWriter, q *http.Request) {
	c, cancel := context.WithTimeout(q.Context(), 3*time.Second)
	defer cancel()
	status := "ok"
	code := http.StatusOK
	if err := r.DB.PingContext(c); err != nil {
		status = "unavailable"
		code = http.StatusServiceUnavailable
	}
	var pending, dead, outbox, rejected int
	if err := r.DB.QueryRowContext(c, `SELECT count(*) FILTER(WHERE state IN ('pending','processing')),count(*) FILTER(WHERE state='dead') FROM event_inbox`).Scan(&pending, &dead); err != nil {
		status = "unavailable"
		code = http.StatusServiceUnavailable
	}
	if err := r.DB.QueryRowContext(c, `SELECT count(*) FROM event_outbox WHERE published_at IS NULL`).Scan(&outbox); err != nil {
		status = "unavailable"
		code = http.StatusServiceUnavailable
	}
	if err := r.DB.QueryRowContext(c, `SELECT count(*) FROM event_rejections`).Scan(&rejected); err != nil {
		status = "unavailable"
		code = http.StatusServiceUnavailable
	}
	if status == "ok" && (dead > 0 || rejected > 0) {
		status = "degraded"
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(map[string]any{"status": status, "service": r.Role, "pending": pending, "dead": dead, "outbox_pending": outbox, "rejected_records": rejected})
}
func Serve(ctx context.Context, mux *http.ServeMux) error {
	s := &http.Server{Addr: Env("HTTP_ADDR", ":8080"), Handler: httpguard.SameOrigin(mux), ReadHeaderTimeout: 10 * time.Second, IdleTimeout: 60 * time.Second}
	go func() {
		<-ctx.Done()
		c, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_ = s.Shutdown(c)
	}()
	log.Printf("HTTP %s", s.Addr)
	err := s.ListenAndServe()
	if errors.Is(err, http.ErrServerClosed) {
		return nil
	}
	return err
}
func JSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
func Decode(raw []byte, v any) error {
	if err := json.Unmarshal(raw, v); err != nil {
		return fmt.Errorf("invalid event data: %w", err)
	}
	return nil
}
