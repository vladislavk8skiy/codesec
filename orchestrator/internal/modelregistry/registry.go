// Package modelregistry owns model metadata and immutable S3 artifacts.
package modelregistry

import (
	"context"
	"crypto/subtle"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"regexp"
	"strconv"
	"strings"
	"time"

	"codesec-monitor/internal/events"
	"codesec-monitor/internal/platform"
)

const Schema = `CREATE TABLE IF NOT EXISTS registered_models(name TEXT PRIMARY KEY,created_at TIMESTAMPTZ NOT NULL DEFAULT now());
CREATE TABLE IF NOT EXISTS model_versions(model TEXT NOT NULL REFERENCES registered_models(name),version BIGINT NOT NULL,metadata JSONB NOT NULL,artifact JSONB NOT NULL,created_at TIMESTAMPTZ NOT NULL DEFAULT now(),PRIMARY KEY(model,version));
CREATE TABLE IF NOT EXISTS model_aliases(model TEXT NOT NULL,alias TEXT NOT NULL,version BIGINT NOT NULL,updated_at TIMESTAMPTZ NOT NULL DEFAULT now(),PRIMARY KEY(model,alias),FOREIGN KEY(model,version) REFERENCES model_versions(model,version));
CREATE TABLE IF NOT EXISTS model_audit(id BIGSERIAL PRIMARY KEY,model TEXT NOT NULL,action TEXT NOT NULL,details JSONB NOT NULL,created_at TIMESTAMPTZ NOT NULL DEFAULT now());
CREATE TABLE IF NOT EXISTS expert_feedback(finding_id UUID PRIMARY KEY,revision BIGINT NOT NULL,payload JSONB NOT NULL,changed_at TIMESTAMPTZ NOT NULL);`

type Version struct {
	Model     string          `json:"model"`
	Version   int64           `json:"version"`
	Metadata  json.RawMessage `json:"metadata"`
	Artifact  events.Artifact `json:"artifact"`
	CreatedAt time.Time       `json:"created_at"`
}
type Registry struct{ R *platform.Runtime }

var namePattern = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,100}$`)

func (g *Registry) Register(mux *http.ServeMux) {
	mux.HandleFunc("POST /models/{model}/versions", g.auth(true, g.publish))
	mux.HandleFunc("GET /models/{model}/versions", g.auth(false, g.list))
	mux.HandleFunc("GET /models/{model}/versions/{version}", g.auth(false, g.get))
	mux.HandleFunc("GET /models/{model}/versions/{version}/artifact", g.auth(false, g.download))
	mux.HandleFunc("GET /models/{model}/aliases/{alias}", g.auth(false, g.alias))
	mux.HandleFunc("PUT /models/{model}/aliases/{alias}", g.auth(true, g.activate))
	mux.HandleFunc("GET /feedback", g.auth(false, g.feedback))
}
func (g *Registry) auth(write bool, next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		token := ""
		if strings.HasPrefix(r.Header.Get("Authorization"), "Bearer ") {
			token = strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
		}
		read, admin := os.Getenv("REGISTRY_READ_TOKEN"), os.Getenv("REGISTRY_WRITE_TOKEN")
		valid := admin != "" && subtle.ConstantTimeCompare([]byte(token), []byte(admin)) == 1
		if !write {
			valid = valid || (read != "" && subtle.ConstantTimeCompare([]byte(token), []byte(read)) == 1)
		}
		if !valid {
			platform.JSON(w, 401, map[string]string{"error": "registry authentication required"})
			return
		}
		if name := r.PathValue("model"); name != "" && !namePattern.MatchString(name) {
			platform.JSON(w, 400, map[string]string{"error": "invalid model name"})
			return
		}
		next(w, r)
	}
}
func (g *Registry) publish(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, 512<<20)
	if err := r.ParseMultipartForm(8 << 20); err != nil {
		platform.JSON(w, 400, map[string]string{"error": err.Error()})
		return
	}
	defer r.MultipartForm.RemoveAll()
	metadata := json.RawMessage(r.FormValue("metadata"))
	var fields map[string]any
	if err := json.Unmarshal(metadata, &fields); err != nil {
		platform.JSON(w, 400, map[string]string{"error": "metadata JSON required"})
		return
	}
	for _, key := range []string{"dataset", "evaluation", "feature_schema", "training", "calibration"} {
		if fields[key] == nil {
			platform.JSON(w, 400, map[string]string{"error": "missing metadata: " + key})
			return
		}
	}
	f, _, err := r.FormFile("model")
	if err != nil {
		platform.JSON(w, 400, map[string]string{"error": "model artifact required"})
		return
	}
	defer f.Close()
	data, err := io.ReadAll(f)
	if err != nil {
		platform.JSON(w, 400, map[string]string{"error": err.Error()})
		return
	}
	model := r.PathValue("model")
	ref, err := g.R.Objects.Put(r.Context(), "ml-models", model+"/models", "model-bundle", "application/octet-stream", data)
	if err != nil {
		g.fail(w, err)
		return
	}
	tx, err := g.R.DB.BeginTx(r.Context(), nil)
	if err != nil {
		g.fail(w, err)
		return
	}
	defer tx.Rollback()
	if _, err = tx.ExecContext(r.Context(), `INSERT INTO registered_models(name) VALUES($1) ON CONFLICT DO NOTHING`, model); err != nil {
		g.fail(w, err)
		return
	}
	var lock string
	if err = tx.QueryRowContext(r.Context(), `SELECT name FROM registered_models WHERE name=$1 FOR UPDATE`, model).Scan(&lock); err != nil {
		g.fail(w, err)
		return
	}
	v := Version{Model: model, Metadata: metadata, Artifact: ref}
	raw, _ := json.Marshal(ref)
	err = tx.QueryRowContext(r.Context(), `INSERT INTO model_versions(model,version,metadata,artifact) SELECT $1,COALESCE(MAX(version),0)+1,$2,$3 FROM model_versions WHERE model=$1 RETURNING version,created_at`, model, string(metadata), string(raw)).Scan(&v.Version, &v.CreatedAt)
	if err == nil {
		_, err = tx.ExecContext(r.Context(), `INSERT INTO model_audit(model,action,details) VALUES($1,'published',$2)`, model, fmt.Sprintf(`{"version":%d}`, v.Version))
	}
	if err == nil {
		err = tx.Commit()
	}
	if err != nil {
		g.fail(w, err)
		return
	}
	platform.JSON(w, 201, v)
}
func (g *Registry) lookup(ctx context.Context, model, version, alias string) (Version, error) {
	query := `SELECT model,version,metadata,artifact,created_at FROM model_versions WHERE model=$1 AND version=$2`
	var selector any
	if alias != "" {
		query = `SELECT v.model,v.version,v.metadata,v.artifact,v.created_at FROM model_versions v JOIN model_aliases a ON a.model=v.model AND a.version=v.version WHERE a.model=$1 AND a.alias=$2`
		selector = alias
	} else {
		n, err := strconv.ParseInt(version, 10, 64)
		if err != nil {
			return Version{}, fmt.Errorf("invalid version")
		}
		selector = n
	}
	var v Version
	var raw []byte
	err := g.R.DB.QueryRowContext(ctx, query, model, selector).Scan(&v.Model, &v.Version, &v.Metadata, &raw, &v.CreatedAt)
	if err != nil {
		return Version{}, err
	}
	if err = json.Unmarshal(raw, &v.Artifact); err != nil {
		return Version{}, err
	}
	return v, nil
}
func (g *Registry) get(w http.ResponseWriter, r *http.Request) {
	v, err := g.lookup(r.Context(), r.PathValue("model"), r.PathValue("version"), "")
	if err != nil {
		g.fail(w, err)
		return
	}
	platform.JSON(w, 200, v)
}
func (g *Registry) alias(w http.ResponseWriter, r *http.Request) {
	v, err := g.lookup(r.Context(), r.PathValue("model"), "", r.PathValue("alias"))
	if err != nil {
		g.fail(w, err)
		return
	}
	platform.JSON(w, 200, v)
}
func (g *Registry) download(w http.ResponseWriter, r *http.Request) {
	v, err := g.lookup(r.Context(), r.PathValue("model"), r.PathValue("version"), "")
	if err != nil {
		g.fail(w, err)
		return
	}
	data, err := g.R.Objects.Get(r.Context(), v.Artifact)
	if err != nil {
		g.fail(w, err)
		return
	}
	w.Header().Set("Content-Type", v.Artifact.ContentType)
	w.Header().Set("X-Artifact-SHA256", v.Artifact.SHA256)
	w.Write(data)
}
func (g *Registry) list(w http.ResponseWriter, r *http.Request) {
	rows, err := g.R.DB.QueryContext(r.Context(), `SELECT version,created_at,metadata FROM model_versions WHERE model=$1 ORDER BY version DESC`, r.PathValue("model"))
	if err != nil {
		g.fail(w, err)
		return
	}
	defer rows.Close()
	list := []any{}
	for rows.Next() {
		var version int64
		var at time.Time
		var metadata json.RawMessage
		if err := rows.Scan(&version, &at, &metadata); err != nil {
			g.fail(w, err)
			return
		}
		list = append(list, map[string]any{"version": version, "created_at": at, "metadata": metadata})
	}
	if err := rows.Err(); err != nil {
		g.fail(w, err)
		return
	}
	platform.JSON(w, 200, list)
}
func (g *Registry) activate(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Version  int64 `json:"version"`
		IfAbsent bool  `json:"if_absent"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&body); err != nil || body.Version < 1 || !namePattern.MatchString(r.PathValue("alias")) {
		platform.JSON(w, 400, map[string]string{"error": "valid alias and version required"})
		return
	}
	v, err := g.lookup(r.Context(), r.PathValue("model"), strconv.FormatInt(body.Version, 10), "")
	if err != nil {
		g.fail(w, err)
		return
	}
	// Verify the artifact before making a version discoverable by inference.
	if _, err = g.R.Objects.Get(r.Context(), v.Artifact); err != nil {
		g.fail(w, err)
		return
	}
	tx, err := g.R.DB.BeginTx(r.Context(), nil)
	if err != nil {
		g.fail(w, err)
		return
	}
	defer tx.Rollback()
	if body.IfAbsent {
		res, insertErr := tx.ExecContext(r.Context(), `INSERT INTO model_aliases(model,alias,version) VALUES($1,$2,$3) ON CONFLICT(model,alias) DO NOTHING`, v.Model, r.PathValue("alias"), v.Version)
		err = insertErr
		if err == nil {
			n, _ := res.RowsAffected()
			if n == 0 {
				platform.JSON(w, http.StatusConflict, map[string]string{"error": "alias already exists"})
				return
			}
		}
	} else {
		_, err = tx.ExecContext(r.Context(), `INSERT INTO model_aliases(model,alias,version) VALUES($1,$2,$3) ON CONFLICT(model,alias) DO UPDATE SET version=EXCLUDED.version,updated_at=now()`, v.Model, r.PathValue("alias"), v.Version)
	}
	if err == nil {
		b, _ := json.Marshal(map[string]any{"alias": r.PathValue("alias"), "version": v.Version})
		_, err = tx.ExecContext(r.Context(), `INSERT INTO model_audit(model,action,details) VALUES($1,'alias.updated',$2)`, v.Model, string(b))
	}
	if err == nil {
		err = tx.Commit()
	}
	if err != nil {
		g.fail(w, err)
		return
	}
	platform.JSON(w, 200, v)
}
func (g *Registry) feedback(w http.ResponseWriter, r *http.Request) {
	// ?repo=<repo_url> — только решения одного репозитория (сервис оценки, глава 2, подраздел 2.5)
	query, args := `SELECT payload FROM expert_feedback ORDER BY changed_at,finding_id`, []any{}
	if repo := r.URL.Query().Get("repo"); repo != "" {
		query, args = `SELECT payload FROM expert_feedback WHERE payload->>'repo_url'=$1 ORDER BY changed_at,finding_id`, []any{repo}
	}
	rows, err := g.R.DB.QueryContext(r.Context(), query, args...)
	if err != nil {
		g.fail(w, err)
		return
	}
	defer rows.Close()
	var payloads = []json.RawMessage{}
	for rows.Next() {
		var raw json.RawMessage
		if err := rows.Scan(&raw); err != nil {
			g.fail(w, err)
			return
		}
		payloads = append(payloads, raw)
	}
	if err := rows.Err(); err != nil {
		g.fail(w, err)
		return
	}
	platform.JSON(w, 200, payloads)
}
func (g *Registry) Handle(ctx context.Context, e events.Event) error {
	var f events.Feedback
	if err := platform.Decode(e.Data, &f); err != nil {
		return err
	}
	raw, _ := json.Marshal(f)
	_, err := g.R.DB.ExecContext(ctx, `INSERT INTO expert_feedback(finding_id,revision,payload,changed_at) VALUES($1,$2,$3,$4) ON CONFLICT(finding_id) DO UPDATE SET revision=EXCLUDED.revision,payload=EXCLUDED.payload,changed_at=EXCLUDED.changed_at WHERE expert_feedback.revision<EXCLUDED.revision`, f.FindingID, f.Revision, string(raw), f.ChangedAt)
	return err
}
func (g *Registry) fail(w http.ResponseWriter, err error) {
	status := 500
	if errors.Is(err, sql.ErrNoRows) {
		status = 404
	}
	platform.JSON(w, status, map[string]string{"error": err.Error()})
}
