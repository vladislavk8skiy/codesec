package source

import (
	"context"
	"encoding/base64"
	"fmt"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

var commitPattern = regexp.MustCompile(`^(?:[0-9a-fA-F]{40}|[0-9a-fA-F]{64})$`)

func ValidCommit(s string) bool { return commitPattern.MatchString(s) }
func command(ctx context.Context, repo string, args ...string) ([]byte, error) {
	u, err := url.Parse(repo)
	if err != nil || u.Host == "" || (u.Scheme != "http" && u.Scheme != "https") {
		return nil, fmt.Errorf("repository must be an HTTP(S) URL")
	}
	if u.User != nil {
		return nil, fmt.Errorf("credentials in repository URLs are not accepted")
	}
	cmd := exec.CommandContext(ctx, "git", append([]string{"-c", "core.hooksPath=/dev/null"}, args...)...)
	for _, v := range os.Environ() {
		if !strings.HasPrefix(v, "GIT_CONFIG_") && !strings.HasPrefix(v, "GIT_TRACE") && !strings.HasPrefix(v, "GIT_CURL_VERBOSE=") {
			cmd.Env = append(cmd.Env, v)
		}
	}
	cmd.Env = append(cmd.Env, "GIT_TERMINAL_PROMPT=0", "GIT_ALLOW_PROTOCOL=http:https", "GIT_CONFIG_NOSYSTEM=1", "GIT_CONFIG_GLOBAL=/dev/null")
	base, _ := url.Parse(os.Getenv("GITLAB_BASE_URL"))
	token := os.Getenv("GITLAB_READ_TOKEN")
	if token != "" && base != nil && base.Scheme == u.Scheme && strings.EqualFold(base.Host, u.Host) {
		header := "Authorization: Basic " + base64.StdEncoding.EncodeToString([]byte("oauth2:"+token))
		cmd.Env = append(cmd.Env, "GIT_CONFIG_COUNT=1", "GIT_CONFIG_KEY_0=http.extraHeader", "GIT_CONFIG_VALUE_0="+header)
	}
	out, err := cmd.CombinedOutput()
	if err != nil {
		return nil, fmt.Errorf("git operation failed: %w: %.500s", err, out)
	}
	return out, nil
}
func Resolve(ctx context.Context, repo string) (string, error) {
	child, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	out, err := command(child, repo, "ls-remote", repo, "HEAD")
	if err != nil {
		return "", err
	}
	fields := strings.Fields(string(out))
	if len(fields) == 0 || !ValidCommit(fields[0]) {
		return "", fmt.Errorf("cannot resolve repository HEAD")
	}
	return strings.ToLower(fields[0]), nil
}
func Checkout(ctx context.Context, repo, sha, workspace string) (string, func(), error) {
	if !ValidCommit(sha) {
		return "", nil, fmt.Errorf("exact commit SHA is required")
	}
	if err := os.MkdirAll(workspace, 0700); err != nil {
		return "", nil, err
	}
	dir, err := os.MkdirTemp(workspace, "analysis-")
	if err != nil {
		return "", nil, err
	}
	cleanup := func() { _ = os.RemoveAll(dir) }
	child, cancel := context.WithTimeout(ctx, 5*time.Minute)
	defer cancel()
	if _, err = command(child, repo, "clone", "--quiet", "--no-checkout", repo, dir); err != nil {
		cleanup()
		return "", nil, err
	}
	if _, err = command(child, repo, "-C", dir, "checkout", "--quiet", "--detach", sha); err != nil {
		cleanup()
		return "", nil, err
	}
	out, err := command(child, repo, "-C", dir, "rev-parse", "HEAD")
	if err != nil {
		cleanup()
		return "", nil, err
	}
	if !strings.EqualFold(strings.TrimSpace(string(out)), sha) {
		cleanup()
		return "", nil, fmt.Errorf("checkout commit mismatch")
	}
	return filepath.Clean(dir), cleanup, nil
}
