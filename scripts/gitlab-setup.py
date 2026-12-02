#!/usr/bin/env python3
"""Configure a real local GitLab, push real source and verify module statuses.

The configure phase writes credentials to an ignored mode-0600 environment
file. It never prints credentials. Recreate integration and analyzer services
with that environment before running the push phase.
"""
from __future__ import annotations

import argparse
import base64
from datetime import datetime, timezone
import json
import os
from pathlib import Path
import secrets
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

ROOT = Path(__file__).resolve().parents[1]


def read_env(path):
    result = {}
    if path.exists():
        for line in path.read_text().splitlines():
            stripped = line.strip()
            if stripped and not stripped.startswith("#") and "=" in stripped:
                key, value = stripped.split("=", 1)
                result[key] = value.strip().strip("'\"")
    return result


def write_env(path, values):
    existing = path.read_text().splitlines() if path.exists() else []
    output = []
    pending = dict(values)
    for line in existing:
        key = line.split("=", 1)[0].strip() if "=" in line and not line.lstrip().startswith("#") else ""
        if key in pending:
            output.append(f"{key}={pending.pop(key)}")
        else:
            output.append(line)
    output.extend(f"{key}={value}" for key, value in pending.items())
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("\n".join(output) + "\n")
    path.chmod(0o600)


class GitLab:
    def __init__(self, base, token):
        self.base = base.rstrip("/")
        self.token = token

    def api(self, method, path, data=None, missing=False):
        raw = json.dumps(data).encode() if data is not None else None
        request = urllib.request.Request(self.base + "/api/v4/" + path.lstrip("/"), raw, method=method)
        request.add_header("PRIVATE-TOKEN", self.token)
        request.add_header("Content-Type", "application/json")
        try:
            with urllib.request.urlopen(request, timeout=45) as response:
                payload = response.read()
                return json.loads(payload) if payload else None
        except urllib.error.HTTPError as exc:
            if missing and exc.code == 404:
                return None
            # Do not include request headers or potentially private response text.
            raise RuntimeError(f"GitLab {method} {path}: HTTP {exc.code}") from exc


def compose(args):
    return ["docker", "compose", "-p", args.compose_project, "--env-file", str(args.env_file),
            "-f", str(ROOT / "docker-compose.yml"), "-f", str(ROOT / "deploy/gitlab.compose.yml"),
            "--profile", "gitlab"]


def bootstrap_token(args):
    if urllib.parse.urlparse(args.url).hostname not in {"localhost", "127.0.0.1", "::1"}:
        raise RuntimeError("--bootstrap-local is restricted to the local GitLab demonstration")
    ruby = """require 'json'; require 'securerandom';
user=User.find_by_username!('root');
token=user.personal_access_tokens.new(name:'codesec-demo-'+Time.now.utc.strftime('%Y%m%d%H%M%S'),scopes:['api','read_repository'],expires_at:30.days.from_now.to_date);
value=SecureRandom.urlsafe_base64(32); token.set_token(value); token.save!;
puts JSON.generate({token:value});
"""
    result = subprocess.run(compose(args) + ["exec", "-T", "gitlab", "gitlab-rails", "runner", ruby],
                            cwd=ROOT, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    if result.returncode:
        raise RuntimeError("GitLab Rails bootstrap failed; inspect local GitLab startup logs")
    for line in reversed(result.stdout.splitlines()):
        try:
            payload = json.loads(line)
            if payload.get("token"):
                return payload["token"]
        except (json.JSONDecodeError, AttributeError):
            continue
    raise RuntimeError("GitLab Rails bootstrap did not return a token")


def wait_ready(args):
    end = time.monotonic() + args.timeout
    while time.monotonic() < end:
        try:
            with urllib.request.urlopen(args.url.rstrip("/") + "/users/sign_in", timeout=10) as response:
                if response.status == 200:
                    return
        except (OSError, urllib.error.HTTPError):
            pass
        time.sleep(5)
    raise RuntimeError("Real GitLab did not become ready before timeout")


def configure(args, env):
    wait_ready(args)
    token = os.environ.get("GITLAB_TOKEN") or env.get("GITLAB_TOKEN")
    if not token and args.bootstrap_local:
        token = bootstrap_token(args)
    if not token:
        raise RuntimeError("Set GITLAB_TOKEN or explicitly use --bootstrap-local on the local stand")
    api = GitLab(args.url, token)
    user = api.api("GET", "user")
    if args.bootstrap_local:
        # Required for the explicitly local Docker-network demonstration only.
        api.api("PUT", "application/settings", {"allow_local_requests_from_web_hooks_and_services": True})
    full_path = f"{user['username']}/{args.project}"
    project = api.api("GET", "projects/" + urllib.parse.quote(full_path, safe=""), missing=True)
    if project is None:
        project = api.api("POST", "projects", {"name": args.project, "path": args.project,
                                             "visibility": "private", "initialize_with_readme": False})
    if project["visibility"] != "private":
        raise RuntimeError("The demonstration project must be private")
    secret = env.get("GITLAB_WEBHOOK_SECRET") or secrets.token_urlsafe(32)
    signing_key = env.get("GITLAB_WEBHOOK_SIGNING_KEY") or "whsec_" + base64.b64encode(secrets.token_bytes(32)).decode()
    hooks = api.api("GET", f"projects/{project['id']}/hooks")
    hook_data = {"url": args.webhook_url, "token": secret, "signing_token": signing_key, "push_events": True,
                 "merge_requests_events": True, "enable_ssl_verification": True}
    hook = next((h for h in hooks if h["url"] == args.webhook_url), None)
    if hook:
        api.api("PUT", f"projects/{project['id']}/hooks/{hook['id']}", hook_data)
    else:
        hook = api.api("POST", f"projects/{project['id']}/hooks", hook_data)
    write_env(args.env_file, {"GITLAB_BASE_URL": args.internal_url.rstrip("/"),
                             "GITLAB_TOKEN": token, "GITLAB_READ_TOKEN": token,
                             "GITLAB_WEBHOOK_SECRET": secret, "GITLAB_WEBHOOK_SIGNING_KEY": signing_key,
                             "GITLAB_PROJECT_IDS": str(project["id"]),
                             "EXPERT_BASE_URL": args.expert_url.rstrip("/")})
    metadata = {"project_id": project["id"], "project_path": full_path,
                "http_url_to_repo": project["http_url_to_repo"], "hook_id": hook["id"],
                "gitlab_url": args.url.rstrip("/"), "created_at": datetime.now(timezone.utc).isoformat()}
    args.state.parent.mkdir(parents=True, exist_ok=True)
    args.state.write_text(json.dumps(metadata, indent=2) + "\n")
    args.state.chmod(0o600)
    print(json.dumps({"configured": True, "project_id": project["id"], "visibility": "private",
                      "env_file": str(args.env_file), "next": "Recreate integration and analyzer services using this env file, then run --phase push"}))


def git_call(arguments, env=None):
    result = subprocess.run(["git", *arguments], cwd=ROOT, env=env,
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
    if result.returncode:
        raise RuntimeError("Git operation failed; repository or network access must be checked")
    return result.stdout.strip()


def push(args, env):
    metadata = json.loads(args.state.read_text())
    token = os.environ.get("GITLAB_TOKEN") or env.get("GITLAB_TOKEN")
    if not token:
        raise RuntimeError("GitLab token is not configured")
    checkout = args.state.parent / "gitlab-demo-source.git"
    if not checkout.exists():
        git_call(["clone", "--bare", args.source_repo, str(checkout)])
    else:
        if git_call(["-C", str(checkout), "remote", "get-url", "origin"]) != args.source_repo:
            raise RuntimeError("Cached real source repository does not match --source-repo")
        # A pinned, already verified real commit does not require GitHub access
        # on every demonstration. Fetch only when the requested object is absent.
        try:
            git_call(["-C", str(checkout), "cat-file", "-e", (args.source_commit or "HEAD") + "^{commit}"])
        except RuntimeError:
            git_call(["-C", str(checkout), "fetch", "origin"])
    commit = git_call(["-C", str(checkout), "rev-parse", args.source_commit or "HEAD"])
    git_call(["-C", str(checkout), "cat-file", "-e", commit + "^{commit}"])
    repo = args.url.rstrip("/") + "/" + metadata["project_path"] + ".git"
    project = GitLab(args.url, token).api("GET", f"projects/{metadata['project_id']}")
    branch = "main" if project.get("empty_repo") else "codesec-demo-" + datetime.now(timezone.utc).strftime("%Y%m%d%H%M%S")
    process_env = dict(os.environ)
    process_env.update({"GIT_TERMINAL_PROMPT": "0", "GIT_CONFIG_COUNT": "1",
                        "GIT_CONFIG_KEY_0": "http." + args.url.rstrip("/") + "/.extraHeader",
                        "GIT_CONFIG_VALUE_0": "Authorization: Basic " + base64.b64encode(("oauth2:"+token).encode()).decode()})
    git_call(["-C", str(checkout), "push", repo, commit+":refs/heads/"+branch], process_env)
    metadata.pop("verification", None)
    metadata.pop("redelivery_verification", None)
    metadata.update({"commit_sha": commit, "ref": branch, "source_repo": args.source_repo,
                     "pushed_at": datetime.now(timezone.utc).isoformat()})
    args.state.write_text(json.dumps(metadata, indent=2) + "\n")
    print(json.dumps({"pushed": True, "project_id": metadata["project_id"], "commit_sha": commit,
                      "ref": branch, "source_repo": args.source_repo}))


def verify(args, env):
    metadata = json.loads(args.state.read_text())
    api = GitLab(args.url, os.environ.get("GITLAB_TOKEN") or env.get("GITLAB_TOKEN", ""))
    end = time.monotonic()+args.timeout
    latest = {}
    while time.monotonic() < end:
        path = f"projects/{metadata['project_id']}/repository/commits/{metadata['commit_sha']}/statuses?all=true&per_page=100&ref=" + urllib.parse.quote(metadata["ref"], safe="")
        statuses = api.api("GET", path)
        latest = {}
        for status in statuses:
            if status["name"] in {"codesec/analysis", "codesec/ml"} and status["name"] not in latest:
                latest[status["name"]] = {"state": status["status"], "target_url": status.get("target_url"),
                                           "description": status.get("description")}
        terminal = {"success", "failed", "canceled", "skipped"}
        if len(latest)==2 and all(v["state"] in terminal for v in latest.values()):
            metadata["verification"] = latest
            args.state.write_text(json.dumps(metadata, indent=2) + "\n")
            print(json.dumps({"project_id": metadata["project_id"], "commit_sha": metadata["commit_sha"], "ref": metadata["ref"], "statuses": latest}))
            if latest["codesec/analysis"]["state"] != "success" or latest["codesec/ml"]["state"] != "success":
                raise RuntimeError("The real GitLab run completed with a failed/skipped check; inspect module results")
            return
        time.sleep(3)
    raise RuntimeError("Timed out waiting for module statuses from real GitLab: " + json.dumps(latest))


def resend(args, env):
    """Ask real GitLab to redeliver the captured push, checking stable scan ID."""
    metadata = json.loads(args.state.read_text())
    api = GitLab(args.url, os.environ.get("GITLAB_TOKEN") or env.get("GITLAB_TOKEN", ""))
    prefix = f"projects/{metadata['project_id']}/hooks/{metadata['hook_id']}/events"
    deliveries = api.api("GET", prefix + "?per_page=20")
    delivery = next((d for d in deliveries if str(d.get("response_status")) == "202"
                     and d.get("request_data", {}).get("object_kind") == "push"
                     and d.get("request_data", {}).get("ref") == "refs/heads/" + metadata["ref"]), None)
    if not delivery:
        raise RuntimeError("No real push delivery was found in the GitLab webhook log")
    def scan_id(result):
        body = result.get("response_body")
        if isinstance(body, str):
            try:
                body = json.loads(body)
            except json.JSONDecodeError:
                body = {}
        return body.get("scan_id") if isinstance(body, dict) else None
    before = scan_id(delivery)
    if not before:
        raise RuntimeError("Original real webhook was not accepted with a scan ID")
    result = api.api("POST", prefix + f"/{delivery['id']}/resend")
    if str(result.get("response_status")) != "202":
        raise RuntimeError("Real GitLab redelivery failed; inspect integration logs")
    # GitLab returns only response_status; inspect the newly persisted delivery.
    known_ids = {d["id"] for d in deliveries}
    after = None
    end = time.monotonic() + min(args.timeout, 30)
    while time.monotonic() < end:
        repeated = api.api("GET", prefix + "?per_page=20")
        fresh = [d for d in repeated if d["id"] not in known_ids
                 and d.get("request_data", {}).get("ref") == "refs/heads/" + metadata["ref"]]
        if fresh:
            latest = max(fresh, key=lambda d: d["id"])
            if str(latest.get("response_status")) != "202":
                raise RuntimeError("Persisted real GitLab redelivery was not accepted")
            after = scan_id(latest)
            break
        time.sleep(1)
    if after != before:
        raise RuntimeError("Real webhook redelivery did not preserve its scan ID")
    metadata["redelivery_verification"] = {"scan_id": before, "stable": True}
    args.state.write_text(json.dumps(metadata, indent=2) + "\n")
    print(json.dumps({"redelivered": True, "scan_id": before, "stable": True}))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--phase", choices=["configure", "push", "verify", "resend"], default="configure")
    parser.add_argument("--url", default="http://127.0.0.1:8081")
    parser.add_argument("--internal-url", default="http://gitlab:8081")
    parser.add_argument("--expert-url", default="http://localhost:8080")
    parser.add_argument("--webhook-url", default="http://integration:8080/webhooks/gitlab")
    parser.add_argument("--project", default="codesec-demo")
    parser.add_argument("--compose-project", default="codesec")
    parser.add_argument("--env-file", type=Path, default=ROOT / ".local/compose.env")
    parser.add_argument("--state", type=Path, default=ROOT / ".local/gitlab-demo.json")
    parser.add_argument("--bootstrap-local", action="store_true")
    parser.add_argument("--source-repo", default="https://github.com/antirez/kilo")
    parser.add_argument("--source-commit", default="323d93b29bd89a2cb446de90c4ed4fea1764176e")
    parser.add_argument("--timeout", type=int, default=900)
    args = parser.parse_args()
    env = read_env(args.env_file)
    {"configure": configure, "push": push, "verify": verify, "resend": resend}[args.phase](args, env)


if __name__ == "__main__":
    try:
        main()
    except (RuntimeError, OSError, ValueError) as exc:
        print(str(exc), file=sys.stderr)
        raise SystemExit(1)
