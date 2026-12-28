#!/usr/bin/env python3
"""Automatically detect and rerun GitHub Actions runs broken by transient infrastructure errors.

Covers four transient GitHub Actions / Sigstore infrastructure failure classes:
1. Hosted-runner starvation: GitHub-hosted macOS (and occasionally Linux/Windows) runners
   intermittently cancel queued jobs after ~15 minutes before any step starts, recording
   `steps: []`, `runner_id: 0`, and check-run annotation:
   "The job was not acquired by Runner of type hosted even after multiple attempts"
2. Sigstore / GitHub attestation service 5xx outages in `Attest release artifacts`:
   e.g. "InternalError: error creating tlog entry - (500) unexpected result from transparency log"
   before `Create GitHub Release` executes.
3. GitHub Actions ArtifactService transient timeouts / 429 / 5xx / network errors in
   artifact upload/download steps:
   e.g. "Failed to CreateArtifact: Failed to make request after 5 attempts: Request timeout:
   /twirp/github.actions.results.api.v1.ArtifactService/CreateArtifact".
4. GitHub Releases API / asset upload transient 5xx / Unicorn HTML / 429 / network errors in
   `Create GitHub Release` (`softprops/action-gh-release`):
   e.g. GitHub upload gateway returning an HTML 5xx `<title>Unicorn! &middot; GitHub</title>`
   page while uploading a large release asset. Because `action-gh-release` publishes via a
   draft-first flow, the failed run leaves an unpublished draft release that `rerun-failed-jobs`
   safely reuses, replaces/completes assets on, and finalizes.

When all other jobs either succeeded, were skipped, or only failed in the downstream
partial-matrix enforcement gate (`sign-and-publish`), this script triggers:
  - `POST .../rerun-failed-jobs` when intermediate artifacts are still intact (public workflows)
  - `POST .../rerun` when `cleanup-transit` already purged ephemeral transit bundles
"""

from __future__ import annotations

import argparse
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
import http.client
import json
import os
from pathlib import Path
import random
import re
import subprocess
import sys
import time
from typing import Any, Protocol
import urllib.error
import urllib.parse
import urllib.request

API_BASE = "https://api.github.com"
ALLOWED_EVENTS = frozenset({"schedule", "workflow_dispatch", "push", "repository_dispatch"})
STARVATION_PATTERNS = (
    "not acquired by runner",
    "runner of type hosted",
    "failed to resolve action download info",
)
TRANSIENT_ATTESTATION_STEP_NAMES = frozenset({"Attest release artifacts"})
TRANSIENT_ATTESTATION_PATTERNS = (
    "error creating tlog entry",
    "unexpected result from transparency log",
    "failed to fetch fulcio certificate",
    "error signing certificate",
    "(500)",
    "(502)",
    "(503)",
    "(504)",
    "service unavailable",
    "bad gateway",
    "gateway timeout",
)
TRANSIENT_ARTIFACT_STEP_KEYWORDS = ("artifact", "archive", "signing input")
TRANSIENT_ARTIFACT_NON_RETRYABLE_PATTERNS = (
    "non-retryable",
    "no files were found",
    "artifact storage quota",
    "usageerror",
    "digest",
    "already exists",
    "(400)",
    "(401)",
    "(403)",
    "(404)",
    "(409)",
    "(422)",
)
TRANSIENT_ARTIFACT_PATTERNS = (
    "failed to make request after ",
    "retry wait of ",
    "request timeout: /twirp/github.actions.results.api.v1.artifactservice/",
    "request timeout",
    "networkerror",
    "econnreset",
    "etimedout",
    "socket hang up",
    "enotfound",
    "eai_again",
    "(429)",
    "(500)",
    "(502)",
    "(503)",
    "(504)",
    "too many requests",
    "service unavailable",
    "bad gateway",
    "gateway timeout",
)
TRANSIENT_RELEASE_STEP_NAMES = frozenset(
    {
        "Create GitHub Release",
        "Publish GitHub Release",
        "Create Release",
    }
)
TRANSIENT_RELEASE_NON_RETRYABLE_PATTERNS = (
    "non-retryable",
    "does not match any files",
    "does not include a valid file",
    "duplicate",
    "sha-256 mismatch",
    "invalid release asset",
    "invalid upload receipt",
    "incomplete upload",
    "unexpected end of file",
    "not a regular file",
    "immutable",
    "refusing to delete",
    "release id changed",
    "missing uploaded asset ids",
    "blocked by repository rules",
    "requires a tag",
    "resource not accessible",
    "bad credentials",
    "validation failed",
    "already_exists",
    "(400)",
    "(401)",
    "(403)",
    "(404)",
    "(409)",
    "(422)",
    "status code 400",
    "status code 401",
    "status code 403",
    "status code 404",
    "status code 409",
    "status code 422",
    "http 400",
    "http 401",
    "http 403",
    "http 404",
    "http 409",
    "http 422",
)
TRANSIENT_RELEASE_UNICORN_PATTERNS = (
    "<title>unicorn!",
    "unicorn! &middot; github",
)
TRANSIENT_RELEASE_PATTERNS = (
    *TRANSIENT_RELEASE_UNICORN_PATTERNS,
    "internal server error",
    "bad gateway",
    "service unavailable",
    "gateway timeout",
    "too many requests",
    "received status code 500",
    "received status code 502",
    "received status code 503",
    "received status code 504",
    "received status code 429",
    "(500)",
    "(502)",
    "(503)",
    "(504)",
    "(429)",
    "http 500",
    "http 502",
    "http 503",
    "http 504",
    "http 429",
    "status 500",
    "status 502",
    "status 503",
    "status 504",
    "status 429",
    "request timeout",
    "etimedout",
    "econnreset",
    "epipe",
    "socket hang up",
    "other side closed",
    "und_err_socket",
    "und_err_body_timeout",
    "und_err_headers_timeout",
    "fetch failed",
    "networkerror",
    "enotfound",
    "eai_again",
    "premature close",
)
DOWNSTREAM_MATRIX_GATE_STEPS = frozenset(
    {
        "Check built package artifacts",
        "Enforce full build matrix completion",
    }
)
SELF_WORKFLOW_NAME = "Rerun Hosted Runner Shortages"
REPO_RE = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$")


class GitHubClient(Protocol):
    def get_json(self, path: str) -> Any: ...

    def post_empty(self, path: str) -> tuple[int, str]: ...


class UrllibGitHubClient:
    """Minimal GitHub REST API v3 client using stdlib urllib."""

    def __init__(self, token: str) -> None:
        if not token:
            raise RuntimeError("GITHUB_TOKEN is required when not using --use-gh-cli")
        self._token = token

    def _request(self, method: str, path: str) -> tuple[int, bytes]:
        url = f"{API_BASE}/{path.lstrip('/')}"
        delays = (2.0, 5.0)
        for attempt in range(len(delays) + 1):
            req = urllib.request.Request(
                url,
                method=method,
                data=b"" if method == "POST" else None,
                headers={
                    "Accept": "application/vnd.github+json",
                    "Authorization": f"Bearer {self._token}",
                    "User-Agent": "auto-builds-runner-shortage-recovery",
                    "X-GitHub-Api-Version": "2022-11-28",
                },
            )
            try:
                with urllib.request.urlopen(req, timeout=30) as resp:
                    return resp.status, resp.read()
            except urllib.error.HTTPError as exc:
                body = exc.read()
                if method == "GET" and exc.code in (408, 429, 500, 502, 503, 504) and attempt < len(delays):
                    time.sleep(delays[attempt])
                    continue
                return exc.code, body
            except (urllib.error.URLError, http.client.HTTPException, OSError):
                if method == "GET" and attempt < len(delays):
                    time.sleep(delays[attempt])
                    continue
                raise
        raise RuntimeError(f"Unreachable retry loop for {method} {path}")

    def get_json(self, path: str) -> Any:
        status, raw = self._request("GET", path)
        if status != 200:
            detail = raw.decode("utf-8", errors="replace")[:500]
            raise RuntimeError(f"GET {path} failed with HTTP {status}: {detail}")
        return json.loads(raw.decode("utf-8"))

    def post_empty(self, path: str) -> tuple[int, str]:
        status, raw = self._request("POST", path)
        return status, raw.decode("utf-8", errors="replace")


class GhCliGitHubClient:
    """Read-only/dry-run client backed by the pre-configured `gh` CLI."""

    def get_json(self, path: str) -> Any:
        out = subprocess.check_output(["gh", "api", path.lstrip("/")], text=True)
        return json.loads(out)

    def post_empty(self, path: str) -> tuple[int, str]:
        raise RuntimeError(f"Refusing write POST {path} in GhCliGitHubClient mode")


@dataclass(frozen=True)
class StarvedJob:
    job_id: int
    name: str
    annotation: str


@dataclass(frozen=True)
class EvaluationDecision:
    run_id: int
    workflow_name: str
    run_attempt: int
    should_rerun: bool
    endpoint: str
    reason: str
    starved_jobs: tuple[StarvedJob, ...] = ()


def parse_iso8601(ts: str) -> datetime:
    return datetime.fromisoformat(ts.replace("Z", "+00:00"))


def match_starvation_annotation(annotations: list[dict[str, Any]]) -> str:
    for item in annotations:
        message = str(item.get("message") or "").strip()
        lowered = message.lower()
        if any(pat in lowered for pat in STARVATION_PATTERNS):
            return message
    return ""


def match_transient_attestation_annotation(annotations: list[dict[str, Any]]) -> str:
    for item in annotations:
        message = str(item.get("message") or "").strip()
        lowered = message.lower()
        if any(pat in lowered for pat in TRANSIENT_ATTESTATION_PATTERNS):
            return message
    return ""


def is_transient_attestation_step_failure(job: dict[str, Any]) -> bool:
    """Return True if the job failed solely in `Attest release artifacts` prior to creating a release."""
    if job.get("conclusion") != "failure":
        return False
    steps = job.get("steps") or []
    if not steps:
        return False
    failed_steps = [
        str(s.get("name") or "")
        for s in steps
        if s.get("conclusion") in ("failure", "cancelled")
    ]
    return bool(failed_steps) and all(name in TRANSIENT_ATTESTATION_STEP_NAMES for name in failed_steps)


def is_artifact_transfer_step_name(name: str) -> bool:
    """Return True if a step name corresponds to an actions/upload-artifact or download-artifact step."""
    lowered = name.strip().lower()
    if lowered.startswith("run actions/upload-artifact@") or lowered.startswith("run actions/download-artifact@"):
        return True
    if lowered.startswith("upload ") or lowered.startswith("download "):
        return any(keyword in lowered for keyword in TRANSIENT_ARTIFACT_STEP_KEYWORDS)
    return False


def is_transient_artifact_step_failure(job: dict[str, Any]) -> bool:
    """Return True if the job failed solely in artifact upload/download steps."""
    if job.get("conclusion") != "failure":
        return False
    steps = job.get("steps") or []
    if not steps:
        return False
    failed_steps = [
        str(s.get("name") or "")
        for s in steps
        if s.get("conclusion") in ("failure", "cancelled")
    ]
    return bool(failed_steps) and all(is_artifact_transfer_step_name(name) for name in failed_steps)


def match_transient_artifact_annotation(annotations: list[dict[str, Any]]) -> str:
    for item in annotations:
        level = str(item.get("annotation_level") or "failure").strip().lower()
        if level != "failure":
            continue
        message = str(item.get("message") or "").strip()
        lowered = message.lower()
        if any(pat in lowered for pat in TRANSIENT_ARTIFACT_NON_RETRYABLE_PATTERNS):
            continue
        if any(pat in lowered for pat in TRANSIENT_ARTIFACT_PATTERNS):
            return message
    return ""


def is_release_publish_step_name(name: str) -> bool:
    """Return True if a step name corresponds to a softprops/action-gh-release publish step."""
    stripped = name.strip()
    if stripped in TRANSIENT_RELEASE_STEP_NAMES:
        return True
    return stripped.lower().startswith("run softprops/action-gh-release@")


def is_transient_release_step_failure(job: dict[str, Any]) -> bool:
    """Return True if the job failed solely in a GitHub Release publish step."""
    if job.get("conclusion") != "failure":
        return False
    steps = job.get("steps") or []
    if not steps:
        return False
    failed_steps = [
        str(s.get("name") or "")
        for s in steps
        if s.get("conclusion") in ("failure", "cancelled")
    ]
    return bool(failed_steps) and all(is_release_publish_step_name(name) for name in failed_steps)


def match_transient_release_annotation(annotations: list[dict[str, Any]]) -> str:
    failure_messages: list[str] = []
    for item in annotations:
        level = str(item.get("annotation_level") or "failure").strip().lower()
        if level != "failure":
            continue
        message = str(item.get("message") or "").strip()
        if not message:
            continue
        lowered = message.lower()
        if any(pat in lowered for pat in TRANSIENT_RELEASE_NON_RETRYABLE_PATTERNS):
            return ""
        failure_messages.append(message)

    for message in failure_messages:
        lowered = message.lower()
        if any(pat in lowered for pat in TRANSIENT_RELEASE_UNICORN_PATTERNS):
            return "GitHub 5xx Unicorn HTML error page (<title>Unicorn! &middot; GitHub</title>)"
        if any(pat in lowered for pat in TRANSIENT_RELEASE_PATTERNS):
            compact = " ".join(message.split())
            return compact if len(compact) <= 300 else f"{compact[:297]}..."
    return ""


def is_zero_step_unassigned_job(job: dict[str, Any]) -> bool:
    if job.get("conclusion") not in ("cancelled", "failure"):
        return False
    steps = job.get("steps") or []
    if len(steps) != 0:
        return False
    runner_id = job.get("runner_id")
    runner_name = str(job.get("runner_name") or "").strip()
    return runner_id in (None, 0) and not runner_name


def is_downstream_matrix_gate_failure(job: dict[str, Any]) -> bool:
    """Return True if `sign-and-publish` failed solely in its matrix-completeness guard."""
    if job.get("name") != "sign-and-publish" or job.get("conclusion") != "failure":
        return False
    steps = job.get("steps") or []
    failed_steps = [
        str(s.get("name") or "")
        for s in steps
        if s.get("conclusion") in ("failure", "cancelled")
    ]
    return bool(failed_steps) and all(name in DOWNSTREAM_MATRIX_GATE_STEPS for name in failed_steps)


def list_attempt_jobs(client: GitHubClient, repo: str, run_id: int, attempt: int) -> list[dict[str, Any]]:
    jobs: list[dict[str, Any]] = []
    page = 1
    while True:
        payload = client.get_json(
            f"repos/{repo}/actions/runs/{run_id}/attempts/{attempt}/jobs?per_page=100&page={page}"
        )
        batch = payload.get("jobs") or []
        jobs.extend(batch)
        if len(batch) < 100 or len(jobs) >= int(payload.get("total_count") or 0):
            break
        page += 1
    return jobs


def has_superseding_run(client: GitHubClient, repo: str, run: dict[str, Any]) -> tuple[bool, str]:
    workflow_id = run.get("workflow_id")
    head_branch = str(run.get("head_branch") or "")
    run_id = int(run["id"])
    created_at = str(run.get("created_at") or "")
    if not workflow_id:
        return False, ""

    query = urllib.parse.urlencode({"per_page": 15, **({"branch": head_branch} if head_branch else {})})
    payload = client.get_json(f"repos/{repo}/actions/workflows/{workflow_id}/runs?{query}")
    for other in payload.get("workflow_runs") or []:
        other_id = int(other.get("id") or 0)
        if other_id == run_id:
            continue
        other_created = str(other.get("created_at") or "")
        is_newer = (
            parse_iso8601(other_created) > parse_iso8601(created_at)
            if other_created and created_at
            else other_id > run_id
        )
        if not is_newer:
            continue
        status = other.get("status")
        conclusion = other.get("conclusion")
        if status in ("queued", "in_progress", "waiting", "requested", "pending"):
            return True, f"newer run #{other_id} is already {status}"
        if status == "completed" and conclusion == "success":
            return True, f"newer run #{other_id} already succeeded"
    return False, ""


def evaluate_run(
    client: GitHubClient,
    repo: str,
    run: dict[str, Any],
    *,
    max_attempts: int = 3,
) -> EvaluationDecision:
    run_id = int(run["id"])
    workflow_name = str(run.get("name") or f"workflow-{run.get('workflow_id')}")
    attempt = int(run.get("run_attempt") or 1)

    if workflow_name == SELF_WORKFLOW_NAME:
        return EvaluationDecision(run_id, workflow_name, attempt, False, "", "skip self workflow")

    status = str(run.get("status") or "")
    conclusion = str(run.get("conclusion") or "")
    if status != "completed" or conclusion not in ("failure", "cancelled"):
        return EvaluationDecision(
            run_id,
            workflow_name,
            attempt,
            False,
            "",
            f"run status={status!r}, conclusion={conclusion!r} does not need recovery",
        )

    event = str(run.get("event") or "")
    if event not in ALLOWED_EVENTS:
        return EvaluationDecision(
            run_id,
            workflow_name,
            attempt,
            False,
            "",
            f"event {event!r} is outside allowed set {sorted(ALLOWED_EVENTS)}",
        )

    head_repo = ((run.get("head_repository") or {}).get("full_name") or "").strip()
    if head_repo and head_repo.lower() != repo.lower():
        return EvaluationDecision(
            run_id,
            workflow_name,
            attempt,
            False,
            "",
            f"head_repository {head_repo!r} does not match {repo!r}",
        )

    if attempt >= max_attempts:
        return EvaluationDecision(
            run_id,
            workflow_name,
            attempt,
            False,
            "",
            f"run_attempt={attempt} reached max_attempts={max_attempts}",
        )

    superseded, sup_reason = has_superseding_run(client, repo, run)
    if superseded:
        return EvaluationDecision(run_id, workflow_name, attempt, False, "", f"superseded: {sup_reason}")

    jobs = list_attempt_jobs(client, repo, run_id, attempt)
    if not jobs:
        return EvaluationDecision(run_id, workflow_name, attempt, False, "", "no jobs found in attempt")

    starved: list[StarvedJob] = []
    recoverable_ids: set[int] = set()
    has_starvation = False
    has_transient_attestation = False
    has_transient_artifact = False
    has_transient_release = False
    for job in jobs:
        job_id = int(job["id"])
        if is_zero_step_unassigned_job(job):
            annotations = client.get_json(f"repos/{repo}/check-runs/{job_id}/annotations")
            if isinstance(annotations, list):
                matched_msg = match_starvation_annotation(annotations)
                if matched_msg:
                    starved.append(
                        StarvedJob(job_id=job_id, name=str(job.get("name") or job_id), annotation=matched_msg)
                    )
                    recoverable_ids.add(job_id)
                    has_starvation = True
            continue

        if is_transient_attestation_step_failure(job):
            annotations = client.get_json(f"repos/{repo}/check-runs/{job_id}/annotations")
            if isinstance(annotations, list):
                matched_msg = match_transient_attestation_annotation(annotations)
                if matched_msg:
                    starved.append(
                        StarvedJob(job_id=job_id, name=str(job.get("name") or job_id), annotation=matched_msg)
                    )
                    recoverable_ids.add(job_id)
                    has_transient_attestation = True
            continue

        if is_transient_artifact_step_failure(job):
            annotations = client.get_json(f"repos/{repo}/check-runs/{job_id}/annotations")
            if isinstance(annotations, list):
                matched_msg = match_transient_artifact_annotation(annotations)
                if matched_msg:
                    starved.append(
                        StarvedJob(job_id=job_id, name=str(job.get("name") or job_id), annotation=matched_msg)
                    )
                    recoverable_ids.add(job_id)
                    has_transient_artifact = True
            continue

        if is_transient_release_step_failure(job):
            annotations = client.get_json(f"repos/{repo}/check-runs/{job_id}/annotations")
            if isinstance(annotations, list):
                matched_msg = match_transient_release_annotation(annotations)
                if matched_msg:
                    starved.append(
                        StarvedJob(job_id=job_id, name=str(job.get("name") or job_id), annotation=matched_msg)
                    )
                    recoverable_ids.add(job_id)
                    has_transient_release = True

    if not starved:
        return EvaluationDecision(
            run_id,
            workflow_name,
            attempt,
            False,
            "",
            (
                "no 0-step hosted-runner starvation, transient attestation, "
                "transient artifact transfer, or transient release publish error annotation found"
            ),
        )

    unrelated_failures: list[str] = []
    for job in jobs:
        job_id = int(job["id"])
        if job_id in recoverable_ids:
            continue
        j_conc = job.get("conclusion")
        if j_conc in ("success", "skipped", "neutral", None):
            continue
        if is_downstream_matrix_gate_failure(job):
            continue
        unrelated_failures.append(f"{job.get('name')} ({j_conc})")

    if unrelated_failures:
        return EvaluationDecision(
            run_id,
            workflow_name,
            attempt,
            False,
            "",
            f"unrelated non-starved job failure(s) present: {', '.join(unrelated_failures)}",
            tuple(starved),
        )

    purged_transit = any(
        job.get("name") == "cleanup-transit" and job.get("conclusion") == "success" for job in jobs
    )
    action_suffix = "rerun" if purged_transit else "rerun-failed-jobs"
    endpoint = f"repos/{repo}/actions/runs/{run_id}/{action_suffix}"
    failure_classes: list[str] = []
    if has_starvation:
        failure_classes.append("hosted-runner starved")
    if has_transient_attestation:
        failure_classes.append("transient attestation failed")
    if has_transient_artifact:
        failure_classes.append("transient artifact transfer failed")
    if has_transient_release:
        failure_classes.append("transient release publish failed")
    failure_desc = f"{' / '.join(failure_classes)} job(s)"
    reason = (
        f"detected {len(starved)} {failure_desc}; "
        f"using {action_suffix}"
        + (" (transit bundle was purged by cleanup-transit)" if purged_transit else " (reusing passed jobs)")
    )
    return EvaluationDecision(
        run_id=run_id,
        workflow_name=workflow_name,
        run_attempt=attempt,
        should_rerun=True,
        endpoint=endpoint,
        reason=reason,
        starved_jobs=tuple(starved),
    )


def append_summary(lines: list[str]) -> None:
    summary_path = os.environ.get("GITHUB_STEP_SUMMARY", "").strip()
    if not summary_path:
        return
    with Path(summary_path).open("a", encoding="utf-8") as fh:
        fh.write("\n".join(lines) + "\n")


def collect_candidate_runs(
    client: GitHubClient,
    repo: str,
    target_run_id: str,
    lookback_hours: int,
) -> list[dict[str, Any]]:
    if target_run_id:
        if not target_run_id.isdigit():
            raise SystemExit(f"Invalid numeric run ID: {target_run_id!r}")
        return [client.get_json(f"repos/{repo}/actions/runs/{target_run_id}")]

    cutoff = datetime.now(timezone.utc) - timedelta(hours=lookback_hours)
    payload = client.get_json(f"repos/{repo}/actions/runs?per_page=50")
    candidates: list[dict[str, Any]] = []
    seen_workflows: set[int] = set()
    for run in payload.get("workflow_runs") or []:
        created = str(run.get("created_at") or "")
        if created and parse_iso8601(created) < cutoff:
            continue
        if run.get("name") == SELF_WORKFLOW_NAME:
            continue
        wf_id = int(run.get("workflow_id") or 0)
        if run.get("status") == "completed" and run.get("conclusion") in ("failure", "cancelled"):
            if wf_id and wf_id in seen_workflows:
                continue
            if wf_id:
                seen_workflows.add(wf_id)
            candidates.append(run)
    return candidates


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo", default=os.environ.get("GITHUB_REPOSITORY", "").strip())
    parser.add_argument(
        "--run-id",
        default=(os.environ.get("INPUT_RUN_ID") or os.environ.get("TARGET_RUN_ID") or "").strip(),
    )
    parser.add_argument("--max-attempts", type=int, default=int(os.environ.get("MAX_ATTEMPTS", "3")))
    parser.add_argument("--backoff-seconds", type=int, default=int(os.environ.get("BACKOFF_SECONDS", "60")))
    parser.add_argument("--lookback-hours", type=int, default=int(os.environ.get("LOOKBACK_HOURS", "24")))
    parser.add_argument("--dry-run", action="store_true", help="Inspect and report without POSTing reruns")
    parser.add_argument("--use-gh-cli", action="store_true", help="Use `gh api` for read-only local dry-runs")
    args = parser.parse_args(argv)

    if not REPO_RE.fullmatch(args.repo):
        raise SystemExit(f"Invalid or missing repository slug: {args.repo!r}")

    client: GitHubClient
    if args.use_gh_cli:
        if not args.dry_run:
            raise SystemExit("--use-gh-cli is restricted to --dry-run mode")
        client = GhCliGitHubClient()
    else:
        client = UrllibGitHubClient(os.environ.get("GITHUB_TOKEN", "").strip())

    runs = collect_candidate_runs(client, args.repo, args.run_id, args.lookback_hours)
    summary_lines = ["### Hosted Runner Shortage Recovery", ""]
    if not runs:
        msg = "No failed or cancelled candidate workflow runs found."
        print(f"[rerun-shortage] {msg}")
        summary_lines.append(f"- {msg}")
        append_summary(summary_lines)
        return 0

    decisions: list[EvaluationDecision] = []
    for run in runs:
        decision = evaluate_run(client, args.repo, run, max_attempts=args.max_attempts)
        decisions.append(decision)
        print(
            f"[rerun-shortage] run=#{decision.run_id} ({decision.workflow_name}, attempt {decision.run_attempt}): "
            f"should_rerun={decision.should_rerun} — {decision.reason}"
        )
        for sj in decision.starved_jobs:
            print(f"  - starved job #{sj.job_id} ({sj.name}): {sj.annotation}")

    actionable = [d for d in decisions if d.should_rerun]
    if actionable and not args.dry_run and args.backoff_seconds > 0:
        jitter = random.uniform(0.75, 1.25)
        sleep_secs = max(5.0, round(args.backoff_seconds * jitter, 1))
        print(f"[rerun-shortage] backing off for {sleep_secs}s before requesting rerun(s)...")
        time.sleep(sleep_secs)

    for decision in decisions:
        header = f"- **{decision.workflow_name}** (`#{decision.run_id}`, attempt `{decision.run_attempt}`): "
        if not decision.should_rerun:
            summary_lines.append(f"{header}skipped — {decision.reason}")
            continue

        job_list = ", ".join(f"`{sj.name}` (`#{sj.job_id}`)" for sj in decision.starved_jobs)
        if args.dry_run:
            summary_lines.append(
                f"{header}**would call** `{decision.endpoint}` for {job_list} ({decision.reason})"
            )
            continue

        status, body = client.post_empty(decision.endpoint)
        if status == 201:
            print(f"[rerun-shortage] queued {decision.endpoint} (HTTP 201)")
            summary_lines.append(f"{header}**triggered** `{decision.endpoint}` for {job_list}")
        elif status in (409, 422) and "already running" in body.lower():
            print(f"[rerun-shortage] run #{decision.run_id} is already running (HTTP {status}); skipping")
            summary_lines.append(f"{header}already running (HTTP {status})")
        else:
            append_summary(summary_lines)
            raise SystemExit(f"POST {decision.endpoint} failed with HTTP {status}: {body[:500]}")

    append_summary(summary_lines)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
