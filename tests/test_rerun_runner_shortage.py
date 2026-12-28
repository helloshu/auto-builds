#!/usr/bin/env python3
"""Unit tests for .github/scripts/rerun-runner-shortage.py and workflow registration."""

from __future__ import annotations

import http.client
import importlib.util
from pathlib import Path
import re
import sys
from typing import Any
import unittest
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parents[1]
SCRIPT_PATH = REPO_ROOT / ".github/scripts/rerun-runner-shortage.py"
WORKFLOW_PATH = REPO_ROOT / ".github/workflows/rerun-runner-shortage.yml"

spec = importlib.util.spec_from_file_location("rerun_runner_shortage", SCRIPT_PATH)
assert spec and spec.loader
mod = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = mod
spec.loader.exec_module(mod)


def _extract_workflow_name(path: Path) -> str:
    for line in path.read_text(encoding="utf-8").splitlines():
        m = re.match(r"^name:\s*(.+?)\s*$", line)
        if m:
            val = m.group(1)
            if (val.startswith("'") and val.endswith("'")) or (val.startswith('"') and val.endswith('"')):
                val = val[1:-1]
            return val
    raise AssertionError(f"Missing top-level name: in {path}")


def _extract_watched_workflows(path: Path) -> list[str]:
    watched: list[str] = []
    in_workflows = False
    for line in path.read_text(encoding="utf-8").splitlines():
        if re.match(r"^    workflows:\s*$", line):
            in_workflows = True
            continue
        if in_workflows:
            m = re.match(r"^      -\s+(.+?)\s*$", line)
            if m:
                val = m.group(1)
                if (val.startswith("'") and val.endswith("'")) or (val.startswith('"') and val.endswith('"')):
                    val = val[1:-1]
                watched.append(val)
            elif line.strip() and not line.lstrip().startswith("#"):
                break
    return watched


class FakeGitHubClient:
    def __init__(self, responses: dict[str, Any], post_result: tuple[int, str] = (201, "{}")) -> None:
        self.responses = responses
        self.post_result = post_result
        self.posts: list[str] = []

    def get_json(self, path: str) -> Any:
        key = path.lstrip("/")
        if key not in self.responses:
            raise KeyError(f"Unexpected GET {key}")
        return self.responses[key]

    def post_empty(self, path: str) -> tuple[int, str]:
        self.posts.append(path.lstrip("/"))
        return self.post_result


def _base_c001apk_run(*, attempt: int = 1, event: str = "schedule", head_repo: str = "helloshu/auto-builds") -> dict[str, Any]:
    return {
        "id": 46616846877,
        "name": "c001apk Auto Build",
        "workflow_id": 1001,
        "status": "completed",
        "conclusion": "failure",
        "event": event,
        "head_branch": "main",
        "run_attempt": attempt,
        "created_at": "2026-12-01T09:28:47Z",
        "head_repository": {"full_name": head_repo},
    }


def _c001apk_jobs() -> list[dict[str, Any]]:
    return [
        {
            "id": 142536066224,
            "name": "Check Version",
            "status": "completed",
            "conclusion": "success",
            "runner_id": 1000009018,
            "runner_name": "GitHub Actions 1000009018",
            "steps": [{"name": "Compare version with upstream", "conclusion": "success"}],
        },
        {
            "id": 142536137880,
            "name": "Build iOS arm64 unsigned IPA",
            "status": "completed",
            "conclusion": "cancelled",
            "runner_id": 0,
            "runner_name": "",
            "steps": [],
        },
        {
            "id": 142540154557,
            "name": "Sign Android APKs in isolated job",
            "status": "completed",
            "conclusion": "success",
            "runner_id": 1000009027,
            "runner_name": "GitHub Actions 1000009027",
            "steps": [{"name": "Re-sign and verify release APKs", "conclusion": "success"}],
        },
        {
            "id": 142544962502,
            "name": "Create GitHub Release",
            "status": "completed",
            "conclusion": "skipped",
            "runner_id": None,
            "runner_name": None,
            "steps": [],
        },
    ]


class RerunRunnerShortageTests(unittest.TestCase):
    def test_workflow_watches_all_active_build_workflows(self) -> None:
        watched = _extract_watched_workflows(WORKFLOW_PATH)
        self.assertEqual(len(watched), len(set(watched)), "Duplicate workflow names in workflow_run.workflows")
        self.assertLessEqual(len(watched), 30, "GitHub Actions limits workflow_run.workflows to 30 entries")

        active_build_names = {
            _extract_workflow_name(path)
            for path in sorted((REPO_ROOT / ".github/workflows").glob("build-*.yml"))
        }
        self.assertEqual(set(watched), active_build_names)

    def test_c001apk_starved_ios_job_triggers_rerun_failed_jobs(self) -> None:
        repo = "helloshu/auto-builds"
        run = _base_c001apk_run()
        client = FakeGitHubClient(
            {
                "repos/helloshu/auto-builds/actions/workflows/1001/runs?per_page=15&branch=main": {
                    "workflow_runs": [run]
                },
                "repos/helloshu/auto-builds/actions/runs/46616846877/attempts/1/jobs?per_page=100&page=1": {
                    "total_count": 4,
                    "jobs": _c001apk_jobs(),
                },
                "repos/helloshu/auto-builds/check-runs/142536137880/annotations": [
                    {
                        "annotation_level": "failure",
                        "message": "The job was not acquired by Runner of type hosted even after multiple attempts",
                    },
                    {
                        "annotation_level": "notice",
                        "message": "Due to capacity constraints, jobs targeting macOS arm64 runners may experience longer queue times.",
                    },
                ],
            }
        )

        decision = mod.evaluate_run(client, repo, run, max_attempts=3)
        self.assertTrue(decision.should_rerun)
        self.assertEqual(
            decision.endpoint,
            "repos/helloshu/auto-builds/actions/runs/46616846877/rerun-failed-jobs",
        )
        self.assertEqual(len(decision.starved_jobs), 1)
        self.assertEqual(decision.starved_jobs[0].job_id, 142536137880)

    def test_vault_workflow_with_cleanup_transit_uses_full_rerun(self) -> None:
        repo = "helloshu/auto-builds"
        run = {
            "id": 50001,
            "name": "Build PassVault",
            "workflow_id": 2002,
            "status": "completed",
            "conclusion": "failure",
            "event": "schedule",
            "head_branch": "main",
            "run_attempt": 1,
            "created_at": "2026-12-01T10:00:00Z",
            "head_repository": {"full_name": repo},
        }
        jobs = [
            {
                "id": 901,
                "name": "prepare",
                "status": "completed",
                "conclusion": "success",
                "runner_id": 10,
                "runner_name": "GitHub Actions 10",
                "steps": [{"name": "prepare", "conclusion": "success"}],
            },
            {
                "id": 902,
                "name": "build-ios",
                "status": "completed",
                "conclusion": "cancelled",
                "runner_id": 0,
                "runner_name": "",
                "steps": [],
            },
            {
                "id": 903,
                "name": "sign-and-publish",
                "status": "completed",
                "conclusion": "failure",
                "runner_id": 11,
                "runner_name": "GitHub Actions 11",
                "steps": [
                    {"name": "Publish to private vault release", "conclusion": "success"},
                    {"name": "Enforce full build matrix completion", "conclusion": "failure"},
                ],
            },
            {
                "id": 904,
                "name": "cleanup-transit",
                "status": "completed",
                "conclusion": "success",
                "runner_id": 12,
                "runner_name": "GitHub Actions 12",
                "steps": [{"name": "Delete temporary encrypted transit artifacts", "conclusion": "success"}],
            },
        ]
        client = FakeGitHubClient(
            {
                "repos/helloshu/auto-builds/actions/workflows/2002/runs?per_page=15&branch=main": {
                    "workflow_runs": [run]
                },
                "repos/helloshu/auto-builds/actions/runs/50001/attempts/1/jobs?per_page=100&page=1": {
                    "total_count": 4,
                    "jobs": jobs,
                },
                "repos/helloshu/auto-builds/check-runs/902/annotations": [
                    {
                        "annotation_level": "failure",
                        "message": "The job was not acquired by Runner of type hosted even after multiple attempts",
                    }
                ],
            }
        )

        decision = mod.evaluate_run(client, repo, run, max_attempts=3)
        self.assertTrue(decision.should_rerun)
        self.assertEqual(decision.endpoint, "repos/helloshu/auto-builds/actions/runs/50001/rerun")

    def test_genuine_compile_failure_is_not_rerun(self) -> None:
        repo = "helloshu/auto-builds"
        run = _base_c001apk_run()
        jobs = _c001apk_jobs()
        jobs.append(
            {
                "id": 142536137879,
                "name": "Build (linux-x86_64)",
                "status": "completed",
                "conclusion": "failure",
                "runner_id": 1000009019,
                "runner_name": "GitHub Actions 1000009019",
                "steps": [{"name": "Install dependencies and build desktop release", "conclusion": "failure"}],
            }
        )
        client = FakeGitHubClient(
            {
                "repos/helloshu/auto-builds/actions/workflows/1001/runs?per_page=15&branch=main": {
                    "workflow_runs": [run]
                },
                "repos/helloshu/auto-builds/actions/runs/46616846877/attempts/1/jobs?per_page=100&page=1": {
                    "total_count": len(jobs),
                    "jobs": jobs,
                },
                "repos/helloshu/auto-builds/check-runs/142536137880/annotations": [
                    {
                        "annotation_level": "failure",
                        "message": "The job was not acquired by Runner of type hosted even after multiple attempts",
                    }
                ],
            }
        )

        decision = mod.evaluate_run(client, repo, run, max_attempts=3)
        self.assertFalse(decision.should_rerun)
        self.assertIn("unrelated non-starved job failure", decision.reason)

    def test_manual_cancellation_without_starvation_annotation_is_not_rerun(self) -> None:
        repo = "helloshu/auto-builds"
        run = _base_c001apk_run()
        run["conclusion"] = "cancelled"
        client = FakeGitHubClient(
            {
                "repos/helloshu/auto-builds/actions/workflows/1001/runs?per_page=15&branch=main": {
                    "workflow_runs": [run]
                },
                "repos/helloshu/auto-builds/actions/runs/46616846877/attempts/1/jobs?per_page=100&page=1": {
                    "total_count": 4,
                    "jobs": _c001apk_jobs(),
                },
                "repos/helloshu/auto-builds/check-runs/142536137880/annotations": [
                    {"annotation_level": "warning", "message": "The operation was canceled."}
                ],
            }
        )

        decision = mod.evaluate_run(client, repo, run, max_attempts=3)
        self.assertFalse(decision.should_rerun)
        self.assertIn("no 0-step hosted-runner starvation", decision.reason)

    def test_transient_attestation_tlog_500_triggers_rerun_failed_jobs(self) -> None:
        repo = "helloshu/auto-builds"
        run = {
            "id": 48760509294,
            "name": "DSH Go Auto Build",
            "workflow_id": 3003,
            "status": "completed",
            "conclusion": "failure",
            "event": "schedule",
            "head_branch": "main",
            "run_attempt": 1,
            "created_at": "2026-12-11T10:06:43Z",
            "head_repository": {"full_name": repo},
        }
        jobs = [
            {
                "id": 149898891343,
                "name": "Check Version",
                "status": "completed",
                "conclusion": "success",
                "runner_id": 1001,
                "runner_name": "GitHub Actions 1001",
                "steps": [{"name": "Compare version with upstream", "conclusion": "success"}],
            },
            {
                "id": 149899050201,
                "name": "Build Android APKs (arm64 + x64)",
                "status": "completed",
                "conclusion": "success",
                "runner_id": 1002,
                "runner_name": "GitHub Actions 1002",
                "steps": [{"name": "Upload Android signing inputs", "conclusion": "success"}],
            },
            {
                "id": 149914058777,
                "name": "Sign Android APKs in isolated job",
                "status": "completed",
                "conclusion": "success",
                "runner_id": 1003,
                "runner_name": "GitHub Actions 1003",
                "steps": [{"name": "Upload signed Android artifacts", "conclusion": "success"}],
            },
            {
                "id": 149914491102,
                "name": "Create GitHub Release",
                "status": "completed",
                "conclusion": "failure",
                "runner_id": 1004,
                "runner_name": "GitHub Actions 1004",
                "steps": [
                    {"name": "Download signed Android artifacts", "conclusion": "success"},
                    {"name": "Verify complete artifact manifest", "conclusion": "success"},
                    {"name": "Generate SHA256 checksums", "conclusion": "success"},
                    {"name": "Attest release artifacts", "conclusion": "failure"},
                    {"name": "Create GitHub Release", "conclusion": "skipped"},
                ],
            },
        ]
        client = FakeGitHubClient(
            {
                "repos/helloshu/auto-builds/actions/workflows/3003/runs?per_page=15&branch=main": {
                    "workflow_runs": [run]
                },
                "repos/helloshu/auto-builds/actions/runs/48760509294/attempts/1/jobs?per_page=100&page=1": {
                    "total_count": len(jobs),
                    "jobs": jobs,
                },
                "repos/helloshu/auto-builds/check-runs/149914491102/annotations": [
                    {
                        "annotation_level": "failure",
                        "message": "InternalError: error creating tlog entry - (500) unexpected result from transparency log",
                    }
                ],
            }
        )

        decision = mod.evaluate_run(client, repo, run, max_attempts=3)
        self.assertTrue(decision.should_rerun)
        self.assertEqual(
            decision.endpoint,
            "repos/helloshu/auto-builds/actions/runs/48760509294/rerun-failed-jobs",
        )
        self.assertEqual(len(decision.starved_jobs), 1)
        self.assertEqual(decision.starved_jobs[0].job_id, 149914491102)
        self.assertIn("transient attestation failed job(s)", decision.reason)

    def test_non_transient_attestation_input_error_is_not_rerun(self) -> None:
        repo = "helloshu/auto-builds"
        run = {
            "id": 48760509999,
            "name": "DSH Go Auto Build",
            "workflow_id": 3003,
            "status": "completed",
            "conclusion": "failure",
            "event": "schedule",
            "head_branch": "main",
            "run_attempt": 1,
            "created_at": "2026-12-11T10:06:43Z",
            "head_repository": {"full_name": repo},
        }
        jobs = [
            {
                "id": 149914491199,
                "name": "Create GitHub Release",
                "status": "completed",
                "conclusion": "failure",
                "runner_id": 1004,
                "runner_name": "GitHub Actions 1004",
                "steps": [
                    {"name": "Attest release artifacts", "conclusion": "failure"},
                    {"name": "Create GitHub Release", "conclusion": "skipped"},
                ],
            }
        ]
        client = FakeGitHubClient(
            {
                "repos/helloshu/auto-builds/actions/workflows/3003/runs?per_page=15&branch=main": {
                    "workflow_runs": [run]
                },
                "repos/helloshu/auto-builds/actions/runs/48760509999/attempts/1/jobs?per_page=100&page=1": {
                    "total_count": 1,
                    "jobs": jobs,
                },
                "repos/helloshu/auto-builds/check-runs/149914491199/annotations": [
                    {
                        "annotation_level": "failure",
                        "message": 'missing "id-token" permission. Please add "permissions: id-token: write"',
                    }
                ],
            }
        )

        decision = mod.evaluate_run(client, repo, run, max_attempts=3)
        self.assertFalse(decision.should_rerun)

    def test_transient_artifact_create_timeout_triggers_rerun_failed_jobs(self) -> None:
        repo = "helloshu/auto-builds"
        run = {
            "id": 49946457001,
            "name": "DSH Desktop Auto Build",
            "workflow_id": 4004,
            "status": "completed",
            "conclusion": "failure",
            "event": "schedule",
            "head_branch": "main",
            "run_attempt": 1,
            "created_at": "2026-12-17T00:59:16Z",
            "head_repository": {"full_name": repo},
        }
        jobs = [
            {
                "id": 153947310952,
                "name": "Check Version",
                "status": "completed",
                "conclusion": "success",
                "runner_id": 1001,
                "runner_name": "GitHub Actions 1001",
                "steps": [{"name": "Compare version with upstream", "conclusion": "success"}],
            },
            {
                "id": 153947404415,
                "name": "Build (linux-arm64)",
                "status": "completed",
                "conclusion": "success",
                "runner_id": 1002,
                "runner_name": "GitHub Actions 1002",
                "steps": [{"name": "Upload verified artifacts", "conclusion": "success"}],
            },
            {
                "id": 153947404432,
                "name": "Build (macos-universal)",
                "status": "completed",
                "conclusion": "failure",
                "runner_id": 1000009744,
                "runner_name": "GitHub Actions 1000009744",
                "steps": [
                    {"name": "Build unsigned universal DMG", "conclusion": "success"},
                    {"name": "Collect and verify platform artifacts", "conclusion": "success"},
                    {"name": "Upload verified artifacts", "conclusion": "failure"},
                    {"name": "Post Run actions/setup-node@49933ea5", "conclusion": "skipped"},
                    {"name": "Complete job", "conclusion": "success"},
                ],
            },
            {
                "id": 153966503456,
                "name": "Create GitHub Release",
                "status": "completed",
                "conclusion": "skipped",
                "runner_id": None,
                "runner_name": None,
                "steps": [],
            },
        ]
        client = FakeGitHubClient(
            {
                "repos/helloshu/auto-builds/actions/workflows/4004/runs?per_page=15&branch=main": {
                    "workflow_runs": [run]
                },
                "repos/helloshu/auto-builds/actions/runs/49946457001/attempts/1/jobs?per_page=100&page=1": {
                    "total_count": len(jobs),
                    "jobs": jobs,
                },
                "repos/helloshu/auto-builds/check-runs/153947404432/annotations": [
                    {
                        "annotation_level": "warning",
                        "message": "Node.js 20 is deprecated.",
                    },
                    {
                        "annotation_level": "failure",
                        "message": (
                            "Failed to CreateArtifact: Failed to make request after 5 attempts: "
                            "Request timeout: /twirp/github.actions.results.api.v1.ArtifactService/CreateArtifact"
                        ),
                    },
                    {
                        "annotation_level": "notice",
                        "message": "Due to capacity constraints, jobs targeting macOS arm64 runners may experience longer queue times.",
                    },
                ],
            }
        )

        decision = mod.evaluate_run(client, repo, run, max_attempts=3)
        self.assertTrue(decision.should_rerun)
        self.assertEqual(
            decision.endpoint,
            "repos/helloshu/auto-builds/actions/runs/49946457001/rerun-failed-jobs",
        )
        self.assertEqual(len(decision.starved_jobs), 1)
        self.assertEqual(decision.starved_jobs[0].job_id, 153947404432)
        self.assertIn("transient artifact transfer failed job(s)", decision.reason)

    def test_transient_artifact_unnamed_vault_step_with_cleanup_transit_uses_full_rerun(self) -> None:
        repo = "helloshu/auto-builds"
        run = {
            "id": 50002,
            "name": "Build PassVault",
            "workflow_id": 2002,
            "status": "completed",
            "conclusion": "failure",
            "event": "schedule",
            "head_branch": "main",
            "run_attempt": 1,
            "created_at": "2026-12-17T02:00:00Z",
            "head_repository": {"full_name": repo},
        }
        jobs = [
            {
                "id": 911,
                "name": "build-android",
                "status": "completed",
                "conclusion": "failure",
                "runner_id": 10,
                "runner_name": "GitHub Actions 10",
                "steps": [
                    {
                        "name": "Run actions/upload-artifact@cf430e030ddbb5b0abf93d22962f4752f3646cd9",
                        "conclusion": "failure",
                    }
                ],
            },
            {
                "id": 912,
                "name": "sign-and-publish",
                "status": "completed",
                "conclusion": "failure",
                "runner_id": 11,
                "runner_name": "GitHub Actions 11",
                "steps": [
                    {"name": "Enforce full build matrix completion", "conclusion": "failure"},
                ],
            },
            {
                "id": 913,
                "name": "cleanup-transit",
                "status": "completed",
                "conclusion": "success",
                "runner_id": 12,
                "runner_name": "GitHub Actions 12",
                "steps": [{"name": "Delete temporary encrypted transit artifacts", "conclusion": "success"}],
            },
        ]
        client = FakeGitHubClient(
            {
                "repos/helloshu/auto-builds/actions/workflows/2002/runs?per_page=15&branch=main": {
                    "workflow_runs": [run]
                },
                "repos/helloshu/auto-builds/actions/runs/50002/attempts/1/jobs?per_page=100&page=1": {
                    "total_count": len(jobs),
                    "jobs": jobs,
                },
                "repos/helloshu/auto-builds/check-runs/911/annotations": [
                    {
                        "annotation_level": "failure",
                        "message": "Failed to FinalizeArtifact: Failed to make request after 5 attempts: Failed request: (503) Service Unavailable",
                    }
                ],
            }
        )

        decision = mod.evaluate_run(client, repo, run, max_attempts=3)
        self.assertTrue(decision.should_rerun)
        self.assertEqual(decision.endpoint, "repos/helloshu/auto-builds/actions/runs/50002/rerun")

    def test_transient_artifact_download_429_triggers_rerun_failed_jobs(self) -> None:
        repo = "helloshu/auto-builds"
        run = {
            "id": 50003,
            "name": "DSH Desktop Auto Build",
            "workflow_id": 4004,
            "status": "completed",
            "conclusion": "failure",
            "event": "schedule",
            "head_branch": "main",
            "run_attempt": 1,
            "created_at": "2026-12-17T03:00:00Z",
            "head_repository": {"full_name": repo},
        }
        jobs = [
            {
                "id": 921,
                "name": "Create GitHub Release",
                "status": "completed",
                "conclusion": "failure",
                "runner_id": 15,
                "runner_name": "GitHub Actions 15",
                "steps": [
                    {"name": "Download all artifacts", "conclusion": "failure"},
                    {"name": "Verify complete artifact manifest", "conclusion": "skipped"},
                ],
            }
        ]
        client = FakeGitHubClient(
            {
                "repos/helloshu/auto-builds/actions/workflows/4004/runs?per_page=15&branch=main": {
                    "workflow_runs": [run]
                },
                "repos/helloshu/auto-builds/actions/runs/50003/attempts/1/jobs?per_page=100&page=1": {
                    "total_count": 1,
                    "jobs": jobs,
                },
                "repos/helloshu/auto-builds/check-runs/921/annotations": [
                    {
                        "annotation_level": "failure",
                        "message": (
                            "Failed to ListArtifacts: Retry wait of 65000 ms would exceed the maximum total retry wait "
                            "of 60000 ms: Failed request: (429) Too Many Requests"
                        ),
                    }
                ],
            }
        )

        decision = mod.evaluate_run(client, repo, run, max_attempts=3)
        self.assertTrue(decision.should_rerun)
        self.assertEqual(decision.endpoint, "repos/helloshu/auto-builds/actions/runs/50003/rerun-failed-jobs")

    def test_non_transient_artifact_errors_are_not_rerun(self) -> None:
        repo = "helloshu/auto-builds"
        non_transient_messages = [
            "No files were found with the provided path: dsh-src/release-assets/*. No artifacts will be uploaded.",
            "Failed to CreateArtifact: Received non-retryable error: Failed request: (409) Conflict: an artifact with this name already exists on the workflow run",
            "Artifact storage quota has been hit. Unable to upload any new artifacts.",
            "Computed digest does not match expected digest for artifact release-macos-universal",
        ]
        for idx, message in enumerate(non_transient_messages, start=1):
            run_id = 50100 + idx
            job_id = 950 + idx
            run = {
                "id": run_id,
                "name": "DSH Desktop Auto Build",
                "workflow_id": 4004,
                "status": "completed",
                "conclusion": "failure",
                "event": "schedule",
                "head_branch": "main",
                "run_attempt": 1,
                "created_at": "2026-12-17T04:00:00Z",
                "head_repository": {"full_name": repo},
            }
            jobs = [
                {
                    "id": job_id,
                    "name": "Build (macos-universal)",
                    "status": "completed",
                    "conclusion": "failure",
                    "runner_id": 20,
                    "runner_name": "GitHub Actions 20",
                    "steps": [{"name": "Upload verified artifacts", "conclusion": "failure"}],
                }
            ]
            client = FakeGitHubClient(
                {
                    "repos/helloshu/auto-builds/actions/workflows/4004/runs?per_page=15&branch=main": {
                        "workflow_runs": [run]
                    },
                    f"repos/helloshu/auto-builds/actions/runs/{run_id}/attempts/1/jobs?per_page=100&page=1": {
                        "total_count": 1,
                        "jobs": jobs,
                    },
                    f"repos/helloshu/auto-builds/check-runs/{job_id}/annotations": [
                        {"annotation_level": "failure", "message": message}
                    ],
                }
            )
            with self.subTest(message=message):
                decision = mod.evaluate_run(client, repo, run, max_attempts=3)
                self.assertFalse(decision.should_rerun)

    def test_all_workflow_artifact_steps_are_recognized(self) -> None:
        for path in sorted((REPO_ROOT / ".github/workflows").glob("build-*.yml")):
            lines = path.read_text(encoding="utf-8").splitlines()
            for idx, line in enumerate(lines):
                if "actions/upload-artifact@" not in line and "actions/download-artifact@" not in line:
                    continue
                if re.match(r"^\s*-\s*uses:", line):
                    action_ref = line.split("uses:", 1)[1].split("#", 1)[0].strip()
                    step_name = f"Run {action_ref}"
                else:
                    step_name = ""
                    for back in range(idx - 1, max(-1, idx - 5), -1):
                        m = re.match(r"^\s*-\s*name:\s*(.+?)\s*$", lines[back])
                        if m:
                            step_name = m.group(1).strip().strip("'\"")
                            break
                self.assertTrue(
                    mod.is_artifact_transfer_step_name(step_name),
                    f"Unrecognized artifact step name {step_name!r} in {path.name}:{idx + 1}",
                )

    def test_max_attempts_and_superseding_and_untrusted_guards(self) -> None:
        repo = "helloshu/auto-builds"
        capped = _base_c001apk_run(attempt=3)
        self.assertFalse(mod.evaluate_run(FakeGitHubClient({}), repo, capped, max_attempts=3).should_rerun)

        pr_run = _base_c001apk_run(event="pull_request")
        self.assertFalse(mod.evaluate_run(FakeGitHubClient({}), repo, pr_run, max_attempts=3).should_rerun)

        fork_run = _base_c001apk_run(head_repo="attacker/auto-builds")
        self.assertFalse(mod.evaluate_run(FakeGitHubClient({}), repo, fork_run, max_attempts=3).should_rerun)

        superseded_run = _base_c001apk_run()
        newer_run = {
            "id": 46616899999,
            "status": "completed",
            "conclusion": "success",
            "created_at": "2026-12-01T10:30:00Z",
        }
        client = FakeGitHubClient(
            {
                "repos/helloshu/auto-builds/actions/workflows/1001/runs?per_page=15&branch=main": {
                    "workflow_runs": [newer_run, superseded_run]
                }
            }
        )
        decision = mod.evaluate_run(client, repo, superseded_run, max_attempts=3)
        self.assertFalse(decision.should_rerun)
        self.assertIn("superseded", decision.reason)

    def test_transient_release_unicorn_html_triggers_rerun_failed_jobs(self) -> None:
        repo = "helloshu/auto-builds"
        run = {
            "id": 51470337670,
            "name": "DSH Go Auto Build",
            "workflow_id": 3003,
            "status": "completed",
            "conclusion": "failure",
            "event": "schedule",
            "head_branch": "main",
            "run_attempt": 1,
            "created_at": "2026-12-24T00:09:55Z",
            "head_repository": {"full_name": repo},
        }
        jobs = [
            {
                "id": 159057615888,
                "name": "Check Version",
                "status": "completed",
                "conclusion": "success",
                "runner_id": 1001,
                "runner_name": "GitHub Actions 1001",
                "steps": [{"name": "Compare version with upstream", "conclusion": "success"}],
            },
            {
                "id": 159057710434,
                "name": "Build Android APKs (arm64 + x64)",
                "status": "completed",
                "conclusion": "success",
                "runner_id": 1002,
                "runner_name": "GitHub Actions 1002",
                "steps": [{"name": "Upload Android signing inputs", "conclusion": "success"}],
            },
            {
                "id": 159071781138,
                "name": "Sign Android APKs in isolated job",
                "status": "completed",
                "conclusion": "success",
                "runner_id": 1003,
                "runner_name": "GitHub Actions 1003",
                "steps": [{"name": "Upload signed Android artifacts", "conclusion": "success"}],
            },
            {
                "id": 159072231681,
                "name": "Create GitHub Release",
                "status": "completed",
                "conclusion": "failure",
                "runner_id": 1004,
                "runner_name": "GitHub Actions 1004",
                "steps": [
                    {"name": "Download signed Android artifacts", "conclusion": "success"},
                    {"name": "Download source archive", "conclusion": "success"},
                    {"name": "Verify complete artifact manifest", "conclusion": "success"},
                    {"name": "Generate SHA256 checksums", "conclusion": "success"},
                    {"name": "Attest release artifacts", "conclusion": "success"},
                    {"name": "Create GitHub Release", "conclusion": "failure"},
                    {"name": "Complete job", "conclusion": "success"},
                ],
            },
        ]
        unicorn_html = (
            "<!DOCTYPE html>\r\n"
            "<html>\r\n"
            "  <head>\r\n"
            "    <title>Unicorn! &middot; GitHub</title>\r\n"
            "    <style>body { font-weight: 200; width: 600px; }</style>\r\n"
            "  </head>\r\n"
            "  <body><div class=\"container\"><img width=\"200\" src=\"data:image/png;base64,iVBORw0KGgo=\"></div></body>\r\n"
            "</html>"
        )
        client = FakeGitHubClient(
            {
                "repos/helloshu/auto-builds/actions/workflows/3003/runs?per_page=15&branch=main": {
                    "workflow_runs": [run]
                },
                "repos/helloshu/auto-builds/actions/runs/51470337670/attempts/1/jobs?per_page=100&page=1": {
                    "total_count": len(jobs),
                    "jobs": jobs,
                },
                "repos/helloshu/auto-builds/check-runs/159072231681/annotations": [
                    {
                        "annotation_level": "warning",
                        "message": "Node.js 20 is deprecated.",
                    },
                    {
                        "annotation_level": "failure",
                        "message": unicorn_html,
                    },
                ],
            }
        )

        decision = mod.evaluate_run(client, repo, run, max_attempts=3)
        self.assertTrue(decision.should_rerun)
        self.assertEqual(
            decision.endpoint,
            "repos/helloshu/auto-builds/actions/runs/51470337670/rerun-failed-jobs",
        )
        self.assertEqual(len(decision.starved_jobs), 1)
        self.assertEqual(decision.starved_jobs[0].job_id, 159072231681)
        self.assertIn("Unicorn", decision.starved_jobs[0].annotation)
        self.assertLess(len(decision.starved_jobs[0].annotation), 120)
        self.assertIn("transient release publish failed job(s)", decision.reason)

    def test_transient_release_5xx_and_socket_errors_trigger_rerun_failed_jobs(self) -> None:
        repo = "helloshu/auto-builds"
        transient_messages = [
            "Failed to upload release asset dsh-go-2.3.3-source.tar.gz. received status code 502\nBad Gateway",
            "Request failed with status 503 Service Unavailable",
            "TypeError: fetch failed: UND_ERR_SOCKET: other side closed",
            "Failed to finalize release (429) Too Many Requests",
        ]
        for idx, message in enumerate(transient_messages, start=1):
            run_id = 51500 + idx
            job_id = 1950 + idx
            run = {
                "id": run_id,
                "name": "DSH Go Auto Build",
                "workflow_id": 3003,
                "status": "completed",
                "conclusion": "failure",
                "event": "schedule",
                "head_branch": "main",
                "run_attempt": 1,
                "created_at": "2026-12-24T01:00:00Z",
                "head_repository": {"full_name": repo},
            }
            jobs = [
                {
                    "id": job_id,
                    "name": "Create GitHub Release",
                    "status": "completed",
                    "conclusion": "failure",
                    "runner_id": 25,
                    "runner_name": "GitHub Actions 25",
                    "steps": [{"name": "Create GitHub Release", "conclusion": "failure"}],
                }
            ]
            client = FakeGitHubClient(
                {
                    "repos/helloshu/auto-builds/actions/workflows/3003/runs?per_page=15&branch=main": {
                        "workflow_runs": [run]
                    },
                    f"repos/helloshu/auto-builds/actions/runs/{run_id}/attempts/1/jobs?per_page=100&page=1": {
                        "total_count": 1,
                        "jobs": jobs,
                    },
                    f"repos/helloshu/auto-builds/check-runs/{job_id}/annotations": [
                        {"annotation_level": "failure", "message": message}
                    ],
                }
            )
            with self.subTest(message=message):
                decision = mod.evaluate_run(client, repo, run, max_attempts=3)
                self.assertTrue(decision.should_rerun)
                self.assertEqual(
                    decision.endpoint,
                    f"repos/helloshu/auto-builds/actions/runs/{run_id}/rerun-failed-jobs",
                )

    def test_non_transient_release_errors_are_not_rerun(self) -> None:
        repo = "helloshu/auto-builds"
        non_transient_cases = [
            [{"annotation_level": "failure", "message": "⚠️  Pattern 'artifacts/**/*' does not match any files."}],
            [{"annotation_level": "failure", "message": "Validation Failed: already_exists (422)"}],
            [{"annotation_level": "failure", "message": "SHA-256 mismatch for release asset 123 (app.apk)"}],
            [{"annotation_level": "failure", "message": "Resource not accessible by integration (403)"}],
            [
                {
                    "annotation_level": "failure",
                    "message": "Release 495432880 is missing uploaded asset IDs 931388759 after refresh. Verify the inventory before rerunning.",
                }
            ],
            [
                {
                    "annotation_level": "failure",
                    "message": "Tag creation for dsh-go-v2.3.3 is blocked by repository rules.",
                }
            ],
            [
                {"annotation_level": "failure", "message": "HTTP 422 Validation Failed"},
                {"annotation_level": "failure", "message": "502 Bad Gateway"},
            ],
        ]
        for idx, annotations in enumerate(non_transient_cases, start=1):
            run_id = 51600 + idx
            job_id = 2050 + idx
            run = {
                "id": run_id,
                "name": "DSH Go Auto Build",
                "workflow_id": 3003,
                "status": "completed",
                "conclusion": "failure",
                "event": "schedule",
                "head_branch": "main",
                "run_attempt": 1,
                "created_at": "2026-12-24T01:30:00Z",
                "head_repository": {"full_name": repo},
            }
            jobs = [
                {
                    "id": job_id,
                    "name": "Create GitHub Release",
                    "status": "completed",
                    "conclusion": "failure",
                    "runner_id": 26,
                    "runner_name": "GitHub Actions 26",
                    "steps": [{"name": "Create GitHub Release", "conclusion": "failure"}],
                }
            ]
            client = FakeGitHubClient(
                {
                    "repos/helloshu/auto-builds/actions/workflows/3003/runs?per_page=15&branch=main": {
                        "workflow_runs": [run]
                    },
                    f"repos/helloshu/auto-builds/actions/runs/{run_id}/attempts/1/jobs?per_page=100&page=1": {
                        "total_count": 1,
                        "jobs": jobs,
                    },
                    f"repos/helloshu/auto-builds/check-runs/{job_id}/annotations": annotations,
                }
            )
            with self.subTest(annotations=annotations):
                decision = mod.evaluate_run(client, repo, run, max_attempts=3)
                self.assertFalse(decision.should_rerun)

    def test_all_workflow_release_steps_are_recognized(self) -> None:
        for path in sorted((REPO_ROOT / ".github/workflows").glob("build-*.yml")):
            lines = path.read_text(encoding="utf-8").splitlines()
            for idx, line in enumerate(lines):
                if "softprops/action-gh-release@" not in line:
                    continue
                if re.match(r"^\s*-\s*uses:", line):
                    action_ref = line.split("uses:", 1)[1].split("#", 1)[0].strip()
                    step_name = f"Run {action_ref}"
                else:
                    step_name = ""
                    for back in range(idx - 1, max(-1, idx - 5), -1):
                        m = re.match(r"^\s*-\s*name:\s*(.+?)\s*$", lines[back])
                        if m:
                            step_name = m.group(1).strip().strip("'\"")
                            break
                self.assertTrue(
                    mod.is_release_publish_step_name(step_name),
                    f"Unrecognized release step name {step_name!r} in {path.name}:{idx + 1}",
                )

    def test_urllib_client_retries_remote_disconnected_on_get(self) -> None:
        client = mod.UrllibGitHubClient("test-token")
        calls = 0

        class FakeResp:
            status = 200

            def read(self) -> bytes:
                return b'{"ok": true}'

            def __enter__(self) -> FakeResp:
                return self

            def __exit__(self, exc_type, exc, tb) -> bool:
                return False

        def fake_urlopen(req, timeout=30):
            nonlocal calls
            calls += 1
            if calls == 1:
                raise http.client.RemoteDisconnected("Remote end closed connection without response")
            return FakeResp()

        with (
            mock.patch.object(mod.urllib.request, "urlopen", side_effect=fake_urlopen),
            mock.patch.object(mod.time, "sleep") as mock_sleep,
        ):
            payload = client.get_json("repos/helloshu/auto-builds/actions/runs/1")

        self.assertEqual(payload, {"ok": True})
        self.assertEqual(calls, 2)
        mock_sleep.assert_called_once_with(2.0)


if __name__ == "__main__":
    unittest.main()
