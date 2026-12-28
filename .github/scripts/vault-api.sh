#!/usr/bin/env bash
# Private vault coordinator: version resolution, patch idempotence precheck,
# deduplicated private Issue reporting, and Draft Release asset management.
#
# Subcommands:
#   vault-api.sh prepare <target-id>
#   vault-api.sh run-prepare <target-id>
#   vault-api.sh report-issue <target-id> <summary> <log-file>
#   vault-api.sh publish-release [--keep-draft] <resolved-env> <notes-file> <assets-dir>

set -euo pipefail

PY_BIN="python3"
command -v "${PY_BIN}" >/dev/null 2>&1 || PY_BIN="python"

"${PY_BIN}" - "$@" <<'PY'
import base64
import hashlib
import http.client
import json
import os
from pathlib import Path
import re
import shlex
import shutil
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

MAX_ASSET_BYTES = 2147483648  # 2 GiB GitHub Release single-asset limit
TRANSIENT_HTTP_CODES = (408, 429, 500, 502, 503, 504)
TRANSIENT_NET_ERRORS = (urllib.error.URLError, http.client.HTTPException, OSError)


def mask(value: str) -> None:
    val = value.strip()
    if len(val) >= 3:
        print(f"::add-mask::{val}", flush=True)


def parse_env_file(path: Path) -> dict[str, str]:
    values: dict[str, str] = {}
    for raw_line in path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, rhs = line.split("=", 1)
        tokens = shlex.split(rhs, comments=True)
        values[key.strip()] = tokens[0] if len(tokens) == 1 else " ".join(tokens)
    return values


def gh_request(
    method: str,
    url: str,
    token: str | None = None,
    data: bytes | dict | None = None,
    content_type: str = "application/json",
    allow_404: bool = False,
    retries: int = 4,
):
    headers = {
        "Accept": "application/vnd.github+json",
        "X-GitHub-Api-Version": "2022-11-28",
        "User-Agent": "auto-builds-vault-coordinator",
    }
    if token:
        headers["Authorization"] = f"Bearer {token}"
    body = None
    if isinstance(data, dict):
        body = json.dumps(data).encode("utf-8")
        headers["Content-Type"] = content_type
    elif isinstance(data, bytes):
        body = data
        headers["Content-Type"] = content_type
        headers["Content-Length"] = str(len(body))

    last_err = None
    for attempt in range(retries):
        req = urllib.request.Request(url, data=body, headers=headers, method=method)
        try:
            with urllib.request.urlopen(req, timeout=120) as resp:
                raw = resp.read()
                return json.loads(raw.decode("utf-8")) if raw else {}
        except urllib.error.HTTPError as err:
            if err.code == 404 and allow_404:
                return None
            detail = err.read().decode("utf-8", errors="replace")[:400]
            last_err = err
            if err.code in TRANSIENT_HTTP_CODES and attempt + 1 < retries:
                delay = 2 ** (attempt + 1)
                print(
                    f"[vault] transient HTTP {err.code} on {method} (attempt {attempt + 1}/{retries}); retrying in {delay}s...",
                    file=sys.stderr,
                    flush=True,
                )
                time.sleep(delay)
                continue
            raise RuntimeError(f"GitHub API {method} {url} failed with HTTP {err.code}: {detail}") from err
        except TRANSIENT_NET_ERRORS as err:
            last_err = err
            if attempt + 1 < retries:
                delay = 2 ** (attempt + 1)
                print(
                    f"[vault] transient network error on {method} (attempt {attempt + 1}/{retries}): "
                    f"{type(err).__name__}: {err}; retrying in {delay}s...",
                    file=sys.stderr,
                    flush=True,
                )
                time.sleep(delay)
                continue
            raise RuntimeError(f"Network error calling {url}: {err}") from err
    raise RuntimeError(f"Exhausted retries for {url}: {last_err}")


def semver_tuple(ver: str) -> tuple[int, ...]:
    clean = ver.strip().removeprefix("v").split("-", 1)[0]
    parts = clean.split(".")
    if not all(p.isdigit() for p in parts):
        return (0,)
    return tuple(int(p) for p in parts)


def clone_vault(vault_repo: str, vault_token: str, dest: Path, retries: int = 3) -> None:
    mask(vault_repo)
    dest.parent.mkdir(parents=True, exist_ok=True)
    basic = base64.b64encode(f"x-access-token:{vault_token}".encode("utf-8")).decode("ascii")
    mask(basic)
    for attempt in range(retries):
        if dest.exists():
            shutil.rmtree(dest)
        proc = subprocess.run(
            [
                "git",
                "-c",
                f"http.https://github.com/.extraheader=AUTHORIZATION: basic {basic}",
                "clone",
                "-q",
                "--depth=1",
                f"https://github.com/{vault_repo}.git",
                str(dest),
            ],
            capture_output=True,
            text=True,
        )
        if proc.returncode == 0:
            return
        if attempt + 1 < retries:
            delay = 2 ** (attempt + 1)
            print(
                f"[vault] git clone attempt {attempt + 1}/{retries} failed (rc={proc.returncode}); retrying in {delay}s...",
                file=sys.stderr,
                flush=True,
            )
            time.sleep(delay)
            continue
        stderr_tail = (proc.stderr or "").strip()[-400:]
        raise RuntimeError(f"Failed to clone vault repository (rc={proc.returncode}): {stderr_tail}")


def git_ls_remote(args: list[str], retries: int = 3) -> str:
    for attempt in range(retries):
        proc = subprocess.run(["git", "ls-remote", *args], capture_output=True, text=True)
        if proc.returncode == 0:
            return proc.stdout
        if attempt + 1 < retries:
            delay = 2 ** (attempt + 1)
            print(
                f"[vault] git ls-remote attempt {attempt + 1}/{retries} failed (rc={proc.returncode}); retrying in {delay}s...",
                file=sys.stderr,
                flush=True,
            )
            time.sleep(delay)
            continue
        stderr_tail = (proc.stderr or "").strip()[-400:]
        raise RuntimeError(f"git ls-remote failed (rc={proc.returncode}): {stderr_tail}")
    raise RuntimeError("Exhausted retries for git ls-remote")


def peel_remote_ref(repo_url: str, ref_input: str) -> str:
    if re.fullmatch(r"[0-9a-f]{40}", ref_input):
        return ref_input
    queries = (
        [ref_input]
        if ref_input == "HEAD" or ref_input.startswith("refs/")
        else [f"refs/tags/{ref_input}^{{}}", f"refs/tags/{ref_input}", f"refs/heads/{ref_input}"]
    )
    out = git_ls_remote([repo_url, *queries]).strip()
    if not out:
        raise RuntimeError(f"Unable to resolve upstream ref {ref_input!r}")
    lines = [ln.split() for ln in out.splitlines() if ln.strip()]
    for sha, rname in lines:
        if rname.endswith("^{}") and re.fullmatch(r"[0-9a-f]{40}", sha):
            return sha
    sha = lines[0][0]
    if not re.fullmatch(r"[0-9a-f]{40}", sha):
        raise RuntimeError(f"Invalid resolved commit SHA: {sha}")
    return sha


def resolve_upstream(cfg: dict[str, str], force_ref: str, public_token: str) -> tuple[str, str]:
    upstream_repo = cfg["UPSTREAM_REPO"]
    repo_url = f"https://github.com/{upstream_repo}.git"
    if force_ref:
        sha = peel_remote_ref(repo_url, force_ref)
        if re.fullmatch(r"[0-9a-f]{40}", force_ref):
            tag = f"{cfg.get('PINNED_TAG', 'manual')}-{sha[:8]}"
        elif force_ref == "HEAD":
            tag = f"head-{sha[:8]}"
        else:
            tag = force_ref.removeprefix("refs/tags/").removeprefix("refs/heads/").replace("/", "-")
        return tag, sha

    tag_regex = re.compile(cfg.get("TAG_REGEX", r"^v?[0-9]+\.[0-9]+\.[0-9]+$"))
    candidate_tag = ""
    rel = gh_request(
        "GET",
        f"https://api.github.com/repos/{upstream_repo}/releases/latest",
        token=public_token or None,
        allow_404=True,
    )
    if rel and isinstance(rel.get("tag_name"), str):
        t = rel["tag_name"].strip()
        if tag_regex.fullmatch(t):
            candidate_tag = t

    if not candidate_tag:
        raw_tags = git_ls_remote(["--tags", "--refs", repo_url])
        matched = []
        for line in raw_tags.splitlines():
            parts = line.split()
            if len(parts) == 2 and parts[1].startswith("refs/tags/"):
                t = parts[1].removeprefix("refs/tags/")
                if tag_regex.fullmatch(t):
                    matched.append(t)
        if matched:
            if all(re.match(r"^v?[0-9]+\.", x) for x in matched):
                matched.sort(key=semver_tuple)
            else:
                matched.sort()
            candidate_tag = matched[-1]

    min_ver = cfg.get("MIN_VERSION", "")
    min_tag = cfg.get("MIN_TAG", "")
    if candidate_tag:
        if min_ver and semver_tuple(candidate_tag) < semver_tuple(min_ver):
            candidate_tag = ""
        elif min_tag and candidate_tag < min_tag:
            candidate_tag = ""

    if candidate_tag:
        pinned_tag = cfg.get("PINNED_TAG", "")
        pinned_sha = cfg.get("PINNED_SHA", "")
        if candidate_tag == pinned_tag and re.fullmatch(r"[0-9a-f]{40}", pinned_sha):
            return candidate_tag, pinned_sha
        return candidate_tag, peel_remote_ref(repo_url, candidate_tag)

    if cfg.get("TRACK_MODE") == "release_or_pinned":
        pinned_sha = cfg.get("PINNED_SHA", "")
        pinned_tag = cfg.get("PINNED_TAG", "")
        if re.fullmatch(r"[0-9a-f]{40}", pinned_sha) and pinned_tag:
            return pinned_tag, pinned_sha

    raise RuntimeError("Could not determine a valid upstream release or pinned commit")


def upsert_private_issue(vault_repo: str, vault_token: str, target_id: str, summary: str, detail: str) -> None:
    title = f"[Precheck] {target_id}: {summary}"
    issues = gh_request(
        "GET",
        f"https://api.github.com/repos/{vault_repo}/issues?state=open&per_page=50",
        token=vault_token,
    )
    run_url = (
        f"https://github.com/{os.environ.get('GITHUB_REPOSITORY', '')}/actions/runs/"
        f"{os.environ.get('GITHUB_RUN_ID', '')}"
    )
    body = (
        f"Automated precheck alert for target `{target_id}`.\n\n"
        f"- Summary: {summary}\n"
        f"- Workflow run: {run_url}\n\n"
        f"```text\n{detail[-3500:]}\n```\n"
    )
    existing = next((i for i in issues if "pull_request" not in i and i.get("title") == title), None)
    if existing:
        gh_request(
            "POST",
            f"https://api.github.com/repos/{vault_repo}/issues/{existing['number']}/comments",
            token=vault_token,
            data={"body": body},
        )
        print(f"[vault] updated existing private alert issue #{existing['number']}")
    else:
        created = gh_request(
            "POST",
            f"https://api.github.com/repos/{vault_repo}/issues",
            token=vault_token,
            data={"title": title, "body": body},
        )
        print(f"[vault] opened private alert issue #{created.get('number')}")


def clean_starter_assets(vault_repo: str, vault_token: str, release: dict) -> list[dict]:
    healthy = []
    for asset in release.get("assets", []):
        if asset.get("state") == "starter":
            gh_request(
                "DELETE",
                f"https://api.github.com/repos/{vault_repo}/releases/assets/{asset['id']}",
                token=vault_token,
                allow_404=True,
            )
        else:
            healthy.append(asset)
    return healthy


def find_or_create_draft(
    vault_repo: str, vault_token: str, release_tag: str, title: str, body: str
) -> dict:
    enc_tag = urllib.parse.quote(release_tag, safe="")
    rel = gh_request(
        "GET",
        f"https://api.github.com/repos/{vault_repo}/releases/tags/{enc_tag}",
        token=vault_token,
        allow_404=True,
    )
    if rel:
        clean_starter_assets(vault_repo, vault_token, rel)
        return rel

    # Draft releases do not have a git tag ref yet, so scan recent releases by tag_name/name.
    releases = gh_request(
        "GET",
        f"https://api.github.com/repos/{vault_repo}/releases?per_page=50",
        token=vault_token,
    )
    for item in releases:
        if item.get("draft") and item.get("tag_name") == release_tag:
            clean_starter_assets(vault_repo, vault_token, item)
            return item

    for item in releases:
        if (
            item.get("draft")
            and (item.get("tag_name") or "").startswith("untagged-")
            and item.get("name") == title
        ):
            healed = gh_request(
                "PATCH",
                f"https://api.github.com/repos/{vault_repo}/releases/{item['id']}",
                token=vault_token,
                data={
                    "tag_name": release_tag,
                    "name": title,
                    "draft": True,
                },
            )
            clean_starter_assets(vault_repo, vault_token, healed)
            return healed

    return gh_request(
        "POST",
        f"https://api.github.com/repos/{vault_repo}/releases",
        token=vault_token,
        data={
            "tag_name": release_tag,
            "name": title,
            "body": body,
            "draft": True,
            "prerelease": False,
        },
    )


def write_gh_output(pairs: dict[str, str]) -> None:
    out_path = os.environ.get("GITHUB_OUTPUT")
    if not out_path:
        return
    with open(out_path, "a", encoding="utf-8") as fh:
        for k, v in pairs.items():
            fh.write(f"{k}={v}\n")


def cmd_prepare(target_id: str) -> None:
    vault_repo = os.environ.get("VAULT_REPO", "").strip()
    vault_token = os.environ.get("VAULT_TOKEN", "").strip()
    if not vault_repo or not vault_token:
        raise SystemExit("ERROR: VAULT_REPO and VAULT_TOKEN secrets must be configured on this repository")
    public_token = os.environ.get("GITHUB_TOKEN", "").strip()
    force_ref = os.environ.get("FORCE_REF", "").strip()
    platforms = os.environ.get("PLATFORMS", "all").strip()
    publish_release = os.environ.get("PUBLISH_RELEASE", "true").lower() == "true"
    event_name = os.environ.get("GITHUB_EVENT_NAME", "")

    runner_temp = Path(os.environ.get("RUNNER_TEMP", "/tmp")).resolve()
    vault_dir = runner_temp / "vault"
    clone_vault(vault_repo, vault_token, vault_dir)

    target_dir = vault_dir / target_id
    cfg = parse_env_file(target_dir / "source.env")
    for field in ("UPSTREAM_REPO", "DISPLAY_NAME", "ANDROID_REPO", "IOS_REPO"):
        if cfg.get(field):
            mask(cfg[field])
    for field in ("APP_PACKAGE_ID", "MASK_WORDS"):
        for w in cfg.get(field, "").replace(",", " ").split():
            mask(w)

    upstream_tag, upstream_sha = resolve_upstream(cfg, force_ref, public_token)
    release_tag = f"{target_id}-{upstream_tag}"

    enc_tag = urllib.parse.quote(release_tag, safe="")
    existing_rel = gh_request(
        "GET",
        f"https://api.github.com/repos/{vault_repo}/releases/tags/{enc_tag}",
        token=vault_token,
        allow_404=True,
    )
    if existing_rel and not existing_rel.get("draft") and event_name == "schedule" and not force_ref:
        print(f"[vault] release {release_tag} already published; skipping scheduled build")
        write_gh_output({"should_skip": "true", "release_tag": release_tag, "upstream_sha": upstream_sha})
        return

    # 1. Run private vault unit test suite
    subprocess.run(
        [sys.executable, "-m", "unittest", "discover", "-s", str(vault_dir / "tests"), "-v"],
        check=True,
    )

    # 2. Fetch pinned SHA + two-pass binary diff idempotence precheck
    precheck_src = runner_temp / "precheck-src"
    try:
        proc = subprocess.run(
            [
                "bash",
                str(vault_dir / "scripts/prepare-upstream.sh"),
                str(target_dir),
                str(precheck_src),
                "--sha",
                upstream_sha,
                "--tag",
                upstream_tag,
                "--verify-idempotent",
            ],
            text=True,
            capture_output=True,
            check=True,
        )
        print(proc.stdout, end="")

        android_sha = ""
        android_resolver = target_dir / "scripts/resolve-android-ref.py"
        if android_resolver.is_file() and ("all" in platforms or "android" in platforms):
            res_proc = subprocess.run(
                [
                    sys.executable,
                    str(android_resolver),
                    upstream_tag,
                    "--repository",
                    f"https://github.com/{cfg['ANDROID_REPO']}.git",
                ],
                text=True,
                capture_output=True,
                check=True,
            )
            android_sha = res_proc.stdout.strip()

        flag_verifier = target_dir / "scripts/verify-build-flags.py"
        if flag_verifier.is_file():
            subprocess.run(
                [sys.executable, str(flag_verifier), str(precheck_src)],
                text=True,
                capture_output=True,
                check=True,
            )
    except subprocess.CalledProcessError as err:
        combined = (err.stdout or "") + "\n" + (err.stderr or "")
        print(combined, file=sys.stderr)
        upsert_private_issue(
            vault_repo,
            vault_token,
            target_id,
            f"patch/ref precheck failed at {upstream_tag} ({upstream_sha[:8]})",
            combined,
        )
        raise SystemExit(1)

    # 3. Create clean patched source archive before any compiler touches the tree
    src_out = runner_temp / "src-out"
    if src_out.exists():
        shutil.rmtree(src_out)
    src_out.mkdir(parents=True)
    src_tar_name = f"{cfg['DISPLAY_NAME']}-{upstream_tag}-source.tar.gz"
    subprocess.run(
        [
            "bash",
            str(vault_dir / "scripts/make-source-tarball.sh"),
            str(precheck_src),
            str(src_out / src_tar_name),
        ],
        check=True,
    )

    # 4. Prepare Draft Release in private vault when publishing is enabled
    release_id = ""
    if publish_release:
        notes_text = (target_dir / "notes.md").read_text(encoding="utf-8")
        draft = find_or_create_draft(
            vault_repo,
            vault_token,
            release_tag,
            f"{cfg['DISPLAY_NAME']} {upstream_tag}",
            notes_text,
        )
        release_id = str(draft["id"])

    # 5. Stage transit kit
    kit_dir = runner_temp / "kit"
    if kit_dir.exists():
        shutil.rmtree(kit_dir)
    shutil.copytree(vault_dir / "scripts", kit_dir / "scripts")
    shutil.copytree(target_dir, kit_dir / "target")

    resolved = dict(cfg)
    resolved.update(
        {
            "TARGET_ID": target_id,
            "UPSTREAM_TAG": upstream_tag,
            "UPSTREAM_SHA": upstream_sha,
            "UPSTREAM_URL": f"https://github.com/{cfg['UPSTREAM_REPO']}.git",
            "ANDROID_SHA": android_sha,
            "RELEASE_TAG": release_tag,
            "RELEASE_ID": release_id,
        }
    )
    lines = [f"{k}={shlex.quote(str(v))}" for k, v in sorted(resolved.items())]
    (kit_dir / "resolved.env").write_text("\n".join(lines) + "\n", encoding="utf-8")

    write_gh_output(
        {
            "should_skip": "false",
            "target_id": target_id,
            "upstream_tag": upstream_tag,
            "upstream_sha": upstream_sha,
            "release_tag": release_tag,
        }
    )
    print(f"[vault] prepared target={target_id} release_tag={release_tag} sha={upstream_sha[:12]}")


def cmd_run_prepare(target_id: str) -> None:
    vault_repo = os.environ.get("VAULT_REPO", "").strip()
    vault_token = os.environ.get("VAULT_TOKEN", "").strip()
    if not vault_repo or not vault_token:
        raise SystemExit("ERROR: VAULT_REPO and VAULT_TOKEN secrets must be configured on this repository")

    runner_temp = Path(os.environ.get("RUNNER_TEMP", "/tmp")).resolve()
    vault_dir = runner_temp / "vault"
    clone_vault(vault_repo, vault_token, vault_dir)

    target_dir = vault_dir / target_id
    source_env = target_dir / "source.env"
    if not source_env.is_file():
        raise SystemExit(f"ERROR: target configuration missing in vault for {target_id}")
    cfg = parse_env_file(source_env)
    for field in ("UPSTREAM_REPO", "DISPLAY_NAME", "ANDROID_REPO", "IOS_REPO"):
        if cfg.get(field):
            mask(cfg[field])
    for field in ("APP_PACKAGE_ID", "MASK_WORDS"):
        for w in cfg.get(field, "").replace(",", " ").split():
            mask(w)

    subprocess.run(
        [sys.executable, "-m", "unittest", "discover", "-s", str(vault_dir / "tests"), "-v"],
        check=True,
    )

    prep_script = target_dir / "scripts" / "prepare-target.sh"
    if not prep_script.is_file():
        raise SystemExit(f"ERROR: missing prepare-target.sh hook for {target_id}")
    proc = subprocess.run(["bash", str(prep_script), str(vault_dir), target_id])
    if proc.returncode != 0:
        raise SystemExit(proc.returncode)


def cmd_report_issue(target_id: str, summary: str, log_file_str: str) -> None:
    vault_repo = os.environ["VAULT_REPO"].strip()
    vault_token = os.environ["VAULT_TOKEN"].strip()
    mask(vault_repo)
    detail = Path(log_file_str).read_text(encoding="utf-8", errors="replace")
    upsert_private_issue(vault_repo, vault_token, target_id, summary, detail)


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def _validate_github_asset_redirect(location: str) -> str:
    parsed = urllib.parse.urlparse(location)
    host = (parsed.hostname or "").lower()
    if parsed.scheme != "https" or not (
        host == "githubusercontent.com"
        or host.endswith(".githubusercontent.com")
        or host == "github.com"
        or host.endswith(".github.com")
    ):
        raise RuntimeError(
            f"Refusing untrusted GitHub asset redirect target: {parsed.scheme}://{host}"
        )
    return location


def download_asset_text(vault_repo: str, vault_token: str, asset_id: int, retries: int = 4) -> str:
    class _NoRedirect(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, req, fp, code, msg, headers, newurl):
            return None

    opener = urllib.request.build_opener(_NoRedirect)
    url = f"https://api.github.com/repos/{vault_repo}/releases/assets/{asset_id}"
    last_err: Exception | None = None
    for attempt in range(retries):
        req = urllib.request.Request(
            url,
            headers={
                "Accept": "application/octet-stream",
                "Authorization": f"Bearer {vault_token}",
                "X-GitHub-Api-Version": "2022-11-28",
                "User-Agent": "auto-builds-vault-coordinator",
            },
            method="GET",
        )
        try:
            try:
                with opener.open(req, timeout=120) as resp:
                    return resp.read().decode("utf-8", errors="replace")
            except urllib.error.HTTPError as err:
                if err.code in (301, 302, 303, 307, 308):
                    loc = err.headers.get("Location")
                    err.close()
                    if loc:
                        safe_loc = _validate_github_asset_redirect(loc)
                        redirect_req = urllib.request.Request(
                            safe_loc,
                            headers={"User-Agent": "auto-builds-vault-coordinator"},
                            method="GET",
                        )
                        with urllib.request.urlopen(redirect_req, timeout=120) as resp2:
                            return resp2.read().decode("utf-8", errors="replace")
                raise
        except urllib.error.HTTPError as err:
            last_err = err
            err.close()
            if err.code in TRANSIENT_HTTP_CODES and attempt + 1 < retries:
                time.sleep(2 ** (attempt + 1))
                continue
            raise
        except TRANSIENT_NET_ERRORS as err:
            last_err = err
            if attempt + 1 < retries:
                time.sleep(2 ** (attempt + 1))
                continue
            raise RuntimeError(f"Network error downloading asset {asset_id}: {err}") from err
    raise RuntimeError(f"Exhausted retries downloading asset {asset_id}: {last_err}")


def close_resolved_precheck_issues(
    vault_repo: str, vault_token: str, target_id: str, release_tag: str
) -> None:
    prefix = f"[Precheck] {target_id}:"
    try:
        issues = gh_request(
            "GET",
            f"https://api.github.com/repos/{vault_repo}/issues?state=open&per_page=50",
            token=vault_token,
        )
        for issue in issues:
            if "pull_request" in issue:
                continue
            title = issue.get("title") or ""
            if not title.startswith(prefix):
                continue
            num = issue["number"]
            gh_request(
                "POST",
                f"https://api.github.com/repos/{vault_repo}/issues/{num}/comments",
                token=vault_token,
                data={"body": f"Resolved by finalized release `{release_tag}`."},
            )
            gh_request(
                "PATCH",
                f"https://api.github.com/repos/{vault_repo}/issues/{num}",
                token=vault_token,
                data={"state": "closed"},
            )
            print(f"[vault] auto-closed resolved precheck issue #{num}")
    except Exception as exc:
        print(f"[vault] warning: unable to close resolved precheck issues: {exc}", file=sys.stderr)


def cmd_publish_release(
    resolved_env_str: str, notes_file_str: str, assets_dir_str: str, keep_draft: bool = False
) -> None:
    vault_repo = os.environ["VAULT_REPO"].strip()
    vault_token = os.environ["VAULT_TOKEN"].strip()
    event_name = os.environ.get("GITHUB_EVENT_NAME", "")
    mask(vault_repo)

    cfg = parse_env_file(Path(resolved_env_str))
    for field in ("UPSTREAM_REPO", "DISPLAY_NAME", "ANDROID_REPO", "IOS_REPO"):
        if cfg.get(field):
            mask(cfg[field])
    for field in ("APP_PACKAGE_ID", "MASK_WORDS"):
        for w in cfg.get(field, "").replace(",", " ").split():
            mask(w)

    release_tag = cfg["RELEASE_TAG"]
    notes_body = Path(notes_file_str).read_text(encoding="utf-8")
    provenance_footer = (
        f"\n\n---\n"
        f"- Tag: `{cfg['UPSTREAM_TAG']}`\n"
        f"- Commit: `{cfg['UPSTREAM_SHA']}`\n"
    )
    if cfg.get("EXPECTED_SIGNER_SHA256"):
        provenance_footer += f"- Android Signer SHA-256: `{cfg['EXPECTED_SIGNER_SHA256']}`\n"

    rel = find_or_create_draft(
        vault_repo,
        vault_token,
        release_tag,
        f"{cfg['DISPLAY_NAME']} {cfg['UPSTREAM_TAG']}",
        notes_body + provenance_footer,
    )
    rel_id = rel["id"]
    is_draft = bool(rel.get("draft"))
    if keep_draft and not is_draft:
        print(
            f"[publish] refusing to overwrite already-published release {release_tag} with incomplete build (--keep-draft)",
            file=sys.stderr,
        )
        return
    allow_replace = is_draft or (event_name == "workflow_dispatch")
    existing_assets = {a["name"]: a for a in clean_starter_assets(vault_repo, vault_token, rel)}

    merged_digests: dict[str, str] = {}
    need_fallback_sums = False
    for name, asset in existing_assets.items():
        if name == "SHA256SUMS" or asset.get("state") != "uploaded":
            continue
        remote_digest = (asset.get("digest") or "").removeprefix("sha256:")
        if re.fullmatch(r"[0-9a-f]{64}", remote_digest):
            merged_digests[name] = remote_digest
        else:
            need_fallback_sums = True

    if need_fallback_sums and "SHA256SUMS" in existing_assets:
        raw_sums = download_asset_text(vault_repo, vault_token, existing_assets["SHA256SUMS"]["id"])
        for ln in raw_sums.splitlines():
            parts = ln.strip().split(None, 1)
            if len(parts) == 2 and re.fullmatch(r"[0-9a-f]{64}", parts[0]):
                fname = parts[1].lstrip("* ").strip()
                if fname in existing_assets and fname != "SHA256SUMS":
                    merged_digests.setdefault(fname, parts[0])

    assets_dir = Path(assets_dir_str).resolve()
    non_sums_files = sorted(
        p for p in assets_dir.iterdir() if p.is_file() and p.name != "SHA256SUMS"
    )
    if not non_sums_files:
        raise SystemExit("ERROR: no release assets found to publish")

    def upload_or_replace(fpath: Path, digest: str) -> None:
        size = fpath.stat().st_size
        if size <= 0 or size >= MAX_ASSET_BYTES:
            raise SystemExit(f"ERROR: invalid asset size for {fpath.name}: {size} bytes")
        if fpath.name in existing_assets:
            remote = existing_assets[fpath.name]
            remote_digest = (remote.get("digest") or "").removeprefix("sha256:")
            if remote_digest and remote_digest == digest and remote.get("state") == "uploaded":
                print(f"[publish] reusing identical uploaded asset: {fpath.name}")
                return
            if allow_replace:
                gh_request(
                    "DELETE",
                    f"https://api.github.com/repos/{vault_repo}/releases/assets/{remote['id']}",
                    token=vault_token,
                    allow_404=True,
                )
                print(f"[publish] replaced existing asset: {fpath.name}")
            else:
                raise SystemExit(
                    f"ERROR: published release {release_tag} already has differing asset {fpath.name}"
                )

        upload_url = (
            f"https://uploads.github.com/repos/{vault_repo}/releases/{rel_id}/assets?"
            f"{urllib.parse.urlencode({'name': fpath.name})}"
        )
        uploaded = gh_request(
            "POST",
            upload_url,
            token=vault_token,
            data=fpath.read_bytes(),
            content_type="application/octet-stream",
            retries=3,
        )
        if uploaded.get("state") != "uploaded":
            raise SystemExit(f"ERROR: asset {fpath.name} did not reach uploaded state")
        print(f"[publish] uploaded {fpath.name} ({size} bytes)")

    for fpath in non_sums_files:
        digest = sha256_file(fpath)
        upload_or_replace(fpath, digest)
        merged_digests[fpath.name] = digest

    sums_path = assets_dir / "SHA256SUMS"
    sums_body = "".join(f"{d}  {name}\n" for name, d in sorted(merged_digests.items()))
    sums_path.write_text(sums_body, encoding="utf-8")
    upload_or_replace(sums_path, sha256_file(sums_path))

    target_draft = is_draft if keep_draft else False
    gh_request(
        "PATCH",
        f"https://api.github.com/repos/{vault_repo}/releases/{rel_id}",
        token=vault_token,
        data={
            "tag_name": release_tag,
            "name": f"{cfg['DISPLAY_NAME']} {cfg['UPSTREAM_TAG']}",
            "body": notes_body + provenance_footer,
            "draft": target_draft,
        },
        retries=3,
    )
    if target_draft:
        print(f"[publish] staged partial assets into draft release {release_tag}")
    else:
        print(f"[publish] finalized private release {release_tag}")
        if cfg.get("TARGET_ID"):
            close_resolved_precheck_issues(vault_repo, vault_token, cfg["TARGET_ID"], release_tag)


def main() -> None:
    if len(sys.argv) < 2:
        raise SystemExit("usage: vault-api.sh <prepare|run-prepare|report-issue|publish-release> ...")
    sub = sys.argv[1]
    if sub == "prepare":
        cmd_prepare(sys.argv[2])
    elif sub == "run-prepare":
        cmd_run_prepare(sys.argv[2])
    elif sub == "report-issue":
        cmd_report_issue(sys.argv[2], sys.argv[3], sys.argv[4])
    elif sub == "publish-release":
        keep_draft_flag = "--keep-draft" in sys.argv[2:]
        pos_args = [a for a in sys.argv[2:] if a != "--keep-draft"]
        if len(pos_args) != 3:
            raise SystemExit(
                "usage: vault-api.sh publish-release [--keep-draft] <resolved-env> <notes-file> <assets-dir>"
            )
        cmd_publish_release(pos_args[0], pos_args[1], pos_args[2], keep_draft=keep_draft_flag)
    else:
        raise SystemExit(f"ERROR: unknown subcommand {sub}")


if __name__ == "__main__":
    main()
PY
