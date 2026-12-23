#!/usr/bin/env python3
"""Zero-drift, forward-compatible security & privacy hardening tool for Tern.

Target repository placement in `helloshu/auto-builds`:
  `.github/scripts/harden-tern.py`

Design goals ("上游发布新版本无需手工改补丁"):
  1. Zero `.patch` files and zero hardcoded line numbers.
  2. Path-independent AST-safe string/slice neutralization across `app/` and
     `lib/` (skips `#[cfg(test)] mod tests` and comment lines; preserves all
     `{...}` Rust `format!` placeholders so upstream refactors, file moves, or
     new format arguments never cause `rustc` unused-argument errors).
  3. Prefix-aware `Cargo.lock` supply-chain gate (`crates.io` 64-hex SHA-256 +
     40-hex commit-pinned `stencil-hq/*` / `can1357/oh-my-pi` git sources) and
     prebuilt native binary magic-byte rejection.
  4. Non-fatal soft-default tightening (`auto_update`, `update_tools`,
     `crash_reports`, `share_sessions`, `reconnect_hosts`, `plugins`,
     `auto_fetch_minutes`) paired with a fail-closed post-build binary
     byte-stream verification gate (`verify-artifact`).
  5. Dynamic `.cargo/config.toml` flag preservation (`rust-env`), dynamic Cargo
     feature/target discovery (`cargo-args`), dynamic SHA-256-verified ConPTY
     staging (`stage-conpty`), Inno Setup 6 version-adaptive `.iss` wrapper
     (`prepare-inno`), and macOS `Info.plist`-driven bundle assembly
     (`package-macos`).
"""

from __future__ import annotations

import argparse
import hashlib
import http.client
import os
import plistlib
import re
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile
import time
import urllib.error
import urllib.request
import zipfile
from pathlib import Path

try:
    import tomllib  # Python 3.11+
except ModuleNotFoundError:  # pragma: no cover
    tomllib = None  # type: ignore[assignment]


CRATES_IO_SOURCE = "registry+https://github.com/rust-lang/crates.io-index"
HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
HEX40_RE = re.compile(r"^[0-9a-f]{40}$")

# Prefix-based git allowlist: tolerates new internal crates under stencil-hq/*
# in future Tern releases as long as Cargo.lock pins a 40-char commit SHA.
TERN_ALLOWED_GIT_PREFIXES = (
    "https://github.com/stencil-hq/",
    "https://github.com/can1357/oh-my-pi",
)

# Pinned fallback if upstream removes tools/build/package-tern.sh in the future.
FALLBACK_CONPTY_VERSION = "1.24.260710001"
FALLBACK_CONPTY_SHA256 = "175640566a3b59c4b132070ee96c2c77e5ab7edd2e92732a5eb3610bbf63d90e"

# Split before a trailing `#[cfg(test)] mod tests` block without stopping early
# at inline `#[cfg(test)] fn helper()` items (e.g. `app/tern/src/signed.rs`).
TEST_MOD_SPLIT_RE = re.compile(
    r"(?m)^[ \t]*#\[cfg\((?:test|all\([^\n]*\btest\b[^\n]*\))\)\][ \t]*\r?\n"
    r"(?:[ \t]*(?:#\[[^\n]+\]|///[^\n]*|//![^\n]*)\r?\n)*"
    r"[ \t]*(?:pub(?:\([^)]*\))?[ \t]+)?mod[ \t]+tests\b"
)

# Rust ordinary double-quoted string literal (single-line or escaped).
RUST_STR_LITERAL_RE = re.compile(r'"((?:[^"\\]|\\.)*)"')

# Domains neutralized across all non-test production `.rs` files under `app/` & `lib/`.
# - Bare origin/base URLs without `{...}` placeholders become `""`.
# - Format-template URLs containing `{...}` have only their `https://host` prefix
#   replaced with `/disabled-endpoint` so every Rust `format!` argument remains used.
BLOCKED_URL_PREFIX_RE = re.compile(
    r"^(?:https?|wss?)://(?:"
    r"(?:[a-z0-9-]+\.)+stencil\.so"
    r"|github\.com/stencil-hq/wasm-grammars/releases/download"
    r"|avatars\.githubusercontent\.com"
    r"|www\.gravatar\.com"
    r"|secure\.gravatar\.com"
    r"|api\.github\.com/repos"
    r")(?=[/?\"'\\\s]|$)",
    re.IGNORECASE,
)

# Byte markers that MUST NOT survive in any compiled Tern executable.
FORBIDDEN_BINARY_MARKERS: tuple[bytes, ...] = (
    b"https://build.stencil.so",
    b"https://auth.stencil.so",
    b"https://push.stencil.so",
    b"https://cdn.stencil.so",
    b"https://relay.stencil.so",
    b"wss://relay.stencil.so",
    b"stencil-hq/wasm-grammars/releases/download",
    b"avatars.githubusercontent.com",
    b"www.gravatar.com/avatar/",
    b"MIIBojANBgkqhkiG9w0BAQEFAAOCAY8AMIIBigKCAYEA2TicY6aI2WCeyXRkWzQi",
)

TERN_EXECUTABLE_NAMES = {
    "tern",
    "tern.exe",
    "tern.com",
    "tern-console",
    "tern-console.exe",
    "tern-tray",
}

# Minimal 1x1 transparent PNG fallback only if upstream moves all PNG icons.
FALLBACK_1X1_PNG = (
    b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\x00\x00\x00\x01\x00\x00\x00\x01"
    b"\x08\x06\x00\x00\x00\x1f\x15\xc4\x89\x00\x00\x00\rIDATx\x9cc`\x00\x02"
    b"\x00\x00\x05\x00\x01\xe9\xfa\xdc\xd8\x00\x00\x00\x00IEND\xaeB`\x82"
)


class HardeningError(RuntimeError):
    """Raised when a hard security or supply-chain invariant fails."""


def log(msg: str) -> None:
    print(f"[harden-tern] {msg}", flush=True)


def warn(msg: str) -> None:
    print(f"::warning::[harden-tern] {msg}", flush=True)


def detect_native_binary_magic(path: Path) -> str | None:
    """Return binary format label if `path` is an ELF, PE, Mach-O, or Java .class blob."""
    try:
        with path.open("rb") as fh:
            head = fh.read(512)
    except OSError:
        return None

    if len(head) < 4:
        return None
    if head.startswith(b"\x7fELF"):
        return "ELF"
    if head[:4] in (
        b"\xfe\xed\xfa\xce",
        b"\xce\xfa\xed\xfe",
        b"\xfe\xed\xfa\xcf",
        b"\xcf\xfa\xed\xfe",
    ):
        return "Mach-O"
    if head.startswith(b"\xca\xfe\xba\xbe") and len(head) >= 8:
        second_word = int.from_bytes(head[4:8], "big")
        return "Mach-O-Universal" if 1 <= second_word <= 32 else "JavaClass"
    if head.startswith(b"MZ") and len(head) >= 64:
        pe_offset = int.from_bytes(head[0x3C:0x40], "little")
        if 0 <= pe_offset <= len(head) - 4 and head[pe_offset : pe_offset + 4] == b"PE\x00\x00":
            return "PE"
    return None


def assert_no_prebuilt_native_binaries(
    root: Path,
    *,
    allowed_rel_paths: set[str] | None = None,
) -> None:
    """Fail closed if any ELF / PE / Mach-O / .class binary exists in source tree."""
    allowed = allowed_rel_paths or set()
    offenders: list[str] = []
    for dirpath, dirnames, filenames in os.walk(root):
        for skip in (".git", "target", "build", ".gradle", "node_modules"):
            if skip in dirnames:
                dirnames.remove(skip)
        for fname in sorted(filenames):
            fpath = Path(dirpath) / fname
            rel = fpath.relative_to(root).as_posix()
            if rel in allowed:
                continue
            # Skip test/disassembler fixture inputs under tests/ or fixtures/
            parts = fpath.relative_to(root).parts
            if any(p in {"fixtures", "goldens", "testdata"} for p in parts):
                continue
            kind = detect_native_binary_magic(fpath)
            if kind is not None:
                offenders.append(f"{rel} ({kind})")
    if offenders:
        raise HardeningError(
            f"Unexpected prebuilt native binary files in {root}: {', '.join(offenders)}"
        )


def _parse_cargo_lock_packages(lock_path: Path) -> list[dict[str, str]]:
    text = lock_path.read_text(encoding="utf-8")
    if tomllib is not None:
        data = tomllib.loads(text)
        pkgs = data.get("package", [])
        return [
            {
                "name": str(p.get("name", "")),
                "version": str(p.get("version", "")),
                "source": str(p["source"]) if "source" in p else "",
                "checksum": str(p["checksum"]) if "checksum" in p else "",
            }
            for p in pkgs
            if isinstance(p, dict)
        ]

    packages: list[dict[str, str]] = []
    current: dict[str, str] | None = None
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if line == "[[package]]":
            if current is not None:
                packages.append(current)
            current = {}
            continue
        if current is not None and "=" in line:
            key, _, val = line.partition("=")
            key = key.strip()
            val = val.strip()
            if key in {"name", "version", "source", "checksum"} and val.startswith('"') and val.endswith('"'):
                current[key] = val[1:-1]
    if current is not None:
        packages.append(current)
    return packages


def verify_cargo_lock_sources(lock_path: Path) -> None:
    """Verify every external Cargo.lock dependency is from crates.io (SHA-256) or pinned 40-hex allowed git."""
    if not lock_path.is_file():
        raise HardeningError(f"Missing Cargo.lock at {lock_path}")

    packages = _parse_cargo_lock_packages(lock_path)
    if not packages:
        raise HardeningError(f"Parsed 0 packages from {lock_path}")

    for pkg in packages:
        source = pkg.get("source", "")
        if not source:
            continue
        label = f"{pkg.get('name', '?')}@{pkg.get('version', '?')}"
        if source == CRATES_IO_SOURCE:
            checksum = pkg.get("checksum", "")
            if not HEX64_RE.match(checksum):
                raise HardeningError(
                    f"{lock_path}: crates.io package {label} lacks valid 64-hex checksum ({checksum!r})"
                )
            continue

        if source.startswith("git+"):
            git_url = source[len("git+") :]
            repo_part, sep, commit_hash = git_url.partition("#")
            base_repo, _, query = repo_part.partition("?")
            base_repo_clean = base_repo.removesuffix(".git")
            if not sep or not HEX40_RE.match(commit_hash):
                raise HardeningError(
                    f"{lock_path}: git dependency {label} is not pinned to 40-hex commit: {source}"
                )
            if not any(
                base_repo_clean == pref.rstrip("/") or base_repo_clean.startswith(pref)
                for pref in TERN_ALLOWED_GIT_PREFIXES
            ):
                raise HardeningError(
                    f"{lock_path}: unauthorized git dependency repository for {label}: {source}"
                )
            if query.startswith("rev="):
                rev_val = query.split("&", 1)[0][len("rev=") :]
                if rev_val != commit_hash:
                    raise HardeningError(
                        f"{lock_path}: git dependency {label} rev query {rev_val} != #{commit_hash}"
                    )
            continue

        raise HardeningError(f"{lock_path}: unauthorized dependency source for {label}: {source}")

    log(f"verified {len(packages)} packages in {lock_path}")


def assert_git_files_clean(repo: Path, rel_paths: list[str]) -> None:
    if not (repo / ".git").exists():
        return
    existing = [p for p in rel_paths if (repo / p).exists()]
    if not existing:
        return
    res = subprocess.run(
        ["git", "-C", str(repo), "diff", "--exit-code", "--", *existing],
        capture_output=True,
        text=True,
    )
    if res.returncode != 0:
        raise HardeningError(
            f"Lockfile/manifest unexpectedly modified in {repo}: {', '.join(existing)}\n{res.stdout}"
        )


def _split_rust_prod_and_tests(raw: str) -> tuple[str, str]:
    """Split a Rust source file into `(prod_code, trailing_test_module)`."""
    m = TEST_MOD_SPLIT_RE.search(raw)
    if m is None:
        return raw, ""
    return raw[: m.start()], raw[m.start() :]


def _sanitize_rust_url_literals_in_line(line: str) -> tuple[str, int]:
    stripped = line.lstrip()
    if stripped.startswith("//"):
        return line, 0

    changes = 0

    def _repl(match: re.Match[str]) -> str:
        nonlocal changes
        inner = match.group(1)
        m_url = BLOCKED_URL_PREFIX_RE.match(inner)
        if m_url is None:
            return match.group(0)
        changes += 1
        rest = inner[m_url.end() :]
        # Preserve `{...}` placeholders so `format!(...)` never fails compilation!
        if "{" in inner and "}" in inner:
            suffix = rest if rest.startswith("/") else (f"/{rest}" if rest else "")
            return f'"/disabled-endpoint{suffix}"'
        return '""'

    new_line = RUST_STR_LITERAL_RE.sub(_repl, line)
    return new_line, changes


def _sanitize_release_signing_keys(prod: str) -> tuple[str, int]:
    """Replace `const KEYS: &[&str] = &[ ...BEGIN PUBLIC KEY... ];` with `&[]`."""
    pattern = re.compile(
        r"((?:pub(?:\([^)]*\))?\s+)?const\s+KEYS\s*:\s*&\s*\[\s*&str\s*\]\s*=\s*)&\s*\[[^\]]*-----BEGIN PUBLIC KEY-----[^\]]*\](\s*;)",
        re.DOTALL,
    )
    return pattern.subn(r"\1&[]\2", prod)


def sanitize_production_rust_tree(src: Path) -> int:
    """Walk `app/` and `lib/` `.rs` files, neutralizing outbound endpoints & signing keys."""
    touched_files = 0
    for sub_root_name in ("app", "lib"):
        sub_root = src / sub_root_name
        if not sub_root.is_dir():
            continue
        for rs_file in sorted(sub_root.rglob("*.rs")):
            rel_parts = rs_file.relative_to(src).parts
            if "tests" in rel_parts or "benches" in rel_parts or "examples" in rel_parts:
                continue
            raw = rs_file.read_text(encoding="utf-8")
            prod, test_tail = _split_rust_prod_and_tests(raw)

            new_prod, key_changes = _sanitize_release_signing_keys(prod)
            url_changes = 0
            out_lines: list[str] = []
            for ln in new_prod.splitlines(keepends=True):
                new_ln, cnt = _sanitize_rust_url_literals_in_line(ln)
                url_changes += cnt
                out_lines.append(new_ln)
            new_prod = "".join(out_lines)

            if key_changes or url_changes:
                rs_file.write_text(new_prod + test_tail, encoding="utf-8")
                touched_files += 1
                log(
                    f"sanitized {rs_file.relative_to(src).as_posix()} "
                    f"(urls={url_changes}, keys={key_changes})"
                )
    return touched_files


def tighten_soft_privacy_defaults(src: Path, *, keep_plugins_enabled: bool = False) -> None:
    """Apply best-effort privacy defaults without failing if upstream renames fields."""
    bool_fields_off = [
        "auto_update",
        "update_tools",
        "crash_reports",
        "share_sessions",
        "reconnect_hosts",
    ]
    if not keep_plugins_enabled:
        bool_fields_off.append("plugins")

    matched_fields: set[str] = set()
    auto_fetch_tightened = False

    for sub_root_name in ("app", "lib"):
        sub_root = src / sub_root_name
        if not sub_root.is_dir():
            continue
        for rs_file in sorted(sub_root.rglob("*settings*.rs")):
            if "tests" in rs_file.relative_to(src).parts:
                continue
            raw = rs_file.read_text(encoding="utf-8")
            prod, test_tail = _split_rust_prod_and_tests(raw)
            updated = prod

            for fname in bool_fields_off:
                # 1. `#[settings]` struct field default: `pub <field>: bool = true,`
                pat_field = re.compile(
                    rf"(\bpub\s+{re.escape(fname)}\s*:\s*bool\s*=\s*)true\b"
                )
                updated, n1 = pat_field.subn(r"\1false", updated)
                # 2. `Saved` fallback struct `Self { <field>: true }`
                pat_self = re.compile(
                    rf"(\bSelf\s*\{{\s*{re.escape(fname)}\s*:\s*)true(\s*\}})"
                )
                updated, n2 = pat_self.subn(r"\1false\2", updated)
                if n1 or n2:
                    matched_fields.add(fname)

            # Background `git fetch` interval: `pub auto_fetch_minutes: u16 = 5,` -> `0`
            pat_fetch = re.compile(
                r"(\bpub\s+auto_fetch_minutes\s*:\s*u[0-9]+\s*=\s*)[1-9][0-9]*\b"
            )
            updated, n_fetch = pat_fetch.subn(r"\g<1>0", updated)
            if n_fetch:
                auto_fetch_tightened = True

            if updated != prod:
                rs_file.write_text(updated + test_tail, encoding="utf-8")
                log(f"tightened privacy defaults in {rs_file.relative_to(src).as_posix()}")

    for fname in bool_fields_off:
        if fname not in matched_fields:
            warn(
                f"soft default `{fname}` was not matched (upstream may have renamed or removed it); "
                "continuing because hard endpoint & binary gates remain enforced"
            )
    if not auto_fetch_tightened:
        warn("soft default `auto_fetch_minutes` was not matched; continuing")


def prepare_tern(src: Path, *, keep_plugins_enabled: bool = False) -> None:
    assert_no_prebuilt_native_binaries(src)
    if (src / "Cargo.lock").is_file():
        verify_cargo_lock_sources(src / "Cargo.lock")
    for vendor_lock in sorted(src.glob("vendor/*/Cargo.lock")):
        if vendor_lock.is_file():
            verify_cargo_lock_sources(vendor_lock)

    touched = sanitize_production_rust_tree(src)
    log(f"completed production endpoint/key sanitization across {touched} file(s)")
    tighten_soft_privacy_defaults(src, keep_plugins_enabled=keep_plugins_enabled)

    # Verify no forbidden Stencil / Gravatar / Wasm-grammar URL literals remain in non-test code
    for sub_root_name in ("app", "lib"):
        sub_root = src / sub_root_name
        if not sub_root.is_dir():
            continue
        for rs_file in sorted(sub_root.rglob("*.rs")):
            rel_parts = rs_file.relative_to(src).parts
            if "tests" in rel_parts or "benches" in rel_parts or "examples" in rel_parts:
                continue
            prod, _ = _split_rust_prod_and_tests(rs_file.read_text(encoding="utf-8"))
            for idx, ln in enumerate(prod.splitlines(), 1):
                if ln.lstrip().startswith("//"):
                    continue
                for lit in RUST_STR_LITERAL_RE.findall(ln):
                    if BLOCKED_URL_PREFIX_RE.match(lit):
                        raise HardeningError(
                            f"Unsanitized outbound URL literal in {rs_file.relative_to(src)}:{idx}: {lit}"
                        )

    assert_git_files_clean(src, ["Cargo.toml", "Cargo.lock"])


def _extract_upstream_cargo_target_flags(src: Path, target_os: str) -> list[str]:
    """Read `app-src/.cargo/config.toml` so `RUSTFLAGS` never drops upstream target flags
    (such as Windows `/STACK:8388608` and `+crt-static`, or Linux `force-frame-pointers=yes`)."""
    cfg_path = src / ".cargo" / "config.toml"
    if not cfg_path.is_file() or tomllib is None:
        # Safe fallback matching known Tern `.cargo/config.toml` requirements
        if target_os == "windows":
            return [
                "-C",
                "target-feature=+crt-static",
                "-C",
                "link-arg=/IGNORE:4099",
                "-C",
                "link-arg=/STACK:8388608",
            ]
        if target_os == "linux":
            return ["-C", "force-frame-pointers=yes"]
        return []

    data = tomllib.loads(cfg_path.read_text(encoding="utf-8"))
    targets = data.get("target", {})
    if not isinstance(targets, dict):
        return []

    collected: list[str] = []
    for key, val in targets.items():
        if not isinstance(val, dict):
            continue
        rflags = val.get("rustflags", [])
        if isinstance(rflags, str):
            rflags_list = rflags.split()
        elif isinstance(rflags, list):
            rflags_list = [str(x) for x in rflags]
        else:
            continue

        k = key.lower()
        match = False
        if target_os == "windows" and "windows" in k and "gnu" not in k:
            match = True
        elif target_os == "linux" and "linux" in k and "wasm" not in k:
            # Exclude android-only cfg blocks such as `cfg(target_os = "android")`
            if "any(" in k or '"linux"' in k or "-linux-" in k:
                match = True
        elif target_os == "macos" and ("macos" in k or "apple-darwin" in k):
            match = True

        if match:
            collected.extend(rflags_list)
    return collected


def compute_rust_hardening_env(
    src: Path,
    target_os: str,
    *,
    existing_env: dict[str, str] | None = None,
) -> dict[str, str]:
    """Compute compiler & path-privacy hardening env vars while preserving `.cargo/config.toml`."""
    env = existing_env if existing_env is not None else dict(os.environ)
    tokens: list[str] = []

    if existing := env.get("RUSTFLAGS", "").strip():
        tokens.append(existing)

    upstream_tokens = _extract_upstream_cargo_target_flags(src, target_os)
    joined_so_far = " ".join(tokens)
    if upstream_tokens:
        upstream_joined = " ".join(upstream_tokens)
        if upstream_joined not in joined_so_far:
            tokens.append(upstream_joined)

    joined_so_far = " ".join(tokens)
    if target_os == "windows":
        if "crt-static" not in joined_so_far:
            tokens.append("-C target-feature=+crt-static")
        if "/STACK:" not in joined_so_far.upper():
            tokens.append("-C link-arg=/STACK:8388608")
        if "control-flow-guard" not in joined_so_far:
            tokens.append("-C control-flow-guard=checks")

    abs_src = str(src.resolve())
    if " " not in abs_src:
        tokens.append(f"--remap-path-prefix={abs_src}=/src")

    cargo_home = env.get("CARGO_HOME") or str(Path.home() / ".cargo")
    if " " not in cargo_home:
        tokens.append(f"--remap-path-prefix={cargo_home}=/cargo")

    out: dict[str, str] = {"RUSTFLAGS": " ".join(tokens).strip()}
    if target_os == "macos":
        # Suppress dyld export trie on Tern binaries via upstream build.rs hook
        out["TERN_NO_EXPORTS"] = "1"

    if target_os in {"linux", "macos"}:
        for var in ("CFLAGS", "CXXFLAGS"):
            cur = env.get(var, "").strip()
            if "-fstack-protector" not in cur:
                out[var] = f"{cur} -fstack-protector-strong".strip()
    return out


def discover_cargo_build_args(src: Path, target_os: str) -> list[str]:
    """Dynamically compute Cargo package/bin/feature flags from the workspace manifests."""
    args: list[str] = ["-p", "tern", "--bin", "tern"]

    if target_os == "windows" and (src / "app" / "tern-console" / "Cargo.toml").is_file():
        args.extend(["-p", "tern-console", "--bin", "tern-console"])
    elif target_os == "macos" and (src / "app" / "tern-tray" / "Cargo.toml").is_file():
        args.extend(["-p", "tern-tray", "--bin", "tern-tray"])

    tern_manifest = src / "app" / "tern" / "Cargo.toml"
    if tern_manifest.is_file():
        text = tern_manifest.read_text(encoding="utf-8")
        features: dict[str, object] = {}
        if tomllib is not None:
            parsed = tomllib.loads(text)
            if isinstance(parsed.get("features"), dict):
                features = parsed["features"]
        else:
            if re.search(r"(?m)^default\s*=", text):
                features["default"] = []
            if re.search(r"(?m)^luau-jit\s*=", text):
                features["luau-jit"] = []

        if "default" in features:
            args.append("--no-default-features")
        if "luau-jit" in features:
            args.extend(["--features", "tern/luau-jit"])

    return args


def _http_get_bytes(url: str, *, retries: int = 4, timeout: int = 120) -> bytes:
    last_err: Exception | None = None
    for attempt in range(1, retries + 1):
        try:
            req = urllib.request.Request(url, headers={"User-Agent": "auto-builds-tern/1.0"})
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                return resp.read()
        except (urllib.error.URLError, http.client.HTTPException, TimeoutError, OSError) as exc:
            last_err = exc
            if attempt < retries:
                time.sleep(min(5 * attempt, 20))
    raise HardeningError(f"Failed to download {url} after {retries} attempts: {last_err}")


def parse_conpty_pin(src: Path) -> tuple[str, str]:
    """Extract `(conpty_version, sha256)` dynamically from `tools/build/package-tern.sh`
    so upstream ConPTY bumps require zero workflow changes."""
    pkg_sh = src / "tools" / "build" / "package-tern.sh"
    if pkg_sh.is_file():
        text = pkg_sh.read_text(encoding="utf-8")
        m_ver = re.search(r"\bconpty_version=([0-9]+\.[0-9]+\.[0-9]+(?:\.[0-9]+)?)\b", text)
        m_sha = re.search(
            r"microsoft\.windows\.console\.conpty[^\n]*\n?[ \t\\]*\"?\$nupkg\"?[ \t]+([0-9a-f]{64})\b",
            text,
        )
        if m_ver and m_sha:
            ver, sha = m_ver.group(1), m_sha.group(1).lower()
            log(f"discovered upstream ConPTY pin from package-tern.sh: {ver} ({sha[:16]}...)")
            return ver, sha
        warn(
            "could not parse ConPTY version/sha256 from tools/build/package-tern.sh; "
            f"using pinned fallback {FALLBACK_CONPTY_VERSION}"
        )
    return FALLBACK_CONPTY_VERSION, FALLBACK_CONPTY_SHA256


def stage_verified_conpty(src: Path, arch: str, dest: Path) -> None:
    """Download NuGet ConPTY package, strictly verify 64-hex SHA-256, and extract runtime files."""
    conpty_arch = {"x86_64": "x64", "x64": "x64", "arm64": "arm64", "aarch64": "arm64"}.get(arch)
    if conpty_arch is None:
        raise HardeningError(f"Unsupported Windows ConPTY arch: {arch}")

    version, expected_sha = parse_conpty_pin(src)
    url = (
        "https://api.nuget.org/v3-flatcontainer/microsoft.windows.console.conpty/"
        f"{version}/microsoft.windows.console.conpty.{version}.nupkg"
    )
    raw = _http_get_bytes(url, retries=4, timeout=180)
    actual_sha = hashlib.sha256(raw).hexdigest().lower()
    if actual_sha != expected_sha:
        raise HardeningError(
            f"ConPTY NuGet SHA-256 mismatch for {version}: expected {expected_sha}, got {actual_sha}"
        )

    dll_entry = f"runtimes/win-{conpty_arch}/native/conpty.dll"
    exe_entry = f"build/native/runtimes/{conpty_arch}/OpenConsole.exe"
    dest.mkdir(parents=True, exist_ok=True)

    with tempfile.NamedTemporaryFile(suffix=".nupkg", delete=False) as tf:
        tf.write(raw)
        tmp_pkg = Path(tf.name)

    try:
        with zipfile.ZipFile(tmp_pkg, "r") as zf:
            names = set(zf.namelist())
            for needed, out_name in ((dll_entry, "conpty.dll"), (exe_entry, "OpenConsole.exe")):
                if needed not in names:
                    raise HardeningError(f"ConPTY package {version} missing expected entry: {needed}")
                (dest / out_name).write_bytes(zf.read(needed))
    finally:
        tmp_pkg.unlink(missing_ok=True)

    log(f"staged SHA-256-verified ConPTY {version} ({conpty_arch}) -> {dest}")


def prepare_inno_setup_script(src: Path, out_iss: Path) -> None:
    """Create a hardened, Inno Setup 6.x version-compatible `.iss` script."""
    orig_iss = src / "tools" / "build" / "tern-setup.iss"
    if orig_iss.is_file():
        text = orig_iss.read_text(encoding="utf-8")
        # Remove upstream auto-update feed URL metadata from Windows Add/Remove Programs
        text = re.sub(r"(?m)^AppUpdatesURL=.*\r?\n", "", text)
        # Fix relative SetupIconFile path so out_iss works from any temp directory
        icon_path = (src / "app" / "tern" / "assets" / "icon" / "tern.ico").resolve()
        if icon_path.is_file():
            text = re.sub(
                r"(?m)^SetupIconFile=.*$",
                f"SetupIconFile={icon_path}",
                text,
            )
        # Guard `RedirectionGuard=no` (added in Inno Setup 6.7) so runners with
        # Inno Setup 6.0-6.6 compile cleanly without directive errors!
        text = re.sub(
            r"(?m)^RedirectionGuard\s*=\s*no\s*$",
            "#if VER >= EncodeVer(6,7,0,0)\nRedirectionGuard=no\n#endif",
            text,
        )
        out_iss.parent.mkdir(parents=True, exist_ok=True)
        out_iss.write_text(text, encoding="utf-8")
        log(f"prepared version-adaptive Inno Setup script -> {out_iss}")
        return

    # Resilient fallback minimal `.iss` if upstream removes `tools/build/tern-setup.iss`
    icon_line = ""
    icon_path = (src / "app" / "tern" / "assets" / "icon" / "tern.ico").resolve()
    if icon_path.is_file():
        icon_line = f"SetupIconFile={icon_path}\n"
    fallback_iss = f"""\
[Setup]
AppId={{{{53844E95-3359-4097-B2A4-2E370342389F}}
AppName=Tern
AppVersion={{#AppVersion}}
AppPublisher=Stencil (auto-builds hardened)
DefaultDirName={{localappdata}}\\Programs\\Tern
DisableProgramGroupPage=yes
PrivilegesRequired=lowest
#if Arch == "arm64"
ArchitecturesAllowed=arm64
ArchitecturesInstallIn64BitMode=arm64
#else
ArchitecturesAllowed=x64compatible
ArchitecturesInstallIn64BitMode=x64compatible
#endif
OutputDir={{#OutputDir}}
OutputBaseFilename={{#OutputName}}
{icon_line}UninstallDisplayIcon={{app}}\\tern.exe
Compression=lzma2/max
SolidCompression=yes
WizardStyle=modern

[Files]
Source: "{{#Source}}\\*"; DestDir: "{{app}}"; Flags: ignoreversion recursesubdirs createallsubdirs

[Icons]
Name: "{{autoprograms}}\\Tern"; Filename: "{{app}}\\tern.exe"; AppUserModelID: "so.stencil.tern"
"""
    out_iss.parent.mkdir(parents=True, exist_ok=True)
    out_iss.write_text(fallback_iss, encoding="utf-8")
    warn(f"upstream tern-setup.iss missing; wrote fallback Inno Setup script -> {out_iss}")


def _patch_plist_version_and_exec(plist_path: Path, version: str, default_exec: str) -> str:
    raw = plist_path.read_text(encoding="utf-8").replace("@VERSION@", version)
    plist_path.write_text(raw, encoding="utf-8")
    try:
        data = plistlib.loads(raw.encode("utf-8"))
        if isinstance(data, dict) and isinstance(data.get("CFBundleExecutable"), str):
            return data["CFBundleExecutable"]
    except Exception:
        pass
    return default_exec


def assemble_macos_app_bundle(
    src: Path,
    *,
    version: str,
    tern_bin: Path,
    tray_bin: Path | None,
    out_app: Path,
) -> None:
    """Assemble `Tern.app` reading `CFBundleExecutable` dynamically from `Info.plist`."""
    if out_app.exists():
        shutil.rmtree(out_app)
    out_app.parent.mkdir(parents=True, exist_ok=True)

    template = src / "app" / "tern" / "assets" / "macos" / "Tern.app"
    if template.is_dir():
        shutil.copytree(template, out_app, symlinks=True)
    else:
        warn("upstream Tern.app template missing; generating minimal bundle layout")
        (out_app / "Contents" / "MacOS").mkdir(parents=True, exist_ok=True)
        (out_app / "Contents" / "Resources").mkdir(parents=True, exist_ok=True)
        (out_app / "Contents" / "Info.plist").write_bytes(
            plistlib.dumps(
                {
                    "CFBundleIdentifier": "so.stencil.tern",
                    "CFBundleName": "Tern",
                    "CFBundleDisplayName": "Tern",
                    "CFBundleExecutable": "tern",
                    "CFBundlePackageType": "APPL",
                    "CFBundleShortVersionString": version,
                    "CFBundleVersion": version,
                    "NSHighResolutionCapable": True,
                }
            )
        )

    main_plist = out_app / "Contents" / "Info.plist"
    main_exec = _patch_plist_version_and_exec(main_plist, version, "tern")
    macos_dir = out_app / "Contents" / "MacOS"
    macos_dir.mkdir(parents=True, exist_ok=True)
    dst_main = macos_dir / main_exec
    shutil.copy2(tern_bin, dst_main)
    dst_main.chmod(0o755)

    icns = src / "app" / "tern" / "assets" / "icon" / "tern.icns"
    res_dir = out_app / "Contents" / "Resources"
    res_dir.mkdir(parents=True, exist_ok=True)
    if icns.is_file():
        shutil.copy2(icns, res_dir / "tern.icns")

    for notice in ("LICENSE", "THIRD-PARTY-NOTICES.txt"):
        npath = src / notice
        if npath.is_file():
            shutil.copy2(npath, res_dir / notice)

    helpers_dir = out_app / "Contents" / "Helpers"
    if helpers_dir.is_dir():
        for helper_app in sorted(helpers_dir.glob("*.app")):
            h_plist = helper_app / "Contents" / "Info.plist"
            h_exec = (
                _patch_plist_version_and_exec(h_plist, version, "tern")
                if h_plist.is_file()
                else "tern"
            )
            if tray_bin is not None and tray_bin.is_file():
                h_macos = helper_app / "Contents" / "MacOS"
                h_macos.mkdir(parents=True, exist_ok=True)
                dst_tray = h_macos / h_exec
                shutil.copy2(tray_bin, dst_tray)
                dst_tray.chmod(0o755)
                if icns.is_file():
                    h_res = helper_app / "Contents" / "Resources"
                    h_res.mkdir(parents=True, exist_ok=True)
                    shutil.copy2(icns, h_res / "tern.icns")
            else:
                shutil.rmtree(helper_app)

    log(f"assembled macOS app bundle -> {out_app}")


def find_or_write_linux_icon(src: Path, out_png: Path) -> None:
    """Locate upstream 512px PNG icon resiliently across directory moves."""
    preferred = src / "app" / "tern" / "assets" / "icon" / "png" / "tern-512.png"
    out_png.parent.mkdir(parents=True, exist_ok=True)
    if preferred.is_file():
        shutil.copy2(preferred, out_png)
        return
    candidates = sorted(src.rglob("tern-512.png")) or sorted(src.rglob("icon-512.png"))
    if candidates:
        shutil.copy2(candidates[0], out_png)
        return
    warn("upstream 512px PNG icon not found; writing minimal fallback PNG")
    out_png.write_bytes(FALLBACK_1X1_PNG)


def _scan_forbidden_bytes(label: str, data: bytes) -> None:
    hits = [
        marker.decode("utf-8", errors="replace")
        for marker in FORBIDDEN_BINARY_MARKERS
        if marker in data
    ]
    if hits:
        raise HardeningError(
            f"Forbidden telemetry/updater/avatar markers found in {label}: {', '.join(hits)}"
        )


def verify_tern_artifacts(paths: list[Path]) -> None:
    """Fail closed if any built Tern binary or archive member carries forbidden endpoints/keys."""
    checked = 0
    for path in paths:
        if not path.exists():
            raise HardeningError(f"Artifact path not found: {path}")
        targets = sorted(path.iterdir()) if path.is_dir() else [path]
        for item in targets:
            if not item.is_file():
                continue
            name = item.name
            if name.endswith(".zip"):
                with zipfile.ZipFile(item, "r") as zf:
                    for entry in zf.namelist():
                        base = Path(entry).name
                        if base in TERN_EXECUTABLE_NAMES:
                            _scan_forbidden_bytes(f"{item}!{entry}", zf.read(entry))
                            checked += 1
            elif name.endswith(".tar.gz"):
                with tarfile.open(item, "r:gz") as tf:
                    for member in tf.getmembers():
                        if member.isfile() and Path(member.name).name in TERN_EXECUTABLE_NAMES:
                            extracted = tf.extractfile(member)
                            if extracted is not None:
                                _scan_forbidden_bytes(f"{item}!{member.name}", extracted.read())
                                checked += 1
            elif detect_native_binary_magic(item) is not None and name in TERN_EXECUTABLE_NAMES:
                _scan_forbidden_bytes(str(item), item.read_bytes())
                checked += 1
            elif detect_native_binary_magic(item) is not None and not name.endswith(
                (".AppImage", "-setup.exe")
            ):
                _scan_forbidden_bytes(str(item), item.read_bytes())
                checked += 1

    if checked == 0:
        raise HardeningError("No Tern executables or archives were inspected by verify-artifact")
    log(f"verified {checked} clean Tern binary target(s)")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_prep = sub.add_parser("prepare", help="Apply zero-drift pre-build security & privacy hardening")
    p_prep.add_argument("--src", type=Path, required=True)
    p_prep.add_argument("--keep-plugins-enabled", action="store_true")

    p_env = sub.add_parser("rust-env", help="Export compiler & path-remapping flags while keeping .cargo/config.toml")
    p_env.add_argument("--src", type=Path, required=True)
    p_env.add_argument("--target-os", choices=("linux", "windows", "macos"), required=True)
    p_env.add_argument("--github-env", type=Path, default=None)

    p_cargs = sub.add_parser("cargo-args", help="Print space-joined dynamic Cargo package/feature args")
    p_cargs.add_argument("--src", type=Path, required=True)
    p_cargs.add_argument("--target-os", choices=("linux", "windows", "macos"), required=True)

    p_conpty = sub.add_parser("stage-conpty", help="Download & SHA-256-verify upstream-pinned NuGet ConPTY")
    p_conpty.add_argument("--src", type=Path, required=True)
    p_conpty.add_argument("--arch", required=True)
    p_conpty.add_argument("--dest", type=Path, required=True)

    p_inno = sub.add_parser("prepare-inno", help="Write hardened, Inno Setup 6.x compatible .iss script")
    p_inno.add_argument("--src", type=Path, required=True)
    p_inno.add_argument("--out", type=Path, required=True)

    p_mac = sub.add_parser("assemble-macos-bundle", help="Assemble Tern.app bundle from upstream assets")
    p_mac.add_argument("--src", type=Path, required=True)
    p_mac.add_argument("--version", required=True)
    p_mac.add_argument("--tern-bin", type=Path, required=True)
    p_mac.add_argument("--tray-bin", type=Path, default=None)
    p_mac.add_argument("--out-app", type=Path, required=True)

    p_icon = sub.add_parser("linux-icon", help="Locate upstream 512px PNG icon for Linux packages")
    p_icon.add_argument("--src", type=Path, required=True)
    p_icon.add_argument("--out", type=Path, required=True)

    p_ver = sub.add_parser("verify-artifact", help="Scan built binaries/archives for forbidden markers")
    p_ver.add_argument("paths", nargs="+", type=Path)

    args = parser.parse_args(argv)
    try:
        if args.cmd == "prepare":
            prepare_tern(args.src, keep_plugins_enabled=args.keep_plugins_enabled)
        elif args.cmd == "rust-env":
            updates = compute_rust_hardening_env(args.src, args.target_os)
            if args.github_env is not None:
                with args.github_env.open("a", encoding="utf-8") as fh:
                    for k, v in updates.items():
                        fh.write(f"{k}={v}\n")
            for k, v in updates.items():
                log(f"set {k}={v}")
        elif args.cmd == "cargo-args":
            print(" ".join(discover_cargo_build_args(args.src, args.target_os)))
        elif args.cmd == "stage-conpty":
            stage_verified_conpty(args.src, args.arch, args.dest)
        elif args.cmd == "prepare-inno":
            prepare_inno_setup_script(args.src, args.out)
        elif args.cmd == "assemble-macos-bundle":
            assemble_macos_app_bundle(
                args.src,
                version=args.version,
                tern_bin=args.tern_bin,
                tray_bin=args.tray_bin,
                out_app=args.out_app,
            )
        elif args.cmd == "linux-icon":
            find_or_write_linux_icon(args.src, args.out)
        elif args.cmd == "verify-artifact":
            verify_tern_artifacts(args.paths)
    except HardeningError as exc:
        print(f"::error::{exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
