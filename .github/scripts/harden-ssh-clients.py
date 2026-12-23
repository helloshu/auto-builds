#!/usr/bin/env python3
"""Zero-drift, backward- & forward-compatible security hardening tool for SSH client workflows.

Replaces fragile line-number `.patch` files and hardcoded file/crate paths with:
  1. Pre-build native binary magic-byte scanning & prefix-aware Cargo.lock supply-chain gates
     across all workspace and vendored lockfiles.
  2. Whole-file no-op stub replacement (Android Option B: strips closed-source
     Google AdMob & UMP SDKs without touching any upstream Compose UI files).
  3. Path-independent, AST-safe literal & `format!` sanitization across all non-test `.rs`
     sources (disables promotions, telemetry, unverified CWD remote-agent fallback, and
     upstream auto-updater endpoints/keys across legacy flat, domain-grouped, and future
     refactored crate layouts).
  4. Non-fatal soft-default privacy tightening paired with fail-closed post-build
     binary / APK / archive byte-stream verification gates.
  5. Verified official Gradle distribution installer (bypasses untrusted
     upstream `gradlew` and `gradle-wrapper.jar`).
"""

from __future__ import annotations

import argparse
import fnmatch
import hashlib
import http.client
import os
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

# Retained for backward-compatibility with existing callers/tests; paired with
# prefix allowlists below so new commit-pinned forks under the same upstream org
# never break future releases.
OXIDETERM_ALLOWED_GIT_REPOS = {
    "https://github.com/AnalyseDeCircuit/russh",
    "https://github.com/AnalyseDeCircuit/SSH",
    "https://github.com/AnalyseDeCircuit/nix",
}
OXIDETERM_ALLOWED_GIT_PREFIXES = (
    "https://github.com/AnalyseDeCircuit/",
)
SHELLRS_ALLOWED_GIT_PREFIXES = (
    "https://github.com/since2006/",
)

# Split before a trailing `#[cfg(test)] mod tests` block without stopping early
# at inline `#[cfg(test)] fn helper()` items.
TEST_MOD_SPLIT_RE = re.compile(
    r"(?m)^[ \t]*#\[cfg\((?:test|all\([^\n]*\btest\b[^\n]*\))\)\][ \t]*\r?\n"
    r"(?:[ \t]*(?:#\[[^\n]+\]|///[^\n]*|//![^\n]*)\r?\n)*"
    r"[ \t]*(?:pub(?:\([^)]*\))?[ \t]+)?mod[ \t]+tests\b"
)

# Rust ordinary double-quoted string literal (single-line or escaped).
RUST_STR_LITERAL_RE = re.compile(r'"((?:[^"\\]|\\.)*)"')
RUST_FMT_TOKEN_RE = re.compile(r"\{\{|\}\}|\{[^{}]*\}")

# OxideTerm online updater / release-feed endpoints (excludes static project
# homepages `https://github.com/AnalyseDeCircuit/oxideterm` and
# `https://atomgit.com/AnalyseDeCircuit/oxideterm` used in Help & About).
OXIDETERM_BLOCKED_URL_RE = re.compile(
    r"^https?://(?:"
    r"(?:[a-z0-9-]+\.)*atomgit\.com/api(?=[/?#\"'\\\s]|$)"
    r"|(?:www\.)?atomgit\.com/AnalyseDeCircuit/oxideterm/releases(?=[/?#\"'\\\s]|$)"
    r"|api\.github\.com/repos/AnalyseDeCircuit/oxideterm/releases(?=[/?#\"'\\\s]|$)"
    r"|(?:www\.)?github\.com/AnalyseDeCircuit/oxideterm/releases(?=[/?#\"'\\\s]|$)"
    r"|(?:(?:www\.|api\.)?(?:github|atomgit)\.com)/[^\s\"']*(?:updater-beta|updater-gpui-preview|/latest\.json)"
    r")",
    re.IGNORECASE,
)

OXIDETERM_PUBKEY_MARKER_RE = re.compile(
    r"(?:36E19D6992B57EBB|dW50cnVzdGVkIGNvbW1lbnQ|untrusted comment:\s*minisign public key)",
    re.IGNORECASE,
)

SHELLRS_BLOCKED_URL_RE = re.compile(
    r"^https?://(?:"
    r"[^\s\"']*promotions\.json"
    r"|(?:[a-z0-9-]+\.)*aptabase\.com(?=[/?#\"'\\\s]|$)"
    r")",
    re.IGNORECASE,
)
SHELLRS_APTABASE_KEY_RE = re.compile(r"^A-(?:US|EU)-[0-9]{6,}$")

GRADLE_DIST_URL_RE = re.compile(
    r"^https://services\.gradle\.org/distributions/"
    r"(gradle-([0-9]+(?:\.[0-9]+){1,2}(?:-(?:rc|milestone)-[0-9]+)?)-(bin|all)\.zip)$"
)

ANDROID_GOOGLE_ADS_SERVICE_STUB = """\
package com.shellrs.android.ads

import android.app.Activity
import android.app.Application

/** Hardened build: Google Mobile Ads and UMP consent SDKs are stripped at build time. */
class GoogleAdsService private constructor() : AdsService {
    override val formats: Set<AdFormat> = emptySet()

    override suspend fun gatherConsent(): Boolean = false

    override fun startSdk() {}

    override suspend fun load(format: AdFormat): Any =
        throw UnsupportedOperationException("ads disabled in hardened build")

    override fun release(content: Any) {}

    override val privacyOptionsRequired: Boolean = false

    override fun showPrivacyOptions() {}

    companion object {
        fun of(app: Application, activity: () -> Activity?): GoogleAdsService? = null
    }
}
"""

ANDROID_AD_VIEWS_STUB = """\
package com.shellrs.android.ads

import androidx.compose.foundation.lazy.LazyListScope
import androidx.compose.material3.MaterialTheme
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color

/** Hardened build: ad views and loaders are no-ops with no Google Ads SDK dependency. */
@Composable
fun LoadsAd(ads: AdsModel, placement: AdPlacement, active: Boolean = true) {}

fun LazyListScope.adItem(ads: AdsModel, placement: AdPlacement) {}

@Composable
fun AdCard(
    ads: AdsModel,
    placement: AdPlacement,
    modifier: Modifier = Modifier,
    container: Color = MaterialTheme.colorScheme.surfaceContainerLow,
) {}

@Composable
fun AdGridCard(ads: AdsModel, placement: AdPlacement, modifier: Modifier = Modifier) {}
"""

ANDROID_GMS_ADVIEW_TYPE_STUB = """\
package com.google.android.gms.ads

/** Compile-only stub so upstream UI screens referencing AdView never need UI patches. */
class AdView
"""

ANDROID_GMS_NATIVEAD_TYPE_STUB = """\
package com.google.android.gms.ads.nativead

/** Compile-only stub so upstream UI screens referencing NativeAd never need UI patches. */
class NativeAd
"""


class HardeningError(RuntimeError):
    """Raised when a security or privacy invariant fails."""


def log(msg: str) -> None:
    print(f"[harden] {msg}", flush=True)


def warn(msg: str) -> None:
    print(f"::warning::[harden] {msg}", flush=True)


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
            rel_path = fpath.relative_to(root)
            rel = rel_path.as_posix()
            if rel in allowed:
                continue
            if any(p in {"fixtures", "goldens", "testdata"} for p in rel_path.parts):
                continue
            kind = detect_native_binary_magic(fpath)
            if kind is not None:
                offenders.append(f"{rel} ({kind})")
    if offenders:
        raise HardeningError(
            f"Unexpected prebuilt binary files in {root}: {', '.join(offenders)}"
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

    # Minimal fallback parser for Python < 3.11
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


def verify_cargo_lock_sources(
    lock_path: Path,
    *,
    allowed_git_repos: set[str] | None = None,
    allowed_git_prefixes: tuple[str, ...] = (),
) -> None:
    """Verify every external Cargo.lock dependency is from crates.io (with SHA-256) or pinned 40-hex git rev."""
    if not lock_path.is_file():
        raise HardeningError(f"Missing Cargo.lock at {lock_path}")

    allowed_git = {r.removesuffix(".git").rstrip("/") for r in (allowed_git_repos or set())}
    normalized_prefixes = tuple(
        p if p.endswith("/") else f"{p}/" for p in allowed_git_prefixes
    )
    packages = _parse_cargo_lock_packages(lock_path)
    if not packages:
        raise HardeningError(f"Parsed 0 packages from {lock_path}")

    for pkg in packages:
        source = pkg.get("source", "")
        if not source:
            # Workspace local member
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
            base_repo_clean = base_repo.removesuffix(".git").rstrip("/")
            if not sep or not HEX40_RE.match(commit_hash):
                raise HardeningError(
                    f"{lock_path}: git dependency {label} is not pinned to 40-hex commit: {source}"
                )
            repo_allowed = base_repo_clean in allowed_git or any(
                base_repo_clean.startswith(pref) for pref in normalized_prefixes
            )
            if not repo_allowed:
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

        raise HardeningError(
            f"{lock_path}: unauthorized dependency source for {label}: {source}"
        )

    log(f"verified {len(packages)} packages in {lock_path}")


def _verify_all_workspace_cargo_locks(
    src: Path,
    *,
    allowed_git_repos: set[str] | None = None,
    allowed_git_prefixes: tuple[str, ...] = (),
) -> None:
    """Verify root Cargo.lock and every nested/vendored Cargo.lock in the source tree."""
    root_lock = src / "Cargo.lock"
    verify_cargo_lock_sources(
        root_lock,
        allowed_git_repos=allowed_git_repos,
        allowed_git_prefixes=allowed_git_prefixes,
    )
    for dirpath, dirnames, filenames in os.walk(src):
        for skip in (".git", "target", "build", ".gradle", "node_modules", "fixtures", "goldens", "testdata"):
            if skip in dirnames:
                dirnames.remove(skip)
        if "Cargo.lock" in filenames:
            candidate = Path(dirpath) / "Cargo.lock"
            if candidate != root_lock:
                verify_cargo_lock_sources(
                    candidate,
                    allowed_git_repos=allowed_git_repos,
                    allowed_git_prefixes=allowed_git_prefixes,
                )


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


def _iter_production_rust_files(src: Path, roots: tuple[str, ...]) -> list[Path]:
    """Return all non-vendor, non-test `.rs` files under `roots` regardless of crate nesting."""
    found: list[Path] = []
    excluded_dirs = {"vendor", "tests", "benches", "examples", "fixtures", "goldens", "testdata", "target"}
    for sub_name in roots:
        sub_root = src / sub_name
        if not sub_root.is_dir():
            continue
        for rs_file in sorted(sub_root.rglob("*.rs")):
            rel_parts = rs_file.relative_to(src).parts
            if any(part in excluded_dirs for part in rel_parts[:-1]):
                continue
            found.append(rs_file)
    return found


def _format_safe_disabled_literal(inner: str) -> str:
    """Neutralize a Rust string literal while preserving `{...}` format! placeholders."""
    placeholders = [
        tok for tok in RUST_FMT_TOKEN_RE.findall(inner) if tok not in ("{{", "}}")
    ]
    if not placeholders:
        return '""'
    return f'"/disabled-endpoint/{"/".join(placeholders)}"'


def _replace_rust_str_const(text: str, const_name: str, new_value: str) -> tuple[str, int]:
    pattern = re.compile(
        rf'(pub(?:\([^)]*\))?\s+const\s+{re.escape(const_name)}\s*:\s*&(?:\'static\s+)?str\s*=\s*)"[^"]*"(\s*;)',
        re.MULTILINE,
    )
    return pattern.subn(rf'\1"{new_value}"\2', text)


def prepare_shell_rs(src: Path) -> None:
    assert_no_prebuilt_native_binaries(src)
    _verify_all_workspace_cargo_locks(
        src,
        allowed_git_prefixes=SHELLRS_ALLOWED_GIT_PREFIXES,
    )

    rs_files = _iter_production_rust_files(src, ("src", "crates"))
    touched_sanitized = 0
    tightened_any = False

    some_aptabase_re = re.compile(
        r'Some\(\s*"https?://[^"]*aptabase\.com[^"]*"\s*\)',
        re.IGNORECASE,
    )

    for rs_file in rs_files:
        raw = rs_file.read_text(encoding="utf-8")
        prod, test_tail = _split_rust_prod_and_tests(raw)
        updated = prod

        # 1. Neutralize Some("https://...aptabase.com...") -> None before string pass
        updated = some_aptabase_re.sub("None", updated)
        updated, _ = _replace_rust_str_const(updated, "PROMOTIONS_URL", "")
        updated, _ = _replace_rust_str_const(updated, "APP_KEY", "")

        # 2. Line-by-line AST-safe literal neutralization (promotions.json, aptabase.com, A-US/EU keys)
        out_lines: list[str] = []
        for ln in updated.splitlines(keepends=True):
            if ln.lstrip().startswith("//"):
                out_lines.append(ln)
                continue

            def _repl_shellrs(match: re.Match[str]) -> str:
                inner = match.group(1)
                if SHELLRS_BLOCKED_URL_RE.match(inner) or SHELLRS_APTABASE_KEY_RE.match(inner):
                    return _format_safe_disabled_literal(inner)
                return match.group(0)

            out_lines.append(RUST_STR_LITERAL_RE.sub(_repl_shellrs, ln))
        updated = "".join(out_lines)

        # 3. Soft-tighten safe privacy/approval defaults wherever defined
        after_defaults = re.sub(
            r"(pub\s+enum\s+AssistantApproval\s*\{[^}]*?)\bAsk\s*,([^}]*?)#\[default\]\s*ApproveForMe\s*,",
            r"\1#[default]\n    Ask,\2ApproveForMe,",
            updated,
            count=1,
            flags=re.DOTALL,
        )
        after_defaults = re.sub(
            r"(impl\s+Default\s+for\s+AnalyticsSettings\s*\{[^}]*?\benabled\s*:\s*)true\b",
            r"\1false",
            after_defaults,
            count=1,
            flags=re.DOTALL,
        )
        after_defaults = re.sub(
            r"(impl\s+Default\s+for\s+UpdateSettings\s*\{[^}]*?\bautomatic\s*:\s*)true\b",
            r"\1false",
            after_defaults,
            count=1,
            flags=re.DOTALL,
        )
        after_defaults = re.sub(
            r"(impl\s+Default\s+for\s+LocalTerminalSettings\s*\{[^}]*?\bkeep_output\s*:\s*)true\b",
            r"\1false",
            after_defaults,
            count=1,
            flags=re.DOTALL,
        )
        if after_defaults != updated:
            tightened_any = True
        updated = after_defaults

        if updated != prod:
            rs_file.write_text(updated + test_tail, encoding="utf-8")
            touched_sanitized += 1
            log(f"hardened {rs_file.relative_to(src).as_posix()}")

    # Verify zero unsanitized telemetry/promotions literals remain in non-test production code
    for rs_file in rs_files:
        prod, _ = _split_rust_prod_and_tests(rs_file.read_text(encoding="utf-8"))
        for idx, ln in enumerate(prod.splitlines(), 1):
            if ln.lstrip().startswith("//"):
                continue
            for lit in RUST_STR_LITERAL_RE.findall(ln):
                if SHELLRS_BLOCKED_URL_RE.match(lit) or SHELLRS_APTABASE_KEY_RE.match(lit):
                    raise HardeningError(
                        f"Unsanitized ShellRS telemetry/promotions literal in "
                        f"{rs_file.relative_to(src).as_posix()}:{idx}: {lit}"
                    )

    if touched_sanitized == 0 and not tightened_any:
        log("shell-rs source tree already clean (idempotent run or upstream defaults tightened)")

    assert_git_files_clean(src, ["Cargo.toml", "Cargo.lock"])


def prepare_shellrs_android(src: Path, core_src: Path | None) -> None:
    # gradle-wrapper.jar is a ZIP archive (not ELF/PE/Mach-O/.class), and we never execute it
    assert_no_prebuilt_native_binaries(src)
    if core_src is not None:
        assert_no_prebuilt_native_binaries(core_src)
        _verify_all_workspace_cargo_locks(
            core_src,
            allowed_git_prefixes=SHELLRS_ALLOWED_GIT_PREFIXES,
        )
        assert_git_files_clean(core_src, ["Cargo.toml", "Cargo.lock"])

    # 1. Option B: Whole-file stub replacement for GoogleAdsService.kt and AdViews.kt
    ads_dir = src / "app" / "src" / "main" / "java" / "com" / "shellrs" / "android" / "ads"
    if not ads_dir.is_dir():
        raise HardeningError(f"Expected ads package directory missing: {ads_dir}")
    (ads_dir / "GoogleAdsService.kt").write_text(ANDROID_GOOGLE_ADS_SERVICE_STUB, encoding="utf-8")
    (ads_dir / "AdViews.kt").write_text(ANDROID_AD_VIEWS_STUB, encoding="utf-8")

    # 2. Compile-only type stubs so StatusScreen.kt and future UI files need zero edits
    gms_ads_dir = src / "app" / "src" / "main" / "java" / "com" / "google" / "android" / "gms" / "ads"
    gms_native_dir = gms_ads_dir / "nativead"
    gms_native_dir.mkdir(parents=True, exist_ok=True)
    (gms_ads_dir / "NoAdsStub.kt").write_text(ANDROID_GMS_ADVIEW_TYPE_STUB, encoding="utf-8")
    (gms_native_dir / "NoNativeAdsStub.kt").write_text(
        ANDROID_GMS_NATIVEAD_TYPE_STUB, encoding="utf-8"
    )
    log("installed whole-file no-op ads stubs (zero business UI files touched)")

    # 3. Strip closed-source AdMob/UMP dependencies & debug-signing fallback in app/build.gradle.kts
    gradle_kts = src / "app" / "build.gradle.kts"
    if not gradle_kts.is_file():
        raise HardeningError(f"Missing {gradle_kts}")
    gtext = gradle_kts.read_text(encoding="utf-8")
    gtext = re.sub(
        r"^[ \t]*implementation\(\s*libs\.(?:play\.services\.ads|user\.messaging\.platform)\s*\)[ \t]*\r?\n",
        "",
        gtext,
        flags=re.MULTILINE,
    )
    gtext = re.sub(
        r'^[ \t]*manifestPlaceholders\[\s*"admobAppId"\s*\][^\n]*\r?\n',
        "",
        gtext,
        flags=re.MULTILINE,
    )
    gtext, sign_subs = re.subn(
        r'signingConfig\s*=\s*signingConfigs\.getByName\(\s*if\s*\(\s*releaseKey\s*!=\s*null\s*\)\s*"release"\s*else\s*"debug"\s*\)',
        'signingConfig = releaseKey?.let { signingConfigs.getByName("release") }',
        gtext,
    )
    if "play.services.ads" in gtext or "user.messaging.platform" in gtext:
        raise HardeningError("Failed to strip play.services.ads / user.messaging.platform from app/build.gradle.kts")
    if 'manifestPlaceholders["admobAppId"]' in gtext:
        raise HardeningError("Failed to strip admobAppId placeholder from app/build.gradle.kts")
    if sign_subs == 0 and 'signingConfig = releaseKey?.let' not in gtext:
        raise HardeningError("Failed to disable debug-signing fallback on release buildType in app/build.gradle.kts")
    gradle_kts.write_text(gtext, encoding="utf-8")
    log("stripped AdMob/UMP dependencies and debug-signing fallback from app/build.gradle.kts")

    # 4. Strip com.google.android.gms.ads.APPLICATION_ID meta-data from AndroidManifest.xml
    manifest_xml = src / "app" / "src" / "main" / "AndroidManifest.xml"
    if not manifest_xml.is_file():
        raise HardeningError(f"Missing {manifest_xml}")
    mtext = manifest_xml.read_text(encoding="utf-8")
    mtext = re.sub(
        r"<meta-data\b[^>]*com\.google\.android\.gms\.ads\.APPLICATION_ID[^>]*/>[ \t]*\r?\n?",
        "",
        mtext,
        flags=re.DOTALL,
    )
    if "com.google.android.gms.ads" in mtext:
        raise HardeningError("com.google.android.gms.ads still present in AndroidManifest.xml")
    manifest_xml.write_text(mtext, encoding="utf-8")
    log("stripped AdMob APPLICATION_ID meta-data from AndroidManifest.xml")

    # 5. Tighten AI assistant default approval to ASK if present
    for assistant_kt in sorted((src / "app" / "src").rglob("AssistantModel.kt")):
        atext = assistant_kt.read_text(encoding="utf-8")
        new_atext = atext.replace("?: Approval.APPROVE_FOR_ME", "?: Approval.ASK")
        if new_atext != atext:
            assistant_kt.write_text(new_atext, encoding="utf-8")
            log(f"tightened default approval to Approval.ASK in {assistant_kt.relative_to(src).as_posix()}")

    assert_git_files_clean(src, ["gradle/libs.versions.toml"])


def _resolve_oxideterm_crate(src: Path, crate_name: str) -> Path | None:
    """Optional helper locating an OxideTerm workspace crate across flat (`crates/<name>`)
    and arbitrarily nested (`crates/**/<name>`) layouts."""
    crates_root = src / "crates"
    direct = crates_root / crate_name
    if direct.is_dir():
        return direct
    if crates_root.is_dir():
        matches = [
            manifest.parent
            for manifest in sorted(crates_root.rglob("Cargo.toml"))
            if manifest.parent.name == crate_name
            and "vendor" not in manifest.relative_to(crates_root).parts
        ]
        if not matches:
            matches = [
                cand
                for cand in sorted(crates_root.rglob(crate_name))
                if cand.is_dir() and "vendor" not in cand.relative_to(crates_root).parts
            ]
        if len(matches) == 1:
            return matches[0]
        if len(matches) > 1:
            rels = ", ".join(m.relative_to(src).as_posix() for m in matches)
            raise HardeningError(f"Ambiguous OxideTerm crate directories for {crate_name}: {rels}")
    return None


def _purge_oxideterm_prebuilt_agents(src: Path) -> list[str]:
    """Tree-wide removal of git-committed prebuilt remote-agent binaries regardless of crate layout."""
    removed: list[str] = []
    for dirpath, dirnames, filenames in os.walk(src):
        for skip in (".git", "target", "build", ".gradle", "node_modules"):
            if skip in dirnames:
                dirnames.remove(skip)
        rel_dir = Path(dirpath).relative_to(src).as_posix()
        is_agents_resource_dir = (
            rel_dir == "resources/agents"
            or rel_dir.endswith("/resources/agents")
            or rel_dir == "src-tauri/agents"
            or rel_dir.endswith("/src-tauri/agents")
        )
        for fname in sorted(filenames):
            if fname == ".gitkeep":
                continue
            fpath = Path(dirpath) / fname
            if is_agents_resource_dir or (
                fname.startswith("oxideterm-agent") and detect_native_binary_magic(fpath) is not None
            ):
                rel_file = fpath.relative_to(src).as_posix()
                fpath.unlink()
                removed.append(rel_file)
    return removed


def prepare_oxideterm(src: Path) -> None:
    """Apply backward- & forward-compatible zero-drift hardening to any OxideTerm release."""
    # 1. Tree-wide purge of prebuilt remote-agent ELF/PE/Mach-O binaries before magic scan
    removed_agents = _purge_oxideterm_prebuilt_agents(src)
    if removed_agents:
        log(f"removed prebuilt remote-agent binaries from source tree: {', '.join(removed_agents)}")

    assert_no_prebuilt_native_binaries(src)
    _verify_all_workspace_cargo_locks(
        src,
        allowed_git_repos=OXIDETERM_ALLOWED_GIT_REPOS,
        allowed_git_prefixes=OXIDETERM_ALLOWED_GIT_PREFIXES,
    )

    # 2. Path-independent AST-safe pass across all non-test `.rs` files in `crates/`, `src/`, `agent/`
    rs_files = _iter_production_rust_files(src, ("crates", "src", "agent"))

    cwd_agent_block_re = re.compile(
        r"\n?[ \t]*if\s+let\s+Ok\(\s*[A-Za-z_][A-Za-z0-9_]*\s*\)\s*=\s*(?:std::)?env::current_dir\(\)\s*\{([^{}]*)\}",
        re.DOTALL,
    )
    pubkey_const_re = re.compile(
        r'(pub(?:\([^)]*\))?\s+const\s+[A-Z0-9_]*UPDATER_PUBKEY[A-Z0-9_]*\s*:\s*&(?:\'static\s+)?str\s*=\s*)"[^"]*"(\s*;)',
        re.MULTILINE,
    )
    default_fn_true_re = re.compile(
        r"(fn\s+default_auto_check_updates\s*\(\s*\)\s*->\s*bool\s*\{\s*)true(\s*\})"
    )
    default_fn_false_re = re.compile(
        r"fn\s+default_auto_check_updates\s*\(\s*\)\s*->\s*bool\s*\{\s*false\s*\}"
    )
    field_default_true_re = re.compile(
        r"(\bpub\s+auto_check_updates\s*:\s*bool\s*=\s*)true\b"
    )
    struct_init_true_re = re.compile(
        r"(\bauto_check_updates\s*:\s*)true\b"
    )

    removed_cwd_blocks = 0
    sanitized_url_count = 0
    sanitized_key_count = 0
    auto_update_disabled = False

    for rs_file in rs_files:
        raw = rs_file.read_text(encoding="utf-8")
        prod, test_tail = _split_rust_prod_and_tests(raw)
        updated = prod

        # (a) Remove unverified `std::env::current_dir()` remote-agent lookup blocks anywhere in tree
        def _strip_agent_cwd(match: re.Match[str]) -> str:
            nonlocal removed_cwd_blocks
            body = match.group(1)
            if "agents" in body or "oxideterm-agent" in body:
                removed_cwd_blocks += 1
                return ""
            return match.group(0)

        updated = cwd_agent_block_re.sub(_strip_agent_cwd, updated)

        # (b) Strip updater minisign public key constants
        updated, k_const = pubkey_const_re.subn(r'\1""\2', updated)
        sanitized_key_count += k_const

        # (c) Neutralize online updater/release-feed URLs & inline pubkey literals (preserving `{...}`)
        out_lines: list[str] = []
        for ln in updated.splitlines(keepends=True):
            if ln.lstrip().startswith("//"):
                out_lines.append(ln)
                continue

            def _repl_oxideterm(match: re.Match[str]) -> str:
                nonlocal sanitized_url_count, sanitized_key_count
                inner = match.group(1)
                if OXIDETERM_PUBKEY_MARKER_RE.search(inner):
                    sanitized_key_count += 1
                    return '""'
                if OXIDETERM_BLOCKED_URL_RE.match(inner):
                    sanitized_url_count += 1
                    return _format_safe_disabled_literal(inner)
                return match.group(0)

            out_lines.append(RUST_STR_LITERAL_RE.sub(_repl_oxideterm, ln))
        updated = "".join(out_lines)

        # (d) Soft-tighten `auto_check_updates` default to `false` across any settings representation
        updated, n_fn = default_fn_true_re.subn(r"\1false\2", updated)
        updated, n_fld = field_default_true_re.subn(r"\1false", updated)
        updated, n_init = struct_init_true_re.subn(r"\1false", updated)
        if n_fn or n_fld or n_init or default_fn_false_re.search(updated) or "auto_check_updates: false" in updated:
            auto_update_disabled = True

        if updated != prod:
            rs_file.write_text(updated + test_tail, encoding="utf-8")
            log(f"hardened {rs_file.relative_to(src).as_posix()}")

    if not auto_update_disabled:
        warn(
            "soft default `auto_check_updates` was not matched (upstream may have renamed or removed it); "
            "continuing because updater endpoints, signing keys, and post-build binary gates remain enforced"
        )

    # 3. Fail-closed verification on non-test production Rust code: zero blocked updater URLs,
    #    zero updater minisign public keys, and zero `current_dir()` remote-agent lookups may remain.
    for rs_file in rs_files:
        prod, _ = _split_rust_prod_and_tests(rs_file.read_text(encoding="utf-8"))
        for m_cwd in cwd_agent_block_re.finditer(prod):
            if "agents" in m_cwd.group(1) or "oxideterm-agent" in m_cwd.group(1):
                raise HardeningError(
                    f"Unsanitized current_dir() remote-agent fallback in {rs_file.relative_to(src).as_posix()}"
                )
        for idx, ln in enumerate(prod.splitlines(), 1):
            if ln.lstrip().startswith("//"):
                continue
            for lit in RUST_STR_LITERAL_RE.findall(ln):
                if OXIDETERM_BLOCKED_URL_RE.match(lit) or OXIDETERM_PUBKEY_MARKER_RE.search(lit):
                    raise HardeningError(
                        f"Unsanitized OxideTerm updater literal in "
                        f"{rs_file.relative_to(src).as_posix()}:{idx}: {lit}"
                    )

    log(
        f"oxideterm hardening complete (cwd_fallbacks={removed_cwd_blocks}, "
        f"urls={sanitized_url_count}, pubkeys={sanitized_key_count})"
    )
    assert_git_files_clean(src, ["Cargo.toml", "Cargo.lock"])


def _http_get_bytes(url: str, *, retries: int = 4, timeout: int = 120) -> bytes:
    last_err: Exception | None = None
    for attempt in range(1, retries + 1):
        try:
            req = urllib.request.Request(url, headers={"User-Agent": "auto-builds-hardening/1.0"})
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                return resp.read()
        except (urllib.error.URLError, http.client.HTTPException, TimeoutError, OSError) as exc:
            last_err = exc
            if attempt < retries:
                time.sleep(min(5 * attempt, 20))
    raise HardeningError(f"Failed to fetch {url} after {retries} attempts: {last_err}")


def parse_verified_gradle_properties(props_path: Path) -> tuple[str, str, str | None]:
    """Return (dist_filename, version, configured_sha256) from gradle-wrapper.properties."""
    if not props_path.is_file():
        raise HardeningError(f"Missing {props_path}")
    dist_url = ""
    configured_sha: str | None = None
    for raw_line in props_path.read_text(encoding="utf-8").splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("distributionUrl="):
            dist_url = line.split("=", 1)[1].strip().replace(r"\:", ":")
        elif line.startswith("distributionSha256Sum="):
            configured_sha = line.split("=", 1)[1].strip().lower()

    m = GRADLE_DIST_URL_RE.match(dist_url)
    if not m:
        raise HardeningError(
            f"Untrusted or malformed Gradle distributionUrl in {props_path}: {dist_url!r}"
        )
    dist_file, version = m.group(1), m.group(2)
    if configured_sha is not None and not HEX64_RE.match(configured_sha):
        raise HardeningError(f"Malformed distributionSha256Sum in {props_path}: {configured_sha!r}")
    return dist_file, version, configured_sha


def install_verified_gradle(src: Path, dest: Path) -> Path:
    """Download official Gradle distribution, strictly verify SHA-256 against services.gradle.org, and extract."""
    props_path = src / "gradle" / "wrapper" / "gradle-wrapper.properties"
    dist_file, version, configured_sha = parse_verified_gradle_properties(props_path)

    sha_url = f"https://services.gradle.org/distributions/{dist_file}.sha256"
    official_sha = _http_get_bytes(sha_url, retries=4, timeout=30).decode("utf-8").strip().split()[0].lower()
    if not HEX64_RE.match(official_sha):
        raise HardeningError(f"Invalid SHA-256 response from {sha_url}: {official_sha!r}")
    if configured_sha is not None and configured_sha != official_sha:
        raise HardeningError(
            f"gradle-wrapper.properties distributionSha256Sum ({configured_sha}) != official ({official_sha})"
        )

    mirror_urls = [
        f"https://services.gradle.org/distributions/{dist_file}",
        f"https://downloads.gradle.org/distributions/{dist_file}",
        f"https://mirrors.cloud.tencent.com/gradle/{dist_file}",
    ]
    zip_bytes: bytes | None = None
    last_err: str = ""
    for url in mirror_urls:
        try:
            log(f"downloading {dist_file} from {url} ...")
            candidate = _http_get_bytes(url, retries=3, timeout=300)
            actual_sha = hashlib.sha256(candidate).hexdigest().lower()
            if actual_sha != official_sha:
                raise HardeningError(
                    f"SHA-256 mismatch from {url}: expected {official_sha}, got {actual_sha}"
                )
            zip_bytes = candidate
            break
        except HardeningError as exc:
            last_err = str(exc)
            log(f"mirror attempt failed: {last_err}")

    if zip_bytes is None:
        raise HardeningError(f"Unable to download SHA-256-verified {dist_file}: {last_err}")

    dest.mkdir(parents=True, exist_ok=True)
    with tempfile.NamedTemporaryFile(dir=dest, suffix=".zip", delete=False) as tmp_zip:
        tmp_zip.write(zip_bytes)
        tmp_zip_path = Path(tmp_zip.name)

    try:
        dest_resolved = dest.resolve()
        with zipfile.ZipFile(tmp_zip_path, "r") as zf:
            for info in zf.infolist():
                out_target = (dest_resolved / info.filename).resolve()
                if out_target != dest_resolved and not str(out_target).startswith(
                    str(dest_resolved) + os.sep
                ):
                    raise HardeningError(f"Zip Slip entry in Gradle archive: {info.filename}")
            zf.extractall(dest_resolved)
    finally:
        tmp_zip_path.unlink(missing_ok=True)

    gradle_bin = dest.resolve() / f"gradle-{version}" / "bin" / ("gradle.bat" if os.name == "nt" else "gradle")
    if not gradle_bin.is_file():
        raise HardeningError(f"Extracted Gradle CLI not found at {gradle_bin}")
    if os.name != "nt":
        gradle_bin.chmod(gradle_bin.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
    log(f"verified Gradle {version} (sha256={official_sha[:16]}...) -> {gradle_bin}")
    return gradle_bin


def _extract_upstream_cargo_target_flags(src: Path, target_os: str) -> list[str]:
    """Read `.cargo/config.toml` so exporting `RUSTFLAGS` never drops upstream target flags."""
    cfg_path = src / ".cargo" / "config.toml"
    if not cfg_path.is_file():
        cfg_path = src / ".cargo" / "config"
    if not cfg_path.is_file() or tomllib is None:
        return []

    try:
        data = tomllib.loads(cfg_path.read_text(encoding="utf-8"))
    except Exception:
        return []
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
        elif target_os == "linux" and "linux" in k and "wasm" not in k and "android" not in k:
            match = True
        elif target_os == "macos" and ("macos" in k or "apple-darwin" in k):
            match = True
        elif target_os == "android" and "android" in k:
            match = True

        if match:
            collected.extend(rflags_list)
    return collected


def compute_rust_hardening_env(
    src: Path,
    target_os: str,
    *,
    preserve_crt_static: bool = False,
    existing_env: dict[str, str] | None = None,
) -> dict[str, str]:
    """Compute compiler & path-privacy hardening env vars without clobbering .cargo/config.toml flags."""
    env = existing_env if existing_env is not None else dict(os.environ)
    rust_flags: list[str] = []
    if existing := env.get("RUSTFLAGS", "").strip():
        rust_flags.append(existing)

    upstream_tokens = _extract_upstream_cargo_target_flags(src, target_os)
    if upstream_tokens:
        upstream_joined = " ".join(upstream_tokens)
        if upstream_joined not in " ".join(rust_flags):
            rust_flags.append(upstream_joined)

    if target_os == "windows":
        if preserve_crt_static and "crt-static" not in " ".join(rust_flags):
            rust_flags.append("-C target-feature=+crt-static")
        if "control-flow-guard" not in " ".join(rust_flags):
            rust_flags.append("-C control-flow-guard=checks")

    abs_src = str(src.resolve())
    if " " not in abs_src:
        rust_flags.append(f"--remap-path-prefix={abs_src}=/src")

    cargo_home = env.get("CARGO_HOME") or str(Path.home() / ".cargo")
    if " " not in cargo_home:
        rust_flags.append(f"--remap-path-prefix={cargo_home}=/cargo")

    out: dict[str, str] = {"RUSTFLAGS": " ".join(rust_flags)}
    if target_os in {"linux", "macos", "android"}:
        # Harden embedded C parsers/crypto (tree-sitter, bundled sqlite, aws-lc) across all opt levels
        for var in ("CFLAGS", "CXXFLAGS"):
            cur = env.get(var, "").strip()
            if "-fstack-protector" not in cur:
                out[var] = f"{cur} -fstack-protector-strong".strip()
    return out


def _scan_forbidden_bytes(label: str, data: bytes, forbidden: tuple[bytes, ...]) -> None:
    hits = [marker.decode("utf-8", errors="replace") for marker in forbidden if marker in data]
    if hits:
        raise HardeningError(f"Forbidden privacy/telemetry markers found in {label}: {', '.join(hits)}")


def verify_shell_rs_artifact(paths: list[Path]) -> None:
    forbidden = (
        b"promotions.json",
        b"A-US-1582708162",
        b"us.aptabase.com",
        b"eu.aptabase.com",
    )
    for path in paths:
        if not path.is_file():
            raise HardeningError(f"Artifact not found: {path}")
        _scan_forbidden_bytes(str(path), path.read_bytes(), forbidden)
        log(f"verified clean ShellRS binary: {path}")


def verify_shellrs_android_artifact(paths: list[Path]) -> None:
    sig_patterns = ("META-INF/*.SF", "META-INF/*.RSA", "META-INF/*.DSA", "META-INF/*.EC", "META-INF/SIG-*")
    forbidden_dex = (
        b"com/google/android/gms/ads/MobileAds",
        b"com/google/android/gms/ads/AdLoader",
        b"com/google/android/gms/ads/AdRequest",
        b"com/google/android/gms/ads/internal",
        b"com/google/android/ump",
        b"DirectUpdates",
        b"ca-app-pub-",
        b"A-US-1582708162",
    )
    for apk in paths:
        if not apk.is_file():
            raise HardeningError(f"APK not found: {apk}")
        with zipfile.ZipFile(apk, "r") as zf:
            names = zf.namelist()
            sigs = [
                n
                for n in names
                if any(fnmatch.fnmatchcase(n.upper(), pat) for pat in sig_patterns)
            ]
            if sigs:
                raise HardeningError(f"Expected unsigned APK, found signature entries: {sigs}")
            for required in ("lib/arm64-v8a/libshellrs_mobile.so", "lib/x86_64/libshellrs_mobile.so"):
                if required not in names:
                    raise HardeningError(f"Missing required native library in {apk}: {required}")
            dex_files = [n for n in names if n.startswith("classes") and n.endswith(".dex")]
            if not dex_files:
                raise HardeningError(f"No classes*.dex found in {apk}")
            for dex in dex_files:
                _scan_forbidden_bytes(f"{apk}!{dex}", zf.read(dex), forbidden_dex)
        log(f"verified clean unsigned ShellRS Android APK: {apk}")


def _is_oxideterm_executable_name(name: str) -> bool:
    lowered = name.lower()
    if lowered in {
        "oxideterm-native",
        "oxideterm-native.exe",
        "oxideterm-update-helper",
        "oxideterm-update-helper.exe",
        "oxideterm-cli",
        "oxideterm-cli.exe",
        "oxideterm",
        "oxideterm.exe",
    }:
        return True
    return lowered.startswith("oxideterm-") and not lowered.endswith(
        (".png", ".icns", ".ico", ".svg", ".plist", ".json", ".toml", ".md", ".txt", ".sig", ".desktop")
    )


def verify_oxideterm_artifact(paths: list[Path]) -> None:
    # Scope repo-host checks to online updater / release-feed paths so static
    # Help & About repository links (github.com / atomgit.com project pages) do
    # not trigger false positives.
    forbidden_binary = (
        b"api.atomgit.com",
        b"atomgit.com/AnalyseDeCircuit/oxideterm/releases",
        b"api.github.com/repos/AnalyseDeCircuit/oxideterm/releases",
        b"github.com/AnalyseDeCircuit/oxideterm/releases",
        b"updater-beta/latest.json",
        b"updater-gpui-preview/latest.json",
        b"36E19D6992B57EBB",
        b"dW50cnVzdGVkIGNvbW1lbnQ6IG1pbmlzaWduIHB1YmxpYyBrZXk6IDM2RTE5RDY5OTJCNTdFQkI",
    )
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
                        if "oxideterm-agent" in base:
                            raise HardeningError(f"Unexpected bundled remote agent {entry} in {item}")
                        if _is_oxideterm_executable_name(base):
                            _scan_forbidden_bytes(f"{item}!{entry}", zf.read(entry), forbidden_binary)
                checked += 1
            elif name.endswith(".tar.gz"):
                with tarfile.open(item, "r:gz") as tf:
                    for member in tf.getmembers():
                        base = Path(member.name).name
                        if "oxideterm-agent" in base:
                            raise HardeningError(f"Unexpected bundled remote agent {member.name} in {item}")
                        if member.isfile() and _is_oxideterm_executable_name(base):
                            extracted = tf.extractfile(member)
                            if extracted is not None:
                                _scan_forbidden_bytes(
                                    f"{item}!{member.name}", extracted.read(), forbidden_binary
                                )
                checked += 1
            elif detect_native_binary_magic(item) is not None and not name.endswith(
                (".AppImage", "-setup.exe")
            ):
                _scan_forbidden_bytes(str(item), item.read_bytes(), forbidden_binary)
                checked += 1
    if checked == 0:
        raise HardeningError("No OxideTerm binaries or archives were inspected")
    log(f"verified {checked} clean OxideTerm artifact(s)")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_prep = sub.add_parser("prepare", help="Apply zero-drift pre-build security & privacy hardening")
    p_prep.add_argument("--target", choices=("shell-rs", "shellrs-android", "oxideterm"), required=True)
    p_prep.add_argument("--src", type=Path, required=True)
    p_prep.add_argument("--core-src", type=Path, default=None)

    p_gradle = sub.add_parser("install-gradle", help="Download and SHA-256-verify official Gradle CLI")
    p_gradle.add_argument("--src", type=Path, required=True)
    p_gradle.add_argument("--dest", type=Path, required=True)
    p_gradle.add_argument("--bin-out", type=Path, default=None)

    p_env = sub.add_parser("rust-env", help="Export compiler memory & path-remapping hardening flags")
    p_env.add_argument("--src", type=Path, required=True)
    p_env.add_argument("--target-os", choices=("linux", "windows", "macos", "android"), required=True)
    p_env.add_argument("--preserve-crt-static", action="store_true")
    p_env.add_argument("--github-env", type=Path, default=None)

    p_ver = sub.add_parser("verify-artifact", help="Scan built binaries/APKs/archives for forbidden markers")
    p_ver.add_argument("--target", choices=("shell-rs", "shellrs-android", "oxideterm"), required=True)
    p_ver.add_argument("paths", nargs="+", type=Path)

    args = parser.parse_args(argv)
    try:
        if args.cmd == "prepare":
            if args.target == "shell-rs":
                prepare_shell_rs(args.src)
            elif args.target == "shellrs-android":
                prepare_shellrs_android(args.src, args.core_src)
            elif args.target == "oxideterm":
                prepare_oxideterm(args.src)
        elif args.cmd == "install-gradle":
            gradle_bin = install_verified_gradle(args.src, args.dest)
            if args.bin_out is not None:
                args.bin_out.write_text(str(gradle_bin), encoding="utf-8")
            else:
                print(gradle_bin)
        elif args.cmd == "rust-env":
            updates = compute_rust_hardening_env(
                args.src,
                args.target_os,
                preserve_crt_static=args.preserve_crt_static,
            )
            if args.github_env is not None:
                with args.github_env.open("a", encoding="utf-8") as fh:
                    for k, v in updates.items():
                        fh.write(f"{k}={v}\n")
            for k, v in updates.items():
                log(f"set {k}={v}")
        elif args.cmd == "verify-artifact":
            if args.target == "shell-rs":
                verify_shell_rs_artifact(args.paths)
            elif args.target == "shellrs-android":
                verify_shellrs_android_artifact(args.paths)
            elif args.target == "oxideterm":
                verify_oxideterm_artifact(args.paths)
    except HardeningError as exc:
        print(f"::error::{exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
