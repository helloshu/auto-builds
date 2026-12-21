#!/usr/bin/env python3
"""Zero-drift security and privacy hardening tool for SSH client workflows.

Replaces fragile line-number `.patch` files with:
  1. Pre-build native binary magic-byte scanning & Cargo.lock supply-chain gates.
  2. Whole-file no-op stub replacement (Android Option B: strips closed-source
     Google AdMob & UMP SDKs without touching any upstream Compose UI files).
  3. Idempotent literal constant sanitization (disables promotions, telemetry,
     unverified CWD remote-agent fallback, and upstream auto-updater endpoints).
  4. Verified official Gradle distribution installer (bypasses untrusted
     upstream `gradlew` and `gradle-wrapper.jar`).
  5. Post-build binary / APK / archive byte-stream verification gates.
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

OXIDETERM_ALLOWED_GIT_REPOS = {
    "https://github.com/AnalyseDeCircuit/russh",
    "https://github.com/AnalyseDeCircuit/SSH",
    "https://github.com/AnalyseDeCircuit/nix",
}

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
        for skip in (".git", "target", "build", ".gradle"):
            if skip in dirnames:
                dirnames.remove(skip)
        for fname in sorted(filenames):
            fpath = Path(dirpath) / fname
            rel = fpath.relative_to(root).as_posix()
            if rel in allowed:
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
) -> None:
    """Verify every external Cargo.lock dependency is from crates.io (with SHA-256) or pinned 40-hex git rev."""
    if not lock_path.is_file():
        raise HardeningError(f"Missing Cargo.lock at {lock_path}")

    allowed_git = allowed_git_repos or set()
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
            base_repo = base_repo.removesuffix(".git")
            if not sep or not HEX40_RE.match(commit_hash):
                raise HardeningError(
                    f"{lock_path}: git dependency {label} is not pinned to 40-hex commit: {source}"
                )
            if base_repo not in allowed_git:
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


def _replace_rust_str_const(text: str, const_name: str, new_value: str) -> tuple[str, int]:
    pattern = re.compile(
        rf'(pub(?:\([^)]*\))?\s+const\s+{re.escape(const_name)}\s*:\s*&str\s*=\s*)"[^"]*"(\s*;)',
        re.MULTILINE,
    )
    return pattern.subn(rf'\1"{new_value}"\2', text)


def prepare_shell_rs(src: Path) -> None:
    assert_no_prebuilt_native_binaries(src)
    verify_cargo_lock_sources(src / "Cargo.lock")

    # 1. Strip start-page promotions URL literal (Url::parse("") -> None -> disabled cleanly)
    promo_mod = src / "src" / "promotion" / "mod.rs"
    if promo_mod.is_file():
        text = promo_mod.read_text(encoding="utf-8")
        new_text, count = _replace_rust_str_const(text, "PROMOTIONS_URL", "")
        if count == 0 and "promotions.json" in text:
            new_text = text.replace("https://shellrs.com/api/v1/promotions.json", "")
        if "promotions.json" in new_text:
            raise HardeningError("Failed to sanitize PROMOTIONS_URL in src/promotion/mod.rs")
        promo_mod.write_text(new_text, encoding="utf-8")
        log("sanitized PROMOTIONS_URL in src/promotion/mod.rs")

    # 2. Strip Aptabase APP_KEY & endpoint literals so .rodata carries zero Aptabase domains
    analytics_mod = src / "src" / "analytics" / "mod.rs"
    if analytics_mod.is_file():
        text = analytics_mod.read_text(encoding="utf-8")
        new_text, count = _replace_rust_str_const(text, "APP_KEY", "")
        if count == 0 and "A-US-" in text:
            new_text = re.sub(r'"A-(?:US|EU)-[0-9]+"', '""', text)
        if "A-US-" in new_text or "A-EU-" in new_text:
            raise HardeningError("Failed to sanitize Aptabase APP_KEY in src/analytics/mod.rs")
        analytics_mod.write_text(new_text, encoding="utf-8")
        log("sanitized Aptabase APP_KEY in src/analytics/mod.rs")

    analytics_dir = src / "src" / "analytics"
    if analytics_dir.is_dir():
        for rs_file in sorted(analytics_dir.glob("*.rs")):
            raw = rs_file.read_text(encoding="utf-8")
            if "aptabase.com" not in raw:
                continue
            prod, sep, test_part = raw.partition("#[cfg(test)]")
            new_prod = re.sub(
                r'Some\(\s*"https?://[^"]*aptabase\.com[^"]*"\s*\)',
                "None",
                prod,
            )
            new_prod = re.sub(r'"https?://[^"]*aptabase\.com[^"]*"', '""', new_prod)
            code_only = "\n".join(
                ln for ln in new_prod.splitlines() if not ln.lstrip().startswith("//")
            )
            if "aptabase.com" in code_only:
                raise HardeningError(f"Failed to sanitize aptabase.com literal in {rs_file}")
            rs_file.write_text(new_prod + sep + test_part, encoding="utf-8")
            log(f"sanitized Aptabase endpoint URLs in {rs_file.relative_to(src)}")

    # 3. Tighten safe defaults in src/settings/model.rs (tolerant of upstream refactoring)
    settings_model = src / "src" / "settings" / "model.rs"
    if settings_model.is_file():
        text = settings_model.read_text(encoding="utf-8")
        # Move #[default] from ApproveForMe to Ask in AssistantApproval
        text = re.sub(
            r"(pub\s+enum\s+AssistantApproval\s*\{[^}]*?)\bAsk\s*,([^}]*?)#\[default\]\s*ApproveForMe\s*,",
            r"\1#[default]\n    Ask,\2ApproveForMe,",
            text,
            count=1,
            flags=re.DOTALL,
        )
        # Default AnalyticsSettings::enabled to false
        text = re.sub(
            r"(impl\s+Default\s+for\s+AnalyticsSettings\s*\{[^}]*?\benabled\s*:\s*)true\b",
            r"\1false",
            text,
            count=1,
            flags=re.DOTALL,
        )
        # Default UpdateSettings::automatic to false
        text = re.sub(
            r"(impl\s+Default\s+for\s+UpdateSettings\s*\{[^}]*?\bautomatic\s*:\s*)true\b",
            r"\1false",
            text,
            count=1,
            flags=re.DOTALL,
        )
        # Default LocalTerminalSettings::keep_output to false
        text = re.sub(
            r"(impl\s+Default\s+for\s+LocalTerminalSettings\s*\{[^}]*?\bkeep_output\s*:\s*)true\b",
            r"\1false",
            text,
            count=1,
            flags=re.DOTALL,
        )
        settings_model.write_text(text, encoding="utf-8")
        log("tightened default privacy/approval settings in src/settings/model.rs")

    assert_git_files_clean(src, ["Cargo.toml", "Cargo.lock"])


def prepare_shellrs_android(src: Path, core_src: Path | None) -> None:
    # gradle-wrapper.jar is a ZIP archive (not ELF/PE/Mach-O/.class), and we never execute it
    assert_no_prebuilt_native_binaries(src)
    if core_src is not None:
        assert_no_prebuilt_native_binaries(core_src)
        verify_cargo_lock_sources(core_src / "Cargo.lock")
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
    assistant_kt = (
        src
        / "app"
        / "src"
        / "main"
        / "java"
        / "com"
        / "shellrs"
        / "android"
        / "assistant"
        / "AssistantModel.kt"
    )
    if assistant_kt.is_file():
        atext = assistant_kt.read_text(encoding="utf-8")
        new_atext = atext.replace("?: Approval.APPROVE_FOR_ME", "?: Approval.ASK")
        if new_atext != atext:
            assistant_kt.write_text(new_atext, encoding="utf-8")
            log("tightened AssistantModel default approval to Approval.ASK")

    assert_git_files_clean(src, ["gradle/libs.versions.toml"])


def _resolve_oxideterm_crate(src: Path, crate_name: str) -> Path:
    """Resolve an OxideTerm workspace crate across flat (`crates/<name>`) and grouped (`crates/*/<name>`) layouts."""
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
                for cand in sorted(crates_root.glob(f"*/{crate_name}"))
                if cand.is_dir()
            ]
        if len(matches) == 1:
            return matches[0]
        if len(matches) > 1:
            rels = ", ".join(m.relative_to(src).as_posix() for m in matches)
            raise HardeningError(f"Ambiguous OxideTerm crate directories for {crate_name}: {rels}")
    raise HardeningError(f"Expected OxideTerm crate directory missing under {crates_root}: {crate_name}")


def prepare_oxideterm(src: Path) -> None:
    # 1. Remove git-committed prebuilt remote agent ELF binaries before magic scan
    gpui_app_dir = _resolve_oxideterm_crate(src, "oxideterm-gpui-app")
    agents_dir = gpui_app_dir / "resources" / "agents"
    removed_agents: list[str] = []
    if agents_dir.is_dir():
        for entry in sorted(agents_dir.iterdir()):
            if entry.is_file() and entry.name != ".gitkeep":
                entry.unlink()
                removed_agents.append(entry.name)
    if removed_agents:
        log(f"removed prebuilt remote-agent binaries from source tree: {', '.join(removed_agents)}")

    assert_no_prebuilt_native_binaries(src)
    verify_cargo_lock_sources(
        src / "Cargo.lock",
        allowed_git_repos=OXIDETERM_ALLOWED_GIT_REPOS,
    )
    agent_lock = src / "agent" / "Cargo.lock"
    if agent_lock.is_file():
        verify_cargo_lock_sources(agent_lock)
    for vendor_lock in sorted(src.glob("crates/vendor/*/Cargo.lock")):
        if vendor_lock.is_file():
            verify_cargo_lock_sources(vendor_lock)

    # 2. Remove unverified std::env::current_dir() remote-agent fallback
    ide_fs_dir = _resolve_oxideterm_crate(src, "oxideterm-ide-fs")
    agent_install = ide_fs_dir / "src" / "agent" / "install.rs"
    if not agent_install.is_file():
        raise HardeningError(f"Expected remote-agent installer source missing: {agent_install}")
    itext = agent_install.read_text(encoding="utf-8")
    new_itext = re.sub(
        r"\s*if\s+let\s+Ok\(\s*cwd\s*\)\s*=\s*std::env::current_dir\(\)\s*\{[^}]*\}",
        "",
        itext,
        flags=re.DOTALL,
    )
    if "current_dir()" in new_itext:
        raise HardeningError(
            f"Failed to remove std::env::current_dir() fallback from {agent_install.relative_to(src).as_posix()}"
        )
    if new_itext != itext:
        agent_install.write_text(new_itext, encoding="utf-8")
        log("removed unverified current_dir() remote-agent fallback in oxideterm-ide-fs")

    # 3. Default auto_check_updates to false
    settings_dir = _resolve_oxideterm_crate(src, "oxideterm-settings")
    term_settings = settings_dir / "src" / "model" / "terminal.rs"
    if not term_settings.is_file():
        raise HardeningError(f"Expected settings model source missing: {term_settings}")
    stext = term_settings.read_text(encoding="utf-8")
    new_stext = re.sub(
        r"(fn\s+default_auto_check_updates\s*\(\s*\)\s*->\s*bool\s*\{\s*)true(\s*\})",
        r"\1false\2",
        stext,
        count=1,
    )
    if not re.search(r"fn\s+default_auto_check_updates\s*\(\s*\)\s*->\s*bool\s*\{\s*false\s*\}", new_stext):
        raise HardeningError(
            f"Failed to disable default_auto_check_updates in {term_settings.relative_to(src).as_posix()}"
        )
    if new_stext != stext:
        term_settings.write_text(new_stext, encoding="utf-8")
        log("disabled default_auto_check_updates in oxideterm-settings")

    # 4. Strip upstream updater endpoints & signing pubkey so hardened builds never
    #    phone home to AtomGit/GitHub updater feeds or overwrite themselves.
    update_src_dir = _resolve_oxideterm_crate(src, "oxideterm-update") / "src"
    integrity_rs = update_src_dir / "integrity.rs"
    if not integrity_rs.is_file():
        raise HardeningError(f"Expected updater integrity source missing: {integrity_rs}")
    utext = integrity_rs.read_text(encoding="utf-8")
    utext, _ = _replace_rust_str_const(utext, "OXIDETERM_UPDATER_PUBKEY", "")
    if "36E19D6992B57EBB" in utext or "dW50cnVzdGVkIGNvbW1lbnQ" in utext:
        raise HardeningError("Failed to sanitize OXIDETERM_UPDATER_PUBKEY in oxideterm-update")
    integrity_rs.write_text(utext, encoding="utf-8")

    channel_rs = update_src_dir / "channel.rs"
    if not channel_rs.is_file():
        raise HardeningError(f"Expected updater channel source missing: {channel_rs}")
    ctext = channel_rs.read_text(encoding="utf-8")
    for cname in (
        "STABLE_UPDATE_ENDPOINT",
        "BETA_UPDATE_ENDPOINT",
        "GITHUB_RELEASE_DOWNLOAD_PREFIX",
        "ATOMGIT_RELEASE_DOWNLOAD_PREFIX",
        "ATOMGIT_LATEST_RELEASE_API_URL",
        "ATOMGIT_BETA_UPDATE_ENDPOINT",
    ):
        ctext, _ = _replace_rust_str_const(ctext, cname, "")
    # Strip non-test code lines check
    prod_ctext = ctext.split("#[cfg(test)]", 1)[0]
    if (
        "atomgit.com" in prod_ctext
        or "updater-beta" in prod_ctext
        or "AnalyseDeCircuit/oxideterm/releases" in prod_ctext
    ):
        raise HardeningError("Failed to sanitize updater endpoints in oxideterm-update/src/channel.rs")
    channel_rs.write_text(ctext, encoding="utf-8")

    history_rs = update_src_dir / "history.rs"
    if not history_rs.is_file():
        raise HardeningError(f"Expected updater history source missing: {history_rs}")
    htext = history_rs.read_text(encoding="utf-8")
    for cname in (
        "GITHUB_RELEASES_API_URL",
        "GITHUB_RELEASE_TAG_PREFIX",
        "ATOMGIT_RELEASES_API_URL",
        "ATOMGIT_RELEASE_TAG_PREFIX",
    ):
        htext, _ = _replace_rust_str_const(htext, cname, "")
    prod_htext = htext.split("#[cfg(test)]", 1)[0]
    if "atomgit.com" in prod_htext or "AnalyseDeCircuit/oxideterm/releases" in prod_htext:
        raise HardeningError("Failed to sanitize release history URLs in oxideterm-update/src/history.rs")
    history_rs.write_text(htext, encoding="utf-8")
    log("sanitized upstream online updater endpoints and public key in oxideterm-update")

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
        b"36E19D6992B57EBB",
        b"dW50cnVzdGVkIGNvbW1lbnQ6IG1pbmlzaWduIHB1YmxpYyBrZXk6IDM2RTE5RDY5OTJCNTdFQkI",
    )
    oxideterm_executables = {
        "oxideterm-native",
        "oxideterm-native.exe",
        "oxideterm-update-helper",
        "oxideterm-update-helper.exe",
        "oxideterm",
        "oxideterm.exe",
        "OxideTerm",
        "OxideTerm.exe",
    }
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
                        if "oxideterm-agent" in Path(entry).name:
                            raise HardeningError(f"Unexpected bundled remote agent {entry} in {item}")
                        if Path(entry).name in oxideterm_executables:
                            _scan_forbidden_bytes(f"{item}!{entry}", zf.read(entry), forbidden_binary)
                checked += 1
            elif name.endswith(".tar.gz"):
                with tarfile.open(item, "r:gz") as tf:
                    for member in tf.getmembers():
                        if "oxideterm-agent" in Path(member.name).name:
                            raise HardeningError(f"Unexpected bundled remote agent {member.name} in {item}")
                        if member.isfile() and Path(member.name).name in oxideterm_executables:
                            extracted = tf.extractfile(member)
                            if extracted is not None:
                                _scan_forbidden_bytes(
                                    f"{item}!{member.name}", extracted.read(), forbidden_binary
                                )
                checked += 1
            elif detect_native_binary_magic(item) is not None:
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
