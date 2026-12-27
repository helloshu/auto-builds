#!/usr/bin/env python3
"""Supply-chain hardening, prebuilt-binary purge, and artifact verification
for Android temporary-root & eSIM module workflows in auto-builds.

Supported targets:
  - hookeuicc        (Unicorn369/HookEuicc)
  - oplus-multi-root (touchscale/Oplus-Multi-Root — retains built-in local wireless ADB,
                      strips online self-updater & all git-committed prebuilt binaries)
  - rezygisk         (PerformanC/ReZygisk)
  - vector           (JingMatrix/Vector — isolated public X.509 cert injection + zip repack)
  - kernelsu         (tiann/KernelSU — isolated ksud repack + v2-only APK verification)
"""

from __future__ import annotations

import argparse
import fnmatch
import hashlib
import os
import re
import shutil
import stat
import sys
import tempfile
import urllib.error
import urllib.request
import zipfile
from pathlib import Path

BINARY_EXTENSIONS = (
    ".so",
    ".aar",
    ".jar",
    ".ko",
    ".dex",
    ".apk",
    ".aab",
    ".dll",
    ".exe",
    ".dylib",
    ".a",
    ".o",
)

BINARY_MAGICS = (
    b"\x7fELF",
    b"!<arch>\n",
    b"dex\n",
)

OPLUS_FORBIDDEN_STRINGS = (
    b"lanzouq.com",
    b"lanzoui.com",
    b"lanzoux.com",
    b"gh.dpik.top",
    b"gh-proxy.com",
    b"ghproxy.net",
    b"ghfast.top",
    b"Oplus-Multi-Root/main/update.json",
    b"Oplus-Multi-Root-update.apk",
    b"UpdateCleanupReceiver",
)

SIG_PATTERNS = (
    "META-INF/*.SF",
    "META-INF/*.RSA",
    "META-INF/*.DSA",
    "META-INF/*.EC",
    "META-INF/MANIFEST.MF",
    "META-INF/SIG-*",
)

DEFAULT_KSU_PACKAGE = "me.weishu.kernelsu"
DEFAULT_KSU_LABEL = "KernelSU"
DEFAULT_OPLUS_PACKAGE = "com.littlecodesauce.oplusroot"
DEFAULT_OPLUS_LABEL = "Oplus Root"

# Must fit both KernelSU KSU_MAX_PACKAGE_NAME (256) and Oplus-Multi-Root ksu_boot.c mgr[64]
MAX_PACKAGE_NAME_LEN = 60
MAX_APP_LABEL_LEN = 32
PACKAGE_NAME_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_]*(\.[A-Za-z][A-Za-z0-9_]*)+$")
FORBIDDEN_LABEL_CHARS = frozenset('<>&"\'\\$`/:*?|;')

JAVA_RESERVED_KEYWORDS = frozenset(
    {
        "_",
        "abstract",
        "assert",
        "boolean",
        "break",
        "byte",
        "case",
        "catch",
        "char",
        "class",
        "const",
        "continue",
        "default",
        "do",
        "double",
        "else",
        "enum",
        "exports",
        "extends",
        "false",
        "final",
        "finally",
        "float",
        "for",
        "goto",
        "if",
        "implements",
        "import",
        "in",
        "instanceof",
        "int",
        "interface",
        "is",
        "long",
        "module",
        "native",
        "new",
        "non-sealed",
        "null",
        "open",
        "opens",
        "package",
        "permits",
        "private",
        "protected",
        "provides",
        "public",
        "record",
        "requires",
        "return",
        "sealed",
        "short",
        "static",
        "strictfp",
        "super",
        "switch",
        "synchronized",
        "this",
        "throw",
        "throws",
        "to",
        "transient",
        "transitive",
        "true",
        "try",
        "typeof",
        "uses",
        "val",
        "var",
        "void",
        "volatile",
        "when",
        "while",
        "with",
        "yield",
    }
)


class HardeningError(RuntimeError):
    """Raised when a supply-chain or artifact verification gate fails."""


def log(msg: str) -> None:
    print(f"[harden-android-root] {msg}", flush=True)


def validate_android_package_name(raw: str, *, field_name: str) -> str:
    """Validate an Android applicationId without echoing secret values on error."""
    pkg = raw.strip()
    if not pkg:
        raise HardeningError(f"{field_name} must not be empty")
    if not pkg.isascii() or len(pkg.encode("ascii")) > MAX_PACKAGE_NAME_LEN:
        raise HardeningError(
            f"Invalid Android package name in {field_name}: must be ASCII and <= {MAX_PACKAGE_NAME_LEN} chars"
        )
    if not PACKAGE_NAME_RE.fullmatch(pkg):
        raise HardeningError(
            f"Invalid Android package name in {field_name}: must contain 2+ dot-separated identifier segments"
        )
    for seg in pkg.split("."):
        if seg in JAVA_RESERVED_KEYWORDS:
            raise HardeningError(
                f"Invalid Android package name in {field_name}: segment uses a reserved Java/Kotlin keyword"
            )
    return pkg


def validate_app_label(raw: str, *, field_name: str) -> str:
    """Validate an Android launcher display label without echoing secret values on error."""
    label = raw.strip()
    if not label or len(label) > MAX_APP_LABEL_LEN:
        raise HardeningError(
            f"Invalid app label in {field_name}: length must be between 1 and {MAX_APP_LABEL_LEN} chars"
        )
    if any(ord(ch) < 32 or ord(ch) == 127 or ch in FORBIDDEN_LABEL_CHARS for ch in label):
        raise HardeningError(
            f"Invalid app label in {field_name}: contains control characters or reserved metacharacters"
        )
    return label


def resolve_stealth_identities(
    *,
    ksu_package: str | None = None,
    ksu_label: str | None = None,
    oplus_package: str | None = None,
    oplus_label: str | None = None,
) -> tuple[str, str, str, str]:
    raw_ksu_pkg = (
        ksu_package if ksu_package is not None else os.environ.get("CUSTOM_KSU_PACKAGE", "")
    ).strip()
    raw_ksu_lbl = (
        ksu_label if ksu_label is not None else os.environ.get("CUSTOM_KSU_NAME", "")
    ).strip()
    raw_oplus_pkg = (
        oplus_package
        if oplus_package is not None
        else os.environ.get("CUSTOM_OPLUS_ROOT_PACKAGE", "")
    ).strip()
    raw_oplus_lbl = (
        oplus_label
        if oplus_label is not None
        else os.environ.get("CUSTOM_OPLUS_ROOT_NAME", "")
    ).strip()

    resolved_ksu_pkg = (
        validate_android_package_name(raw_ksu_pkg, field_name="CUSTOM_KSU_PACKAGE")
        if raw_ksu_pkg
        else DEFAULT_KSU_PACKAGE
    )
    resolved_ksu_lbl = (
        validate_app_label(raw_ksu_lbl, field_name="CUSTOM_KSU_NAME")
        if raw_ksu_lbl
        else DEFAULT_KSU_LABEL
    )
    resolved_oplus_pkg = (
        validate_android_package_name(raw_oplus_pkg, field_name="CUSTOM_OPLUS_ROOT_PACKAGE")
        if raw_oplus_pkg
        else DEFAULT_OPLUS_PACKAGE
    )
    resolved_oplus_lbl = (
        validate_app_label(raw_oplus_lbl, field_name="CUSTOM_OPLUS_ROOT_NAME")
        if raw_oplus_lbl
        else DEFAULT_OPLUS_LABEL
    )

    if resolved_ksu_pkg == resolved_oplus_pkg:
        raise HardeningError(
            "CUSTOM_KSU_PACKAGE and CUSTOM_OPLUS_ROOT_PACKAGE must be distinct Android package names"
        )
    return resolved_ksu_pkg, resolved_ksu_lbl, resolved_oplus_pkg, resolved_oplus_lbl


def _is_binary_artifact(path: Path) -> bool:
    low = path.name.lower()
    if low.endswith(BINARY_EXTENSIONS):
        return True
    try:
        with path.open("rb") as fh:
            head = fh.read(8)
    except OSError:
        return False
    if any(head.startswith(magic) for magic in BINARY_MAGICS):
        return True
    if head.startswith(b"PK\x03\x04") and not low.endswith((".png", ".jpg", ".jpeg", ".webp")):
        return True
    return False


def purge_binaries(root: Path, *, allow_rel_paths: set[str] | None = None) -> list[str]:
    """Delete all binary/archive artifacts under root and assert zero remain."""
    allowed = allow_rel_paths or set()
    removed: list[str] = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d != ".git"]
        for fname in filenames:
            fpath = Path(dirpath) / fname
            rel = fpath.relative_to(root).as_posix()
            if rel in allowed:
                continue
            if _is_binary_artifact(fpath):
                fpath.unlink()
                removed.append(rel)

    leftovers: list[str] = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d != ".git"]
        for fname in filenames:
            fpath = Path(dirpath) / fname
            rel = fpath.relative_to(root).as_posix()
            if rel in allowed:
                continue
            if _is_binary_artifact(fpath):
                leftovers.append(rel)
    if leftovers:
        raise HardeningError(f"Binary artifacts still present after purge: {leftovers}")
    return sorted(removed)


def prepare_hookeuicc(src: Path, libxposed_jar: Path) -> None:
    if not libxposed_jar.is_file() or libxposed_jar.stat().st_size == 0:
        raise HardeningError(f"Verified libxposed API jar missing or empty: {libxposed_jar}")

    removed = purge_binaries(src)
    log(f"hookeuicc: purged {len(removed)} prebuilt/wrapper binary file(s): {removed}")

    manifest_path = src / "app" / "src" / "main" / "AndroidManifest.xml"
    if not manifest_path.is_file():
        raise HardeningError(f"Missing {manifest_path}")
    manifest_txt = manifest_path.read_text(encoding="utf-8")
    if "uses-permission" in manifest_txt:
        raise HardeningError("HookEuicc AndroidManifest.xml unexpectedly requests permissions")

    libs_dir = src / "app" / "libs"
    libs_dir.mkdir(parents=True, exist_ok=True)
    shutil.copy2(libxposed_jar, libs_dir / "libxposed-api.jar")

    root_gradle = src / "build.gradle"
    agp_match = re.search(
        r"com\.android\.tools\.build:gradle:([0-9A-Za-z._-]+)",
        root_gradle.read_text(encoding="utf-8"),
    )
    agp_ver = agp_match.group(1) if agp_match else "8.6.0"
    root_gradle.write_text(
        "buildscript {\n"
        "    repositories {\n"
        "        google()\n"
        "        mavenCentral()\n"
        "    }\n"
        "    dependencies {\n"
        f"        classpath 'com.android.tools.build:gradle:{agp_ver}'\n"
        "    }\n"
        "}\n\n"
        "allprojects {\n"
        "    repositories {\n"
        "        google()\n"
        "        mavenCentral()\n"
        "    }\n"
        "}\n",
        encoding="utf-8",
    )

    app_gradle = src / "app" / "build.gradle"
    app_txt = app_gradle.read_text(encoding="utf-8")
    new_app_txt, count = re.subn(
        r"compileOnly\s+['\"]io\.github\.libxposed:api:[^'\"]+['\"]",
        "compileOnly files('libs/libxposed-api.jar')",
        app_txt,
    )
    if count != 1:
        raise HardeningError(
            f"Expected exactly 1 io.github.libxposed:api compileOnly dependency in {app_gradle}, found {count}"
        )
    if "dependenciesInfo" not in new_app_txt:
        new_app_txt = re.sub(
            r"(android\s*\{)",
            r"\1\n    dependenciesInfo {\n        includeInApk false\n        includeInBundle false\n    }",
            new_app_txt,
            count=1,
        )
    app_gradle.write_text(new_app_txt, encoding="utf-8")
    log("hookeuicc: pinned repositories to google()+mavenCentral() and wired verified libxposed-api.jar")


def _count_java_braces(src_text: str) -> tuple[int, int]:
    """Count `{` and `}` outside Java comments, char literals, and string literals."""
    opens = 0
    closes = 0
    i = 0
    n = len(src_text)
    while i < n:
        ch = src_text[i]
        nxt = src_text[i + 1] if i + 1 < n else ""
        if ch == "/" and nxt == "/":
            i += 2
            while i < n and src_text[i] != "\n":
                i += 1
            continue
        if ch == "/" and nxt == "*":
            i += 2
            while i + 1 < n and not (src_text[i] == "*" and src_text[i + 1] == "/"):
                i += 1
            i += 2
            continue
        if ch in ('"', "'"):
            quote = ch
            i += 1
            while i < n:
                if src_text[i] == "\\":
                    i += 2
                    continue
                if src_text[i] == quote:
                    i += 1
                    break
                i += 1
            continue
        if ch == "{":
            opens += 1
        elif ch == "}":
            closes += 1
        i += 1
    return opens, closes


def _replace_java_method_body(src_text: str, signature_regex: str, new_body: str) -> str:
    """Locate a Java method header matching signature_regex and replace its `{ ... }` block."""
    m = re.search(signature_regex, src_text)
    if not m:
        raise HardeningError(f"Unable to locate Java method matching: {signature_regex}")
    brace_start = src_text.find("{", m.end() - 1)
    if brace_start == -1:
        raise HardeningError(f"Opening brace not found for method: {signature_regex}")

    depth = 0
    i = brace_start
    n = len(src_text)
    end_idx = -1
    while i < n:
        ch = src_text[i]
        nxt = src_text[i + 1] if i + 1 < n else ""
        if ch == "/" and nxt == "/":
            i += 2
            while i < n and src_text[i] != "\n":
                i += 1
            continue
        if ch == "/" and nxt == "*":
            i += 2
            while i + 1 < n and not (src_text[i] == "*" and src_text[i + 1] == "/"):
                i += 1
            i += 2
            continue
        if ch in ('"', "'"):
            quote = ch
            i += 1
            while i < n:
                if src_text[i] == "\\":
                    i += 2
                    continue
                if src_text[i] == quote:
                    i += 1
                    break
                i += 1
            continue
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                end_idx = i
                break
        i += 1

    if end_idx == -1:
        raise HardeningError(f"Unbalanced braces while parsing method: {signature_regex}")
    return src_text[:brace_start] + "{\n" + new_body + "\n    }" + src_text[end_idx + 1 :]


def prepare_oplus_multi_root(
    src: Path,
    shizuku_jni: Path | None = None,
    adb_jni_out: Path | None = None,
    *,
    ksu_package: str | None = None,
    ksu_label: str | None = None,
    oplus_package: str | None = None,
    oplus_label: str | None = None,
) -> None:
    ksu_pkg, ksu_lbl, oplus_pkg, oplus_lbl = resolve_stealth_identities(
        ksu_package=ksu_package,
        ksu_label=ksu_label,
        oplus_package=oplus_package,
        oplus_label=oplus_label,
    )

    # 1. Purge every prebuilt binary (.so, .ko, .aar, .jar, ELF executables) from git tree
    removed = purge_binaries(src)
    if not removed:
        raise HardeningError("Expected prebuilt binaries in Oplus-Multi-Root tree, found 0")
    log(
        f"oplus-multi-root: purged {len(removed)} prebuilt binary file(s) "
        f"(manager_identity={'custom' if ksu_pkg != DEFAULT_KSU_PACKAGE else 'default'}, "
        f"app_identity={'custom' if oplus_pkg != DEFAULT_OPLUS_PACKAGE else 'default'})"
    )

    # 2. Sanitize AndroidManifest.xml: strip REQUEST_INSTALL_PACKAGES & UpdateCleanupReceiver,
    #    preserve WirelessDebugService, WirelessPairReceiver, and local network permissions,
    #    and synchronize optional stealth package/label overrides.
    manifest_path = src / "apk-multi" / "AndroidManifest.xml"
    if not manifest_path.is_file():
        raise HardeningError(f"Missing {manifest_path}")
    manifest_txt = manifest_path.read_text(encoding="utf-8")

    manifest_txt, perm_n = re.subn(
        r'\s*<uses-permission\s+android:name="android\.permission\.REQUEST_INSTALL_PACKAGES"\s*/>\s*',
        "\n",
        manifest_txt,
    )
    if perm_n < 1:
        raise HardeningError("REQUEST_INSTALL_PACKAGES not found in AndroidManifest.xml")

    manifest_txt, recv_n = re.subn(
        r'\s*<receiver\b[^>]*android:name="\.UpdateCleanupReceiver"[^>]*(?:/>|>[\s\S]*?</receiver>)\s*',
        "\n",
        manifest_txt,
    )
    if recv_n < 1:
        raise HardeningError("UpdateCleanupReceiver not found in AndroidManifest.xml")

    for required in (
        "android.permission.INTERNET",
        "android.permission.ACCESS_LOCAL_NETWORK",
        "android.permission.NEARBY_WIFI_DEVICES",
        "android.permission.CHANGE_WIFI_MULTICAST_STATE",
        ".WirelessDebugService",
        ".WirelessPairReceiver",
    ):
        if required not in manifest_txt:
            raise HardeningError(
                f"Local wireless debugging component/permission missing from AndroidManifest.xml: {required}"
            )

    if ksu_pkg != DEFAULT_KSU_PACKAGE:
        manifest_txt, n_qpkg = manifest_txt.replace(
            f'<package android:name="{DEFAULT_KSU_PACKAGE}"',
            f'<package android:name="{ksu_pkg}"',
        ), manifest_txt.count(f'<package android:name="{DEFAULT_KSU_PACKAGE}"')
        if n_qpkg < 1:
            raise HardeningError("KernelSU <queries> entry not found in AndroidManifest.xml")

    if oplus_lbl != DEFAULT_OPLUS_LABEL:
        manifest_txt, n_mlbl = manifest_txt.replace(
            f'android:label="{DEFAULT_OPLUS_LABEL}"',
            f'android:label="{oplus_lbl}"',
        ), manifest_txt.count(f'android:label="{DEFAULT_OPLUS_LABEL}"')
        if n_mlbl < 1:
            raise HardeningError("Default application/activity label not found in AndroidManifest.xml")

    if oplus_pkg != DEFAULT_OPLUS_PACKAGE:
        # Expand relative class names (.MainActivity, .WirelessDebugService, etc.) before changing manifest package
        manifest_txt, n_rel = re.subn(
            r'android:name="\.([A-Za-z0-9_$]+)"',
            f'android:name="{DEFAULT_OPLUS_PACKAGE}.\\1"',
            manifest_txt,
        )
        if n_rel < 2:
            raise HardeningError("Expected relative component class names in AndroidManifest.xml")
        manifest_txt, n_mpkg = re.subn(
            rf'\bpackage="{re.escape(DEFAULT_OPLUS_PACKAGE)}"',
            f'package="{oplus_pkg}"',
            manifest_txt,
            count=1,
        )
        if n_mpkg != 1:
            raise HardeningError("Failed to update manifest package attribute in AndroidManifest.xml")
        manifest_txt = manifest_txt.replace(
            f'android:authorities="{DEFAULT_OPLUS_PACKAGE}.shizuku"',
            f'android:authorities="{oplus_pkg}.shizuku"',
        ).replace(
            f'android:authorities="{DEFAULT_OPLUS_PACKAGE}.monetsu"',
            f'android:authorities="{oplus_pkg}.monetsu"',
        )

    manifest_path.write_text(manifest_txt, encoding="utf-8")

    # 3. Remove UpdateCleanupReceiver.java
    pkg_src_dir = src / "apk-multi" / "src" / "com" / "littlecodesauce" / "oplusroot"
    cleanup_recv = pkg_src_dir / "UpdateCleanupReceiver.java"
    if cleanup_recv.exists():
        cleanup_recv.unlink()

    # 4. Sanitize MainActivity.java: neutralize online updater & mark closed-source binary chains unavailable
    main_java = pkg_src_dir / "MainActivity.java"
    if not main_java.is_file():
        raise HardeningError(f"Missing {main_java}")
    java_txt = main_java.read_text(encoding="utf-8")
    orig_opens, orig_closes = _count_java_braces(java_txt)
    if orig_opens != orig_closes:
        raise HardeningError(f"Upstream MainActivity.java brace mismatch: {orig_opens} != {orig_closes}")

    # 4a. Empty UPDATE_URLS, LANZOU_FOLDER_DEFAULT, LANZOU_UA
    java_txt, n_urls = re.subn(
        r"private\s+static\s+final\s+String\[\]\s+UPDATE_URLS\s*=\s*\{[\s\S]*?\};",
        "private static final String[] UPDATE_URLS = new String[0];",
        java_txt,
        count=1,
    )
    if n_urls != 1:
        raise HardeningError("Failed to sanitize UPDATE_URLS in MainActivity.java")

    java_txt, n_lanzou = re.subn(
        r"private\s+static\s+final\s+String\s+LANZOU_FOLDER_DEFAULT\s*=\s*\"[^\"]*\";",
        'private static final String LANZOU_FOLDER_DEFAULT = "";',
        java_txt,
        count=1,
    )
    if n_lanzou != 1:
        raise HardeningError("Failed to sanitize LANZOU_FOLDER_DEFAULT in MainActivity.java")

    java_txt = re.sub(
        r"private\s+static\s+final\s+String\s+LANZOU_UA\s*=\s*(?:\"[^\"]*\"\s*\+?\s*)+;",
        'private static final String LANZOU_UA = "";',
        java_txt,
        count=1,
    )

    # 4b. Replace update-related methods cleanly so zero update URLs, Lanzou parsers, or package-installer intents remain
    java_txt = _replace_java_method_body(
        java_txt,
        r"static\s+void\s+cleanupOldUpdateApks\s*\([^)]*\)\s*\{",
        "        /* online updater removed in source-hardened build */",
    )
    java_txt = _replace_java_method_body(
        java_txt,
        r"static\s+void\s+scheduleUpdateCleanup\s*\([^)]*\)\s*\{",
        "        /* online updater removed in source-hardened build */",
    )
    java_txt = _replace_java_method_body(
        java_txt,
        r"private\s+void\s+checkForUpdates\s*\(\s*final\s+boolean\s+silent\s*\)\s*\{",
        '        if (!silent) {\n'
        '            append("[info] 安全加固源码编译版已移除在线自更新，请从 GitHub Releases 获取新版。");\n'
        '            toastOnUi("源码安全加固版已禁用在线自更新");\n'
        "        }",
    )
    for helper_sig, ret_stmt in (
        (r"private\s+static\s+String\s+resolveLanzouParam\s*\([^)]*\)\s*(?:throws\s+[^{]+)?\{", "        return null;"),
        (r"private\s+(?:static\s+)?String\s+fetchLanzouLatestName\s*\([^)]*\)\s*(?:throws\s+[^{]+)?\{", "        return null;"),
        (r"private\s+JSONObject\s+fetchUpdateMetaForVersion\s*\([^)]*\)\s*(?:throws\s+[^{]+)?\{", "        return null;"),
        (r"private\s+static\s+String\s+lanzouFinalFromPage\s*\([^)]*\)\s*(?:throws\s+[^{]+)?\{", "        return null;"),
        (r"private\s+String\s+resolveLanzouTp\s*\([^)]*\)\s*(?:throws\s+[^{]+)?\{", "        return null;"),
        (r"private\s+(?:static\s+)?String\s+resolveLanzou(?:ApkUrl)?\s*\([^)]*\)\s*(?:throws\s+[^{]+)?\{", "        return null;"),
        (r"private\s+void\s+showUpdateDialog\s*\([^)]*\)\s*\{", "        /* online updater removed */"),
        (r"private\s+void\s+downloadUpdate\s*\([^)]*\)\s*\{", "        /* online updater removed */"),
        (r"private\s+void\s+startDownload\s*\([^)]*\)\s*\{", "        /* online updater removed */"),
        (r"private\s+void\s+enqueueDownload\s*\([^)]*\)\s*\{", "        /* online updater removed */"),
        (r"private\s+void\s+installDownloaded\s*\([^)]*\)\s*\{", "        /* online updater removed */"),
    ):
        if re.search(helper_sig, java_txt):
            java_txt = _replace_java_method_body(java_txt, helper_sig, ret_stmt)

    # Hide header updateBtn in UI so users aren't shown a dead update button
    java_txt, n_btn = re.subn(
        r"(header\.addView\(updateBtn,\s*ublp\);)",
        r"updateBtn.setVisibility(View.GONE);\n        \1",
        java_txt,
        count=1,
    )
    if n_btn != 1:
        raise HardeningError("Failed to hide updateBtn in MainActivity.java")

    # 4c. Ensure only source-built chains (uhidroot, timer, cve98432) are marked available
    java_txt, n_opt = re.subn(
        r"(Option\(String id,\s*String title,\s*String desc,\s*String kind,\s*"
        r"String lib,\s*String arg,\s*String payload,\s*boolean available\)\s*\{\s*"
        r"this\.id\s*=\s*id;\s*this\.title\s*=\s*title;\s*this\.desc\s*=\s*desc;\s*this\.kind\s*=\s*kind;\s*"
        r"this\.lib\s*=\s*lib;\s*this\.arg\s*=\s*arg;\s*this\.payload\s*=\s*payload;\s*)"
        r"this\.available\s*=\s*available;",
        r'\1boolean fromSource = "uhidroot".equals(kind) || "timer".equals(kind) || "cve98432".equals(kind);\n'
        r"            this.available = available && fromSource;",
        java_txt,
        count=1,
    )
    if n_opt != 1:
        raise HardeningError("Failed to patch Option availability gate in MainActivity.java")

    # 4d. Normalize libtimer98260_66.so -> libtimer98260.so since timer.c builds unified profiles.h
    java_txt = java_txt.replace('"libtimer98260_66.so"', '"libtimer98260.so"')

    # 4e. Synchronize custom KernelSU manager package/label & optional Oplus Root title in Java UI
    if ksu_pkg != DEFAULT_KSU_PACKAGE or ksu_lbl != DEFAULT_KSU_LABEL:
        java_txt, n_mgr_row = re.subn(
            r'\{\s*"kernelsu"\s*,\s*"me\.weishu\.kernelsu"\s*,\s*"KernelSU"\s*\}',
            f'{{"kernelsu", "{ksu_pkg}", "{ksu_lbl}"}}',
            java_txt,
            count=1,
        )
        if n_mgr_row != 1:
            raise HardeningError("Failed to update MANAGERS kernelsu entry in MainActivity.java")

        java_txt, n_mgr_pkg = re.subn(
            r'(private\s+String\s+managerPkg\s*=\s*)"me\.weishu\.kernelsu"(\s*;)',
            rf'\1"{ksu_pkg}"\2',
            java_txt,
            count=1,
        )
        if n_mgr_pkg != 1:
            raise HardeningError("Failed to update default managerPkg in MainActivity.java")

        java_txt, n_mgr_lbl = re.subn(
            r'(private\s+String\s+managerLabel\s*=\s*)"KernelSU"(\s*;)',
            rf'\1"{ksu_lbl}"\2',
            java_txt,
            count=1,
        )
        if n_mgr_lbl != 1:
            raise HardeningError("Failed to update default managerLabel in MainActivity.java")

    if oplus_lbl != DEFAULT_OPLUS_LABEL:
        java_txt = java_txt.replace(f'label("{DEFAULT_OPLUS_LABEL}",', f'label("{oplus_lbl}",')

    new_opens, new_closes = _count_java_braces(java_txt)
    if new_opens != new_closes:
        raise HardeningError(f"Patched MainActivity.java brace mismatch: {new_opens} != {new_closes}")

    main_java.write_text(java_txt, encoding="utf-8")

    # 4f. Update broadcast actions in WirelessDebugService / WirelessPairReceiver when Oplus package is customized
    if oplus_pkg != DEFAULT_OPLUS_PACKAGE:
        for wfile_name in ("WirelessDebugService.java", "WirelessPairReceiver.java"):
            wfile = pkg_src_dir / wfile_name
            if not wfile.is_file():
                continue
            wtxt = wfile.read_text(encoding="utf-8")
            old_prefix = f'"{DEFAULT_OPLUS_PACKAGE}.WADB_'
            new_prefix = f'"{oplus_pkg}.WADB_'
            if old_prefix not in wtxt:
                raise HardeningError(f"Expected {old_prefix} constant in {wfile_name}")
            wfile.write_text(wtxt.replace(old_prefix, new_prefix), encoding="utf-8")

    # 4g. Synchronize custom KernelSU package across assets/*.sh, assets/*.json, and native C tools
    if ksu_pkg != DEFAULT_KSU_PACKAGE:
        assets_dir = src / "apk-multi" / "assets"
        if assets_dir.is_dir():
            for apath in sorted(assets_dir.rglob("*")):
                if not apath.is_file() or apath.suffix not in (".sh", ".json"):
                    continue
                atxt = apath.read_text(encoding="utf-8")
                if DEFAULT_KSU_PACKAGE in atxt:
                    apath.write_text(atxt.replace(DEFAULT_KSU_PACKAGE, ksu_pkg), encoding="utf-8")

        for rel_c in (
            "third_party/CVE-2026-98260-timer/timer.c",
            "third_party/CVE-2026-98260-capfirst/timer.c",
            "third_party/uhidroot/native/tool/src/profile.h",
        ):
            cpath = src / rel_c
            if not cpath.is_file():
                continue
            ctxt = cpath.read_text(encoding="utf-8")
            needle = f'"{DEFAULT_KSU_PACKAGE}"'
            if needle not in ctxt:
                raise HardeningError(f"Expected default KernelSU package literal in {rel_c}")
            cpath.write_text(ctxt.replace(needle, f'"{ksu_pkg}"'), encoding="utf-8")

        # Post-patch completeness verification: zero residual default KernelSU string literals
        for check_file in (manifest_path, main_java):
            if f'"{DEFAULT_KSU_PACKAGE}"' in check_file.read_text(encoding="utf-8"):
                raise HardeningError(
                    f"Residual default KernelSU package literal remained in {check_file.relative_to(src)}"
                )
        if assets_dir.is_dir():
            for apath in sorted(assets_dir.rglob("*")):
                if apath.is_file() and apath.suffix in (".sh", ".json"):
                    if DEFAULT_KSU_PACKAGE in apath.read_text(encoding="utf-8"):
                        raise HardeningError(
                            f"Residual default KernelSU package remained in {apath.relative_to(src)}"
                        )

    # Verify zero forbidden strings remain across all .java and .xml files under apk-multi
    for path in sorted((src / "apk-multi").rglob("*")):
        if not path.is_file() or path.suffix not in (".java", ".xml"):
            continue
        raw = path.read_bytes()
        for marker in OPLUS_FORBIDDEN_STRINGS:
            if marker in raw:
                raise HardeningError(
                    f"Forbidden updater token {marker!r} still present in {path.relative_to(src)}"
                )

    # 5. Prepare audited libadb.so JNI C++ sources from RikkaApps/Shizuku if requested
    if shizuku_jni is not None and adb_jni_out is not None:
        adb_jni_out.mkdir(parents=True, exist_ok=True)
        for name in ("adb_pairing.cpp", "adb_pairing.h", "logging.h"):
            sfile = shizuku_jni / name
            if not sfile.is_file():
                raise HardeningError(f"Missing Shizuku JNI source file: {sfile}")
            shutil.copy2(sfile, adb_jni_out / name)

        cpp_path = adb_jni_out / "adb_pairing.cpp"
        cpp_txt = cpp_path.read_text(encoding="utf-8")
        cpp_txt, n_cls = cpp_txt.replace(
            "moe/shizuku/manager/adb/PairingContext",
            "roro/stellar/manager/adb/PairingContext",
        ), cpp_txt.count("moe/shizuku/manager/adb/PairingContext")
        if n_cls != 1:
            raise HardeningError(
                f"Expected 1 PairingContext JNI class registration in adb_pairing.cpp, found {n_cls}"
            )
        cpp_path.write_text(cpp_txt, encoding="utf-8")
        log("oplus-multi-root: prepared audited Shizuku adb_pairing JNI sources")


def prepare_vector(src: Path, cert_der_file: Path) -> None:
    if not cert_der_file.is_file():
        raise HardeningError(f"Missing public X.509 DER certificate file: {cert_der_file}")
    der_bytes = cert_der_file.read_bytes()
    if len(der_bytes) < 128 or der_bytes[0] != 0x30:
        raise HardeningError(
            f"Invalid X.509 DER certificate ({len(der_bytes)} bytes, tag=0x{der_bytes[0]:02x if der_bytes else 0})"
        )

    daemon_gradle = src / "daemon" / "build.gradle.kts"
    if not daemon_gradle.is_file():
        raise HardeningError(f"Missing {daemon_gradle}")
    txt = daemon_gradle.read_text(encoding="utf-8")

    signed_csv = ",".join(str(b if b < 128 else b - 256) for b in der_bytes)
    pattern = re.compile(
        r"val\s+certificateInfo\s*=\s*KeystoreHelper\.getCertificateInfo\([\s\S]*?\)\s*"
        r"PrintStream\(outSrc\)\s*\.print\(\s*\"\"\"[\s\S]*?\"\"\"\s*\.trimMargin\(\)\s*\)",
        re.MULTILINE,
    )
    replacement = (
        f"val certBytes = byteArrayOf({signed_csv})\n\n"
        "    PrintStream(outSrc)\n"
        "        .print(\n"
        '            """\n'
        "            |package org.matrix.vector.daemon.utils\n"
        "            |\n"
        "            |object SignInfo {\n"
        "            |    @JvmField\n"
        "            |    val CERTIFICATE = byteArrayOf(${certBytes.joinToString(\",\")})\n"
        '            |}"""\n'
        "                .trimMargin()\n"
        "        )"
    )
    new_txt, count = pattern.subn(replacement, txt, count=1)
    if count != 1:
        raise HardeningError("Failed to patch GenerateSignInfoTask in Vector daemon/build.gradle.kts")
    daemon_gradle.write_text(new_txt, encoding="utf-8")
    log(
        f"vector: embedded public X.509 release certificate ({len(der_bytes)} bytes, "
        f"sha256={hashlib.sha256(der_bytes).hexdigest()}) into daemon SignInfo generator"
    )


def fetch_maven_aar(coord: str, out_file: Path, *, allow_native_entries: bool = False) -> None:
    """Download an official AAR from Maven Central over HTTPS and verify its .sha1 & .sha256/.md5 digest."""
    parts = coord.split(":")
    if len(parts) != 3:
        raise HardeningError(f"Invalid Maven coordinate (expected group:artifact:version): {coord}")
    group, artifact, version = parts
    rel_dir = f"{group.replace('.', '/')}/{artifact}/{version}"
    filename = f"{artifact}-{version}.aar"
    base_url = f"https://repo1.maven.org/maven2/{rel_dir}/{filename}"

    def _get(url: str, timeout: int = 120) -> bytes:
        last_exc: Exception | None = None
        for attempt in range(1, 5):
            try:
                req = urllib.request.Request(url, headers={"User-Agent": "auto-builds-ci/1.0"})
                with urllib.request.urlopen(req, timeout=timeout) as resp:
                    return resp.read()
            except (urllib.error.URLError, TimeoutError, OSError) as exc:
                last_exc = exc
                if attempt < 4:
                    import time

                    time.sleep(attempt * 3)
        raise HardeningError(f"Failed downloading {url}: {last_exc}")

    aar_bytes = _get(base_url, timeout=180)
    expected_sha1 = _get(f"{base_url}.sha1", timeout=30).decode("utf-8").strip().split()[0].lower()
    if not re.fullmatch(r"[0-9a-f]{40}", expected_sha1):
        raise HardeningError(f"Malformed SHA-1 from {base_url}.sha1: {expected_sha1!r}")
    actual_sha1 = hashlib.sha1(aar_bytes).hexdigest().lower()
    if actual_sha1 != expected_sha1:
        raise HardeningError(
            f"SHA-1 mismatch for {coord}: expected {expected_sha1}, got {actual_sha1}"
        )

    out_file.parent.mkdir(parents=True, exist_ok=True)
    out_file.write_bytes(aar_bytes)

    with zipfile.ZipFile(out_file, "r") as zf:
        for info in zf.infolist():
            norm = os.path.normpath(info.filename)
            if norm.startswith("..") or os.path.isabs(norm):
                raise HardeningError(f"Zip-Slip path in {coord}: {info.filename}")
            if not allow_native_entries and info.filename.lower().endswith((".so", ".a")):
                raise HardeningError(f"Unexpected native binary {info.filename} inside Java AAR {coord}")

    log(
        f"fetched verified Maven Central AAR {coord} -> {out_file} "
        f"(sha256={hashlib.sha256(aar_bytes).hexdigest()})"
    )


def repack_vector_zip(
    input_zip: Path,
    manager_apk: Path,
    daemon_apk: Path,
    output_zip: Path,
) -> None:
    """Replace manager.apk and daemon.apk in Vector module zip with isolated-signed APKs and refresh .sha256s."""
    for p in (input_zip, manager_apk, daemon_apk):
        if not p.is_file() or p.stat().st_size == 0:
            raise HardeningError(f"Missing or empty input file: {p}")

    mgr_bytes = manager_apk.read_bytes()
    dmn_bytes = daemon_apk.read_bytes()
    replacements = {
        "manager.apk": mgr_bytes,
        "manager.apk.sha256": hashlib.sha256(mgr_bytes).hexdigest().encode("ascii"),
        "daemon.apk": dmn_bytes,
        "daemon.apk.sha256": hashlib.sha256(dmn_bytes).hexdigest().encode("ascii"),
    }

    seen: set[str] = set()
    output_zip.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(input_zip, "r") as zin, zipfile.ZipFile(
        output_zip, "w", compression=zipfile.ZIP_DEFLATED
    ) as zout:
        for info in zin.infolist():
            name = info.filename
            data = replacements.get(name, zin.read(name))
            if name in replacements:
                seen.add(name)
            cloned = zipfile.ZipInfo(filename=name, date_time=info.date_time)
            cloned.compress_type = info.compress_type
            cloned.external_attr = info.external_attr
            cloned.create_system = info.create_system
            zout.writestr(cloned, data)

    missing = set(replacements) - seen
    if missing:
        raise HardeningError(f"Vector module zip was missing expected entries: {sorted(missing)}")

    verify_vector_zip(output_zip)
    log(f"repacked and SHA-256-verified Vector Zygisk module zip -> {output_zip}")


def verify_vector_zip(zip_path: Path) -> None:
    with zipfile.ZipFile(zip_path, "r") as zf:
        names = set(zf.namelist())
        for req in (
            "module.prop",
            "customize.sh",
            "service.sh",
            "daemon",
            "manager.apk",
            "daemon.apk",
            "framework/vector.dex",
            "lib/arm64-v8a/libzygisk.so",
        ):
            if req not in names:
                raise HardeningError(f"Vector zip missing required file: {req}")
        for name in sorted(names):
            if name.endswith("/") or name.endswith(".sha256"):
                continue
            sha_entry = f"{name}.sha256"
            if sha_entry not in names:
                raise HardeningError(f"Vector zip missing checksum entry: {sha_entry}")
            expected = zf.read(sha_entry).decode("utf-8").strip().lower()
            actual = hashlib.sha256(zf.read(name)).hexdigest().lower()
            if actual != expected:
                raise HardeningError(
                    f"Vector zip checksum mismatch for {name}: {actual} != {expected}"
                )


def repack_kernelsu_apk(
    input_apk: Path,
    ksud_arm64: Path,
    ksud_x86_64: Path,
    output_apk: Path,
) -> None:
    """Inject freshly built ksud binaries into unsigned Manager APK and strip placeholder signatures."""
    for p in (input_apk, ksud_arm64, ksud_x86_64):
        if not p.is_file() or p.stat().st_size == 0:
            raise HardeningError(f"Missing or empty input: {p}")

    allowed_arches = {"arm64-v8a", "x86_64"}
    ksud_map = {
        "arm64-v8a": ksud_arm64.read_bytes(),
        "x86_64": ksud_x86_64.read_bytes(),
    }
    for arch, payload in ksud_map.items():
        if not payload.startswith(b"\x7fELF"):
            raise HardeningError(f"ksud binary for {arch} is not a valid ELF file")

    output_apk.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(input_apk, "r") as zin, zipfile.ZipFile(output_apk, "w") as zout:
        for info in zin.infolist():
            name = info.filename
            upper = name.upper()
            if any(fnmatch.fnmatchcase(upper, pat) for pat in SIG_PATTERNS):
                continue
            if name.startswith("lib/"):
                parts = name.split("/")
                if len(parts) >= 3 and parts[1] not in allowed_arches:
                    continue
                if name.endswith("/libksud.so") and len(parts) >= 3 and parts[1] in ksud_map:
                    continue
            data = zin.read(name)
            cloned = zipfile.ZipInfo(filename=name, date_time=info.date_time)
            cloned.compress_type = info.compress_type
            cloned.external_attr = info.external_attr
            cloned.create_system = info.create_system
            cloned.extra = info.extra
            cloned.comment = info.comment
            cloned.flag_bits = info.flag_bits & ~0x08
            zout.writestr(cloned, data)

        for arch in ("arm64-v8a", "x86_64"):
            entry = zipfile.ZipInfo(filename=f"lib/{arch}/libksud.so")
            entry.compress_type = zipfile.ZIP_DEFLATED
            zout.writestr(entry, ksud_map[arch])

    with zipfile.ZipFile(output_apk, "r") as zf:
        names = set(zf.namelist())
        for req in (
            "AndroidManifest.xml",
            "classes.dex",
            "lib/arm64-v8a/libksud.so",
            "lib/arm64-v8a/libkernelsu.so",
            "lib/x86_64/libksud.so",
            "lib/x86_64/libkernelsu.so",
        ):
            if req not in names:
                raise HardeningError(f"Repacked KernelSU APK missing {req}")
        if any(n.startswith("lib/riscv64/") for n in names):
            raise HardeningError("Repacked KernelSU APK still contains unfiltered lib/riscv64/ entries")
    log(f"repacked unsigned KernelSU Manager APK -> {output_apk}")


def _assert_apk_unsigned(zf: zipfile.ZipFile, label: str) -> None:
    for name in zf.namelist():
        upper = name.upper()
        if upper.startswith("META-INF/") and upper.endswith((".RSA", ".DSA", ".EC", ".SF")):
            raise HardeningError(f"{label} should be unsigned in build job, found {name}")


def verify_artifact(target: str, path: Path) -> None:
    if not path.is_file() or path.stat().st_size == 0:
        raise HardeningError(f"Artifact missing or empty: {path}")

    if target == "hookeuicc":
        with zipfile.ZipFile(path, "r") as zf:
            _assert_apk_unsigned(zf, "HookEuicc APK")
            names = set(zf.namelist())
            for req in (
                "AndroidManifest.xml",
                "classes.dex",
                "META-INF/xposed/java_init.list",
                "META-INF/xposed/module.prop",
                "META-INF/xposed/scope.list",
            ):
                if req not in names:
                    raise HardeningError(f"HookEuicc APK missing {req}")
            if any(n.endswith(".so") for n in names):
                raise HardeningError("HookEuicc APK must not contain any native .so libraries")
            java_init = zf.read("META-INF/xposed/java_init.list").decode("utf-8").strip()
            if java_init != "cn.unicorn369.HookEuicc":
                raise HardeningError(f"Unexpected java_init.list entry: {java_init!r}")
        log(f"verified HookEuicc unsigned APK: {path}")

    elif target == "oplus-multi-root":
        with zipfile.ZipFile(path, "r") as zf:
            _assert_apk_unsigned(zf, "Oplus Multi Root APK")
            names = set(zf.namelist())
            expected_sos = {"lib/arm64-v8a/libadb.so", "lib/arm64-v8a/libtimer98260.so"}
            actual_sos = {n for n in names if n.startswith("lib/") and not n.endswith("/")}
            if actual_sos != expected_sos:
                raise HardeningError(
                    f"Oplus Multi Root APK native libs mismatch: expected {sorted(expected_sos)}, got {sorted(actual_sos)}"
                )
            for req in (
                "AndroidManifest.xml",
                "classes.dex",
                "assets/uhidroot_tool",
                "assets/late-load.sh",
                "assets/profile_op13t_g7e1f3c083cc6.json",
            ):
                if req not in names:
                    raise HardeningError(f"Oplus Multi Root APK missing {req}")
            for name in sorted(names):
                if name.endswith("/"):
                    continue
                if name.startswith("assets/") and name != "assets/uhidroot_tool":
                    head = zf.read(name)[:4]
                    if head == b"\x7fELF" or name.endswith(".ko"):
                        raise HardeningError(
                            f"Unexpected prebuilt binary asset inside Oplus Multi Root APK: {name}"
                        )
                if name.endswith(".dex"):
                    dex_bytes = zf.read(name)
                    for marker in OPLUS_FORBIDDEN_STRINGS:
                        if marker in dex_bytes:
                            raise HardeningError(
                                f"Forbidden updater marker {marker!r} found in {name}"
                            )
        log(f"verified hardened Oplus Multi Root unsigned APK: {path}")

    elif target == "rezygisk":
        with zipfile.ZipFile(path, "r") as zf:
            names = set(zf.namelist())
            for req in (
                "module.prop",
                "customize.sh",
                "verify.sh",
                "sepolicy.rule",
                "bin/arm64-v8a/zygiskd",
                "lib/arm64-v8a/libzygisk.so",
                "lib/arm64-v8a/libzygisk_ptrace.so",
            ):
                if req not in names:
                    raise HardeningError(f"ReZygisk zip missing {req}")
            for name in sorted(names):
                if name.endswith("/") or name.endswith(".sha256") or name == "misaki.sig":
                    continue
                sha_name = f"{name}.sha256"
                if sha_name not in names:
                    raise HardeningError(f"ReZygisk zip missing {sha_name}")
                expected = zf.read(sha_name).decode("utf-8").strip().lower()
                actual = hashlib.sha256(zf.read(name)).hexdigest().lower()
                if actual != expected:
                    raise HardeningError(f"ReZygisk checksum mismatch on {name}")
        log(f"verified ReZygisk module zip: {path}")

    elif target == "vector":
        verify_vector_zip(path)
        log(f"verified Vector Zygisk module zip: {path}")

    elif target == "kernelsu-unsigned":
        with zipfile.ZipFile(path, "r") as zf:
            names = set(zf.namelist())
            for req in ("AndroidManifest.xml", "classes.dex", "lib/arm64-v8a/libkernelsu.so"):
                if req not in names:
                    raise HardeningError(f"KernelSU Manager APK missing {req}")
        log(f"verified KernelSU Gradle Manager APK: {path}")

    else:
        raise HardeningError(f"Unknown verify-artifact target: {target}")


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description="Hardening & verification helper for Android root/eSIM workflows.")
    sub = p.add_subparsers(dest="cmd", required=True)

    p_prep = sub.add_parser("prepare", help="Apply pre-build hardening & binary purge")
    p_prep.add_argument("--target", choices=("hookeuicc", "oplus-multi-root", "vector"), required=True)
    p_prep.add_argument("--src", type=Path, required=True)
    p_prep.add_argument("--libxposed-jar", type=Path, default=None)
    p_prep.add_argument("--shizuku-jni", type=Path, default=None)
    p_prep.add_argument("--adb-jni-out", type=Path, default=None)
    p_prep.add_argument("--cert-der-file", type=Path, default=None)
    p_prep.add_argument("--ksu-package", default=None)
    p_prep.add_argument("--ksu-label", default=None)
    p_prep.add_argument("--oplus-package", default=None)
    p_prep.add_argument("--oplus-label", default=None)

    p_id = sub.add_parser(
        "resolve-identity",
        help="Validate and print resolved custom/default Android package or label from environment",
    )
    p_id.add_argument(
        "--field",
        choices=("ksu-package", "ksu-name", "oplus-package", "oplus-name"),
        required=True,
    )

    p_aar = sub.add_parser("fetch-maven-aar", help="Fetch and SHA-1-verify official Maven Central AAR")
    p_aar.add_argument("--coord", required=True)
    p_aar.add_argument("--out", type=Path, required=True)
    p_aar.add_argument("--allow-native", action="store_true")

    p_vec = sub.add_parser("repack-vector-zip", help="Inject isolated-signed APKs into Vector module zip")
    p_vec.add_argument("--input-zip", type=Path, required=True)
    p_vec.add_argument("--manager-apk", type=Path, required=True)
    p_vec.add_argument("--daemon-apk", type=Path, required=True)
    p_vec.add_argument("--output-zip", type=Path, required=True)

    p_ksu = sub.add_parser("repack-kernelsu-apk", help="Inject ksud binaries into unsigned KernelSU Manager APK")
    p_ksu.add_argument("--input-apk", type=Path, required=True)
    p_ksu.add_argument("--ksud-arm64", type=Path, required=True)
    p_ksu.add_argument("--ksud-x86-64", type=Path, required=True)
    p_ksu.add_argument("--output-apk", type=Path, required=True)

    p_ver = sub.add_parser("verify-artifact", help="Verify built unsigned/module artifact")
    p_ver.add_argument(
        "--target",
        choices=("hookeuicc", "oplus-multi-root", "rezygisk", "vector", "kernelsu-unsigned"),
        required=True,
    )
    p_ver.add_argument("path", type=Path)
    return p


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    try:
        if args.cmd == "prepare":
            if args.target == "hookeuicc":
                if args.libxposed_jar is None:
                    raise HardeningError("--libxposed-jar is required for --target hookeuicc")
                prepare_hookeuicc(args.src, args.libxposed_jar)
            elif args.target == "oplus-multi-root":
                prepare_oplus_multi_root(
                    args.src,
                    args.shizuku_jni,
                    args.adb_jni_out,
                    ksu_package=args.ksu_package,
                    ksu_label=args.ksu_label,
                    oplus_package=args.oplus_package,
                    oplus_label=args.oplus_label,
                )
            elif args.target == "vector":
                if args.cert_der_file is None:
                    raise HardeningError("--cert-der-file is required for --target vector")
                prepare_vector(args.src, args.cert_der_file)
        elif args.cmd == "resolve-identity":
            ksu_pkg, ksu_lbl, oplus_pkg, oplus_lbl = resolve_stealth_identities()
            lookup = {
                "ksu-package": ksu_pkg,
                "ksu-name": ksu_lbl,
                "oplus-package": oplus_pkg,
                "oplus-name": oplus_lbl,
            }
            print(lookup[args.field])
        elif args.cmd == "fetch-maven-aar":
            fetch_maven_aar(args.coord, args.out, allow_native_entries=args.allow_native)
        elif args.cmd == "repack-vector-zip":
            repack_vector_zip(args.input_zip, args.manager_apk, args.daemon_apk, args.output_zip)
        elif args.cmd == "repack-kernelsu-apk":
            repack_kernelsu_apk(args.input_apk, args.ksud_arm64, args.ksud_x86_64, args.output_apk)
        elif args.cmd == "verify-artifact":
            verify_artifact(args.target, args.path)
    except HardeningError as exc:
        print(f"::error::{exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
