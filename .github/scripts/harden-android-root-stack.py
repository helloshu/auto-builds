#!/usr/bin/env python3
"""Supply-chain hardening, prebuilt-binary purge, and artifact verification
for Android temporary-root & eSIM module workflows in auto-builds.

Supported targets:
  - hookeuicc          (Unicorn369/HookEuicc)
  - rezygisk           (PerformanC/ReZygisk)
  - vector             (JingMatrix/Vector — isolated public X.509 cert injection + zip repack)
"""

from __future__ import annotations

import argparse
import hashlib
import os
import re
import shutil
import sys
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

SIG_PATTERNS = (
    "META-INF/*.SF",
    "META-INF/*.RSA",
    "META-INF/*.DSA",
    "META-INF/*.EC",
    "META-INF/MANIFEST.MF",
    "META-INF/SIG-*",
)

class HardeningError(RuntimeError):
    """Raised when a supply-chain or artifact verification gate fails."""


def log(msg: str) -> None:
    print(f"[harden-android-root] {msg}", flush=True)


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

    else:
        raise HardeningError(f"Unknown verify-artifact target: {target}")


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description="Hardening & verification helper for Android root/eSIM workflows.")
    sub = p.add_subparsers(dest="cmd", required=True)

    p_prep = sub.add_parser("prepare", help="Apply pre-build hardening & binary purge")
    p_prep.add_argument(
        "--target",
        choices=("hookeuicc", "vector"),
        required=True,
    )
    p_prep.add_argument("--src", type=Path, required=True)
    p_prep.add_argument("--libxposed-jar", type=Path, default=None)
    p_prep.add_argument("--cert-der-file", type=Path, default=None)

    p_vec = sub.add_parser("repack-vector-zip", help="Inject isolated-signed APKs into Vector module zip")
    p_vec.add_argument("--input-zip", type=Path, required=True)
    p_vec.add_argument("--manager-apk", type=Path, required=True)
    p_vec.add_argument("--daemon-apk", type=Path, required=True)
    p_vec.add_argument("--output-zip", type=Path, required=True)

    p_ver = sub.add_parser("verify-artifact", help="Verify built unsigned/signed/module artifact")
    p_ver.add_argument(
        "--target",
        choices=("hookeuicc", "rezygisk", "vector"),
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
            elif args.target == "vector":
                if args.cert_der_file is None:
                    raise HardeningError("--cert-der-file is required for --target vector")
                prepare_vector(args.src, args.cert_der_file)
        elif args.cmd == "repack-vector-zip":
            repack_vector_zip(args.input_zip, args.manager_apk, args.daemon_apk, args.output_zip)
        elif args.cmd == "verify-artifact":
            verify_artifact(args.target, args.path)
    except HardeningError as exc:
        print(f"::error::{exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
