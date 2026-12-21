#!/usr/bin/env python3
"""Unit tests for .github/scripts/harden-ssh-clients.py."""

from __future__ import annotations

import hashlib
import importlib.util
import io
from pathlib import Path
import sys
import tarfile
import tempfile
import unittest
from unittest import mock
import zipfile

REPO_ROOT = Path(__file__).resolve().parents[1]
SCRIPT_PATH = REPO_ROOT / ".github/scripts/harden-ssh-clients.py"

spec = importlib.util.spec_from_file_location("harden_ssh_clients", SCRIPT_PATH)
assert spec and spec.loader
mod = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = mod
spec.loader.exec_module(mod)

SAMPLE_SHA256 = "a" * 64
SAMPLE_GIT_SHA = "b" * 40


class HardenSshClientsTests(unittest.TestCase):
    def test_detect_and_reject_prebuilt_native_binaries(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / "src").mkdir()
            (root / "src/lib.rs").write_text("pub fn ok() {}\n", encoding="utf-8")
            mod.assert_no_prebuilt_native_binaries(root)

            elf = root / "src/sneaky"
            elf.write_bytes(b"\x7fELF\x02\x01\x01\x00" + b"\x00" * 32)
            self.assertEqual(mod.detect_native_binary_magic(elf), "ELF")
            with self.assertRaises(mod.HardeningError):
                mod.assert_no_prebuilt_native_binaries(root)
            elf.unlink()

            pe_buf = bytearray(128)
            pe_buf[0:2] = b"MZ"
            pe_buf[0x3C:0x40] = (64).to_bytes(4, "little")
            pe_buf[64:68] = b"PE\x00\x00"
            pe = root / "src/helper.dat"
            pe.write_bytes(bytes(pe_buf))
            self.assertEqual(mod.detect_native_binary_magic(pe), "PE")
            with self.assertRaises(mod.HardeningError):
                mod.assert_no_prebuilt_native_binaries(root)

    def test_verify_cargo_lock_sources_gates(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            lock = Path(td) / "Cargo.lock"
            lock.write_text(
                f"""\
version = 4

[[package]]
name = "local-app"
version = "0.1.0"

[[package]]
name = "serde"
version = "1.0.0"
source = "{mod.CRATES_IO_SOURCE}"
checksum = "{SAMPLE_SHA256}"
""",
                encoding="utf-8",
            )
            mod.verify_cargo_lock_sources(lock)

            # Unauthorized git repo fails closed
            lock.write_text(
                f"""\
version = 4

[[package]]
name = "russh"
version = "0.66.1"
source = "git+https://github.com/evil/russh?rev={SAMPLE_GIT_SHA}#{SAMPLE_GIT_SHA}"
""",
                encoding="utf-8",
            )
            with self.assertRaises(mod.HardeningError):
                mod.verify_cargo_lock_sources(
                    lock, allowed_git_repos=mod.OXIDETERM_ALLOWED_GIT_REPOS
                )

            # Allowlisted git repo without 40-hex commit fails closed
            lock.write_text(
                """\
version = 4

[[package]]
name = "russh"
version = "0.66.1"
source = "git+https://github.com/AnalyseDeCircuit/russh?branch=main#not40hex"
""",
                encoding="utf-8",
            )
            with self.assertRaises(mod.HardeningError):
                mod.verify_cargo_lock_sources(
                    lock, allowed_git_repos=mod.OXIDETERM_ALLOWED_GIT_REPOS
                )

            # Allowlisted git repo pinned to matching 40-hex commit passes
            lock.write_text(
                f"""\
version = 4

[[package]]
name = "russh"
version = "0.66.1"
source = "git+https://github.com/AnalyseDeCircuit/russh?rev={SAMPLE_GIT_SHA}#{SAMPLE_GIT_SHA}"
""",
                encoding="utf-8",
            )
            mod.verify_cargo_lock_sources(
                lock, allowed_git_repos=mod.OXIDETERM_ALLOWED_GIT_REPOS
            )

    def test_prepare_shell_rs_is_idempotent_and_strips_telemetry_and_promotions(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            src = Path(td)
            (src / "Cargo.lock").write_text(
                f'[[package]]\nname = "a"\nversion = "0.1.0"\nsource = "{mod.CRATES_IO_SOURCE}"\nchecksum = "{SAMPLE_SHA256}"\n',
                encoding="utf-8",
            )
            (src / "src/promotion").mkdir(parents=True)
            (src / "src/analytics").mkdir(parents=True)
            (src / "src/settings").mkdir(parents=True)
            (src / "src/promotion/mod.rs").write_text(
                'pub const PROMOTIONS_URL: &str = "https://shellrs.com/api/v1/promotions.json";\n',
                encoding="utf-8",
            )
            (src / "src/analytics/mod.rs").write_text(
                'pub const APP_KEY: &str = "A-US-1582708162";\n',
                encoding="utf-8",
            )
            (src / "src/analytics/model.rs").write_text(
                """\
pub fn endpoint(region: &str) -> Option<&'static str> {
    match region {
        "US" => Some("https://us.aptabase.com/api/v0/events"),
        "EU" => Some("https://eu.aptabase.com/api/v0/events"),
        _ => None,
    }
}
#[cfg(test)]
mod tests {
    const T: &str = "https://us.aptabase.com/api/v0/events";
}
""",
                encoding="utf-8",
            )
            (src / "src/settings/model.rs").write_text(
                """\
pub enum AssistantApproval {
    Ask,
    #[default]
    ApproveForMe,
    FullAccess,
}
impl Default for LocalTerminalSettings {
    fn default() -> Self { Self { shell: None, keep_output: true } }
}
impl Default for UpdateSettings {
    fn default() -> Self { Self { automatic: true } }
}
impl Default for AnalyticsSettings {
    fn default() -> Self { Self { enabled: true } }
}
""",
                encoding="utf-8",
            )

            mod.prepare_shell_rs(src)
            first_settings = (src / "src/settings/model.rs").read_text(encoding="utf-8")
            mod.prepare_shell_rs(src)

            self.assertNotIn("promotions.json", (src / "src/promotion/mod.rs").read_text(encoding="utf-8"))
            self.assertNotIn("A-US-1582708162", (src / "src/analytics/mod.rs").read_text(encoding="utf-8"))
            prod_model = (src / "src/analytics/model.rs").read_text(encoding="utf-8").split("#[cfg(test)]")[0]
            self.assertNotIn("aptabase.com", prod_model)
            self.assertIn('"US" => None,', prod_model)
            self.assertEqual(first_settings, (src / "src/settings/model.rs").read_text(encoding="utf-8"))
            self.assertIn("#[default]\n    Ask,", first_settings)
            self.assertIn("keep_output: false", first_settings)
            self.assertIn("automatic: false", first_settings)
            self.assertIn("enabled: false", first_settings)

    def test_prepare_shellrs_android_option_b_stubs_without_ui_edits(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            src = Path(td) / "android"
            core = Path(td) / "shell-rs"
            (core / "src").mkdir(parents=True)
            (core / "Cargo.lock").write_text(
                f'[[package]]\nname = "a"\nversion = "0.1.0"\nsource = "{mod.CRATES_IO_SOURCE}"\nchecksum = "{SAMPLE_SHA256}"\n',
                encoding="utf-8",
            )
            ads_dir = src / "app/src/main/java/com/shellrs/android/ads"
            status_dir = src / "app/src/main/java/com/shellrs/android/status"
            asst_dir = src / "app/src/main/java/com/shellrs/android/assistant"
            ads_dir.mkdir(parents=True)
            status_dir.mkdir(parents=True)
            asst_dir.mkdir(parents=True)

            (ads_dir / "GoogleAdsService.kt").write_text("import com.google.android.gms.ads.MobileAds\n", encoding="utf-8")
            (ads_dir / "AdViews.kt").write_text("import com.google.android.gms.ads.AdView\n", encoding="utf-8")
            ui_original = "import com.google.android.gms.ads.nativead.NativeAd\n// untouched UI\n"
            (status_dir / "StatusScreen.kt").write_text(ui_original, encoding="utf-8")
            (asst_dir / "AssistantModel.kt").write_text(
                "val a = x ?: Approval.APPROVE_FOR_ME\n", encoding="utf-8"
            )
            (src / "app/build.gradle.kts").write_text(
                """\
// -Pshellrs.admobAppId doc comment
android {
    buildTypes {
        release {
            signingConfig = signingConfigs.getByName(if (releaseKey != null) "release" else "debug")
            manifestPlaceholders["admobAppId"] = GoogleTestAds.APP
        }
    }
}
dependencies {
    implementation(libs.markdown.renderer.m3)
    implementation(libs.play.services.ads)
    implementation(libs.user.messaging.platform)
}
""",
                encoding="utf-8",
            )
            (src / "app/src/main/AndroidManifest.xml").write_text(
                """\
<manifest xmlns:android="http://schemas.android.com/apk/res/android">
    <application>
        <meta-data
            android:name="com.google.android.gms.ads.APPLICATION_ID"
            android:value="${admobAppId}" />
    </application>
</manifest>
""",
                encoding="utf-8",
            )

            mod.prepare_shellrs_android(src, core)
            mod.prepare_shellrs_android(src, core)  # idempotent

            self.assertEqual((status_dir / "StatusScreen.kt").read_text(encoding="utf-8"), ui_original)
            self.assertTrue((src / "app/src/main/java/com/google/android/gms/ads/nativead/NoNativeAdsStub.kt").is_file())
            gtext = (src / "app/build.gradle.kts").read_text(encoding="utf-8")
            self.assertNotIn("play.services.ads", gtext)
            self.assertNotIn("user.messaging.platform", gtext)
            self.assertNotIn('manifestPlaceholders["admobAppId"]', gtext)
            self.assertIn('signingConfig = releaseKey?.let { signingConfigs.getByName("release") }', gtext)
            self.assertNotIn(
                "com.google.android.gms.ads",
                (src / "app/src/main/AndroidManifest.xml").read_text(encoding="utf-8"),
            )

    def test_prepare_oxideterm_purges_prebuilt_agents_cwd_fallback_and_updater(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            src = Path(td)
            (src / "Cargo.lock").write_text(
                f'[[package]]\nname = "russh"\nversion = "0.66.1"\nsource = "git+https://github.com/AnalyseDeCircuit/russh?rev={SAMPLE_GIT_SHA}#{SAMPLE_GIT_SHA}"\n',
                encoding="utf-8",
            )
            agents = src / "crates/oxideterm-gpui-app/resources/agents"
            agents.mkdir(parents=True)
            (agents / ".gitkeep").write_text("", encoding="utf-8")
            (agents / "oxideterm-agent-x86_64-linux-musl").write_bytes(b"\x7fELF" + b"\x00" * 32)

            install_rs = src / "crates/oxideterm-ide-fs/src/agent/install.rs"
            install_rs.parent.mkdir(parents=True)
            install_rs.write_text(
                """\
fn fallback_agent_resource_dirs() -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    if let Ok(cwd) = std::env::current_dir() {
        dirs.push(cwd.join("crates/oxideterm-gpui-app/resources/agents"));
    }
    dirs
}
""",
                encoding="utf-8",
            )

            term_rs = src / "crates/oxideterm-settings/src/model/terminal.rs"
            term_rs.parent.mkdir(parents=True)
            term_rs.write_text("fn default_auto_check_updates() -> bool {\n    true\n}\n", encoding="utf-8")

            upd_dir = src / "crates/oxideterm-update/src"
            upd_dir.mkdir(parents=True)
            (upd_dir / "integrity.rs").write_text(
                'pub const OXIDETERM_UPDATER_PUBKEY: &str = "dW50cnVzdGVkIGNvbW1lbnQ6IDM2RTE5RDY5OTJCNTdFQkI=";\n',
                encoding="utf-8",
            )
            (upd_dir / "channel.rs").write_text(
                """\
pub const STABLE_UPDATE_ENDPOINT: &str =
    "https://github.com/AnalyseDeCircuit/oxideterm/releases/latest/download/latest.json";
pub const ATOMGIT_RELEASE_DOWNLOAD_PREFIX: &str =
    "https://atomgit.com/AnalyseDeCircuit/oxideterm/releases/download/";
pub const ATOMGIT_LATEST_RELEASE_API_URL: &str =
    "https://api.atomgit.com/api/v5/repos/AnalyseDeCircuit/oxideterm/releases/latest";
""",
                encoding="utf-8",
            )
            (upd_dir / "history.rs").write_text(
                """\
pub const GITHUB_RELEASES_API_URL: &str =
    "https://api.github.com/repos/AnalyseDeCircuit/oxideterm/releases";
pub const ATOMGIT_RELEASES_API_URL: &str =
    "https://api.atomgit.com/api/v5/repos/AnalyseDeCircuit/oxideterm/releases";
""",
                encoding="utf-8",
            )

            mod.prepare_oxideterm(src)
            mod.prepare_oxideterm(src)  # idempotent
            self.assertFalse((agents / "oxideterm-agent-x86_64-linux-musl").exists())
            self.assertTrue((agents / ".gitkeep").exists())
            self.assertNotIn("current_dir()", install_rs.read_text(encoding="utf-8"))
            self.assertIn("false", term_rs.read_text(encoding="utf-8"))
            self.assertNotIn("atomgit.com", (upd_dir / "channel.rs").read_text(encoding="utf-8"))
            self.assertNotIn(
                "AnalyseDeCircuit/oxideterm/releases",
                (upd_dir / "channel.rs").read_text(encoding="utf-8"),
            )
            self.assertNotIn(
                "AnalyseDeCircuit/oxideterm/releases",
                (upd_dir / "history.rs").read_text(encoding="utf-8"),
            )

    def test_prepare_oxideterm_supports_grouped_crate_layout_and_fails_closed(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            src = Path(td)
            (src / "Cargo.lock").write_text(
                f'[[package]]\nname = "russh"\nversion = "0.66.1"\nsource = "git+https://github.com/AnalyseDeCircuit/russh?rev={SAMPLE_GIT_SHA}#{SAMPLE_GIT_SHA}"\n',
                encoding="utf-8",
            )
            vendor_lock = src / "crates/vendor/alacritty-terminal/Cargo.lock"
            vendor_lock.parent.mkdir(parents=True)
            vendor_lock.write_text(
                f'[[package]]\nname = "vte"\nversion = "0.15.0"\nsource = "{mod.CRATES_IO_SOURCE}"\nchecksum = "{SAMPLE_SHA256}"\n',
                encoding="utf-8",
            )

            app_crate = src / "crates/app/oxideterm-gpui-app"
            agents = app_crate / "resources/agents"
            agents.mkdir(parents=True)
            (app_crate / "Cargo.toml").write_text('[package]\nname = "oxideterm-gpui-app"\n', encoding="utf-8")
            (agents / ".gitkeep").write_text("", encoding="utf-8")
            (agents / "oxideterm-agent-aarch64-linux-musl").write_bytes(b"\x7fELF" + b"\x00" * 32)
            (agents / "oxideterm-agent-x86_64-linux-musl").write_bytes(b"\x7fELF" + b"\x00" * 32)

            ide_crate = src / "crates/editor/oxideterm-ide-fs"
            install_rs = ide_crate / "src/agent/install.rs"
            install_rs.parent.mkdir(parents=True)
            (ide_crate / "Cargo.toml").write_text('[package]\nname = "oxideterm-ide-fs"\n', encoding="utf-8")
            install_rs.write_text(
                """\
fn fallback_agent_resource_dirs() -> Vec<PathBuf> {
    let mut dirs = Vec::new();
    if let Ok(cwd) = std::env::current_dir() {
        dirs.push(cwd.join("crates/app/oxideterm-gpui-app/resources/agents"));
        dirs.push(cwd.join("legacy/src-tauri/agents"));
    }
    dirs
}
""",
                encoding="utf-8",
            )

            settings_crate = src / "crates/settings/oxideterm-settings"
            term_rs = settings_crate / "src/model/terminal.rs"
            term_rs.parent.mkdir(parents=True)
            (settings_crate / "Cargo.toml").write_text('[package]\nname = "oxideterm-settings"\n', encoding="utf-8")
            term_rs.write_text("fn default_auto_check_updates() -> bool {\n    true\n}\n", encoding="utf-8")

            upd_crate = src / "crates/app/oxideterm-update"
            upd_dir = upd_crate / "src"
            upd_dir.mkdir(parents=True)
            (upd_crate / "Cargo.toml").write_text('[package]\nname = "oxideterm-update"\n', encoding="utf-8")
            (upd_dir / "integrity.rs").write_text(
                'pub const OXIDETERM_UPDATER_PUBKEY: &str = "dW50cnVzdGVkIGNvbW1lbnQ6IDM2RTE5RDY5OTJCNTdFQkI=";\n',
                encoding="utf-8",
            )
            (upd_dir / "channel.rs").write_text(
                """\
pub const STABLE_UPDATE_ENDPOINT: &str =
    "https://github.com/AnalyseDeCircuit/oxideterm/releases/latest/download/latest.json";
pub const BETA_UPDATE_ENDPOINT: &str =
    "https://github.com/AnalyseDeCircuit/oxideterm/releases/download/updater-beta/latest.json";
pub const GITHUB_RELEASE_DOWNLOAD_PREFIX: &str =
    "https://github.com/AnalyseDeCircuit/oxideterm/releases/download/";
pub const ATOMGIT_RELEASE_DOWNLOAD_PREFIX: &str =
    "https://atomgit.com/AnalyseDeCircuit/oxideterm/releases/download/";
pub const ATOMGIT_LATEST_RELEASE_API_URL: &str =
    "https://api.atomgit.com/api/v5/repos/AnalyseDeCircuit/oxideterm/releases/latest";
pub const ATOMGIT_BETA_UPDATE_ENDPOINT: &str =
    "https://atomgit.com/AnalyseDeCircuit/oxideterm/releases/download/updater-beta/latest.json";
""",
                encoding="utf-8",
            )
            (upd_dir / "history.rs").write_text(
                """\
pub const GITHUB_RELEASES_API_URL: &str =
    "https://api.github.com/repos/AnalyseDeCircuit/oxideterm/releases";
pub const GITHUB_RELEASE_TAG_PREFIX: &str =
    "https://github.com/AnalyseDeCircuit/oxideterm/releases/tag/";
pub const ATOMGIT_RELEASES_API_URL: &str =
    "https://api.atomgit.com/api/v5/repos/AnalyseDeCircuit/oxideterm/releases";
pub const ATOMGIT_RELEASE_TAG_PREFIX: &str =
    "https://atomgit.com/AnalyseDeCircuit/oxideterm/releases/tag/";
""",
                encoding="utf-8",
            )

            mod.prepare_oxideterm(src)
            mod.prepare_oxideterm(src)  # idempotent across grouped layout

            self.assertFalse((agents / "oxideterm-agent-aarch64-linux-musl").exists())
            self.assertFalse((agents / "oxideterm-agent-x86_64-linux-musl").exists())
            self.assertTrue((agents / ".gitkeep").exists())
            self.assertNotIn("current_dir()", install_rs.read_text(encoding="utf-8"))
            self.assertIn("false", term_rs.read_text(encoding="utf-8"))
            self.assertNotIn("36E19D6992B57EBB", (upd_dir / "integrity.rs").read_text(encoding="utf-8"))
            self.assertNotIn("dW50cnVzdGVkIGNvbW1lbnQ", (upd_dir / "integrity.rs").read_text(encoding="utf-8"))
            self.assertNotIn("atomgit.com", (upd_dir / "channel.rs").read_text(encoding="utf-8"))
            self.assertNotIn(
                "AnalyseDeCircuit/oxideterm/releases",
                (upd_dir / "channel.rs").read_text(encoding="utf-8"),
            )
            self.assertNotIn(
                "AnalyseDeCircuit/oxideterm/releases",
                (upd_dir / "history.rs").read_text(encoding="utf-8"),
            )

            # Fail closed if a required hardening source file moves or disappears
            (upd_dir / "channel.rs").unlink()
            with self.assertRaises(mod.HardeningError):
                mod.prepare_oxideterm(src)

    def test_install_verified_gradle_validates_host_sha256_and_zip_slip(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            src = Path(td) / "src"
            dest = Path(td) / "dest"
            props = src / "gradle/wrapper/gradle-wrapper.properties"
            props.parent.mkdir(parents=True)

            # Reject non-official host
            props.write_text("distributionUrl=https\\://evil.example/gradle-9.8.2-bin.zip\n", encoding="utf-8")
            with self.assertRaises(mod.HardeningError):
                mod.parse_verified_gradle_properties(props)

            # Valid distribution zip
            props.write_text(
                "distributionUrl=https\\://services.gradle.org/distributions/gradle-9.8.2-bin.zip\n",
                encoding="utf-8",
            )
            buf = io.BytesIO()
            with zipfile.ZipFile(buf, "w") as zf:
                zf.writestr("gradle-9.8.2/bin/gradle", "#!/bin/sh\necho ok\n")
                zf.writestr("gradle-9.8.2/bin/gradle.bat", "@echo off\r\n")
            good_zip = buf.getvalue()
            good_sha = hashlib.sha256(good_zip).hexdigest()

            def fake_get(url: str, **_: object) -> bytes:
                if url.endswith(".sha256"):
                    return f"{good_sha}\n".encode("utf-8")
                return good_zip

            with mock.patch.object(mod, "_http_get_bytes", side_effect=fake_get):
                gradle_bin = mod.install_verified_gradle(src, dest)
                self.assertTrue(gradle_bin.is_file())

    def test_rust_env_and_artifact_verifiers(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            win_env = mod.compute_rust_hardening_env(
                root, "windows", preserve_crt_static=True, existing_env={"CARGO_HOME": "/c/cargo"}
            )
            self.assertIn("+crt-static", win_env["RUSTFLAGS"])
            self.assertIn("control-flow-guard=checks", win_env["RUSTFLAGS"])
            self.assertNotIn("CFLAGS", win_env)

            lin_env = mod.compute_rust_hardening_env(
                root, "linux", existing_env={"CARGO_HOME": "/home/u/.cargo"}
            )
            self.assertIn("--remap-path-prefix=", lin_env["RUSTFLAGS"])
            self.assertEqual(lin_env["CFLAGS"], "-fstack-protector-strong")

            # ShellRS binary verification
            clean_bin = root / "shellrs"
            clean_bin.write_bytes(b"\x7fELFclean-binary")
            mod.verify_shell_rs_artifact([clean_bin])

            dirty_bin = root / "shellrs-dirty"
            dirty_bin.write_bytes(b"\x7fELFhttps://shellrs.com/api/v1/promotions.json")
            with self.assertRaises(mod.HardeningError):
                mod.verify_shell_rs_artifact([dirty_bin])

            # OxideTerm archive verification: static Help & About repo links are
            # allowed, while online updater / release-feed endpoints remain forbidden.
            tar_path = root / "OxideTerm_2.5.3_linux_x64_portable.tar.gz"
            with tarfile.open(tar_path, "w:gz") as tf:
                payload = (
                    b"\x7fELFclean-oxideterm\x00"
                    b"https://github.com/AnalyseDeCircuit/oxideterm\x00"
                    b"https://atomgit.com/AnalyseDeCircuit/oxideterm\x00"
                )
                info = tarfile.TarInfo("OxideTerm/oxideterm-native")
                info.size = len(payload)
                tf.addfile(info, io.BytesIO(payload))
            mod.verify_oxideterm_artifact([tar_path])

            for leaked_url in (
                b"https://atomgit.com/AnalyseDeCircuit/oxideterm/releases/download/",
                b"https://github.com/AnalyseDeCircuit/oxideterm/releases/latest/download/latest.json",
                b"https://api.atomgit.com/api/v5/repos/AnalyseDeCircuit/oxideterm/releases",
                b"https://api.github.com/repos/AnalyseDeCircuit/oxideterm/releases",
            ):
                dirty_tar = root / "OxideTerm_dirty_portable.tar.gz"
                with tarfile.open(dirty_tar, "w:gz") as tf:
                    payload = b"\x7fELF" + leaked_url
                    info = tarfile.TarInfo("OxideTerm/oxideterm-native")
                    info.size = len(payload)
                    tf.addfile(info, io.BytesIO(payload))
                with self.assertRaises(mod.HardeningError):
                    mod.verify_oxideterm_artifact([dirty_tar])


if __name__ == "__main__":
    unittest.main()
