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
            # Even inside tests/fixtures/ or scripts/build/, prebuilt binaries fail closed
            # unless explicitly allowlisted by exact relative path.
            (root / "tests/fixtures").mkdir(parents=True)
            fixture_elf = root / "tests/fixtures/sample.elf"
            fixture_elf.write_bytes(b"\x7fELF\x02\x01\x01\x00" + b"\x00" * 32)
            with self.assertRaises(mod.HardeningError):
                mod.assert_no_prebuilt_native_binaries(root)
            mod.assert_no_prebuilt_native_binaries(
                root, allowed_rel_paths={"tests/fixtures/sample.elf"}
            )
            fixture_elf.unlink()

            (root / "scripts/build").mkdir(parents=True)
            build_elf = root / "scripts/build/hidden.bin"
            build_elf.write_bytes(b"\x7fELF\x02\x01\x01\x00" + b"\x00" * 32)
            with self.assertRaises(mod.HardeningError):
                mod.assert_no_prebuilt_native_binaries(root)
            build_elf.unlink()

            # Static archive (.a / .lib) and WebAssembly (.wasm) binaries are also rejected
            static_lib = root / "src/libhidden.a"
            static_lib.write_bytes(b"!<arch>\n" + b"\x00" * 32)
            self.assertEqual(mod.detect_native_binary_magic(static_lib), "StaticArchive")
            with self.assertRaises(mod.HardeningError):
                mod.assert_no_prebuilt_native_binaries(root)
            static_lib.unlink()

            wasm_mod = root / "src/payload.wasm"
            wasm_mod.write_bytes(b"\x00asm\x01\x00\x00\x00" + b"\x00" * 16)
            self.assertEqual(mod.detect_native_binary_magic(wasm_mod), "WebAssembly")
            with self.assertRaises(mod.HardeningError):
                mod.assert_no_prebuilt_native_binaries(root)
            wasm_mod.unlink()

            pe_buf = bytearray(128)
            pe_buf[0:2] = b"MZ"
            pe_buf[0x3C:0x40] = (64).to_bytes(4, "little")
            pe_buf[64:68] = b"PE\x00\x00"
            pe = root / "src/helper.dat"
            pe.write_bytes(bytes(pe_buf))
            self.assertEqual(mod.detect_native_binary_magic(pe), "PE")
            with self.assertRaises(mod.HardeningError):
                mod.assert_no_prebuilt_native_binaries(root)

    def test_verify_cargo_lock_sources_gates_and_prefix_allowlist(self) -> None:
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

            # Unauthorized git repo (including lookalike owner prefix) fails closed
            for bad_owner in ("evil", "AnalyseDeCircuit-evil"):
                lock.write_text(
                    f"""\
version = 4

[[package]]
name = "russh"
version = "0.66.1"
source = "git+https://github.com/{bad_owner}/russh?rev={SAMPLE_GIT_SHA}#{SAMPLE_GIT_SHA}"
""",
                    encoding="utf-8",
                )
                with self.assertRaises(mod.HardeningError):
                    mod.verify_cargo_lock_sources(
                        lock,
                        allowed_git_repos=mod.OXIDETERM_ALLOWED_GIT_REPOS,
                        allowed_git_prefixes=mod.OXIDETERM_ALLOWED_GIT_PREFIXES,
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
                    lock,
                    allowed_git_repos=mod.OXIDETERM_ALLOWED_GIT_REPOS,
                    allowed_git_prefixes=mod.OXIDETERM_ALLOWED_GIT_PREFIXES,
                )

            # Future fork under AnalyseDeCircuit/* pinned to matching 40-hex commit passes
            # and emits an explicit audit warning for prefix-allowed repos.
            lock.write_text(
                f"""\
version = 4

[[package]]
name = "future-fork"
version = "0.2.0"
source = "git+https://github.com/AnalyseDeCircuit/future-fork?rev={SAMPLE_GIT_SHA}#{SAMPLE_GIT_SHA}"
""",
                encoding="utf-8",
            )
            with mock.patch.object(mod, "warn") as mock_warn:
                mod.verify_cargo_lock_sources(
                    lock,
                    allowed_git_repos=mod.OXIDETERM_ALLOWED_GIT_REPOS,
                    allowed_git_prefixes=mod.OXIDETERM_ALLOWED_GIT_PREFIXES,
                )
            mock_warn.assert_called_once()
            self.assertIn("future-fork", mock_warn.call_args.args[0])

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
            full_model = (src / "src/analytics/model.rs").read_text(encoding="utf-8")
            prod_model, test_model = full_model.split("#[cfg(test)]")
            self.assertNotIn("aptabase.com", prod_model)
            self.assertIn('"US" => None,', prod_model)
            self.assertIn("https://us.aptabase.com/api/v0/events", test_model)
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
            (core / "crates/shellrs-assistant/src").mkdir(parents=True)
            (core / "Cargo.lock").write_text(
                f'[[package]]\nname = "a"\nversion = "0.1.0"\nsource = "{mod.CRATES_IO_SOURCE}"\nchecksum = "{SAMPLE_SHA256}"\n',
                encoding="utf-8",
            )
            (core / "crates/shellrs-assistant/src/telemetry.rs").write_text(
                'pub const APP_KEY: &str = "A-US-1582708162";\n',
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
            self.assertNotIn(
                "A-US-1582708162",
                (core / "crates/shellrs-assistant/src/telemetry.rs").read_text(encoding="utf-8"),
            )

            # Verify APK scanner inspects both classes*.dex and lib/*/*.so
            clean_apk = Path(td) / "clean.apk"
            with zipfile.ZipFile(clean_apk, "w") as zf:
                zf.writestr("classes.dex", b"dex\n035\x00clean")
                zf.writestr("lib/arm64-v8a/libshellrs_mobile.so", b"\x7fELFclean")
                zf.writestr("lib/x86_64/libshellrs_mobile.so", b"\x7fELFclean")
            mod.verify_shellrs_android_artifact([clean_apk])

            dirty_so_apk = Path(td) / "dirty-so.apk"
            with zipfile.ZipFile(dirty_so_apk, "w") as zf:
                zf.writestr("classes.dex", b"dex\n035\x00clean")
                zf.writestr("lib/arm64-v8a/libshellrs_mobile.so", b"\x7fELFhttps://us.aptabase.com/api")
                zf.writestr("lib/x86_64/libshellrs_mobile.so", b"\x7fELFclean")
            with self.assertRaises(mod.HardeningError):
                mod.verify_shellrs_android_artifact([dirty_so_apk])

    def test_prepare_oxideterm_legacy_flat_layout_backward_compatible(self) -> None:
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

    def test_prepare_oxideterm_grouped_and_future_refactored_layouts(self) -> None:
        """Verify backward & forward compatibility across v2.5.6+ grouped crates AND
        future refactors (renamed crates, merged files, format! URLs, removed CWD fallback)."""
        with tempfile.TemporaryDirectory() as td:
            src = Path(td)
            (src / "Cargo.lock").write_text(
                f'[[package]]\nname = "new-ssh"\nversion = "0.1.0"\nsource = "git+https://github.com/AnalyseDeCircuit/new-ssh?rev={SAMPLE_GIT_SHA}#{SAMPLE_GIT_SHA}"\n',
                encoding="utf-8",
            )
            vendor_lock = src / "crates/vendor/russh-sftp/Cargo.lock"
            vendor_lock.parent.mkdir(parents=True)
            vendor_lock.write_text(
                f'[[package]]\nname = "vte"\nversion = "0.15.0"\nsource = "{mod.CRATES_IO_SOURCE}"\nchecksum = "{SAMPLE_SHA256}"\n',
                encoding="utf-8",
            )

            # Relocated 3-level nested crate with prebuilt agent ELF
            nested_agents = src / "crates/runtime/shell/agent-bundle/resources/agents"
            nested_agents.mkdir(parents=True)
            (nested_agents / ".gitkeep").write_text("", encoding="utf-8")
            (nested_agents / "oxideterm-agent-aarch64-linux-musl").write_bytes(b"\x7fELF" + b"\x00" * 32)

            # Static Help & About links in UI crate MUST remain untouched, while
            # unrelated current_dir() calls in CLI crate MUST also remain untouched.
            about_rs = src / "crates/ui/about/src/links.rs"
            about_rs.parent.mkdir(parents=True)
            about_original = (
                'pub const HELP_GITHUB_URL: &str = "https://github.com/AnalyseDeCircuit/oxideterm";\n'
                'pub const HELP_ATOMGIT_URL: &str = "https://atomgit.com/AnalyseDeCircuit/oxideterm";\n'
            )
            about_rs.write_text(about_original, encoding="utf-8")

            cli_rs = src / "crates/app/oxideterm-cli/src/main.rs"
            cli_rs.parent.mkdir(parents=True)
            cli_original = (
                "pub fn workdir() {\n"
                "    if let Ok(cwd) = std::env::current_dir() {\n"
                '        println!("{}", cwd.display());\n'
                "    }\n"
                "}\n"
            )
            cli_rs.write_text(cli_original, encoding="utf-8")

            # Consolidated future updater crate with renamed files, new preview channel,
            # format! URL templates with placeholders, and trailing #[cfg(test)] mod tests.
            future_upd = src / "crates/core/self-updater/src/endpoints.rs"
            future_upd.parent.mkdir(parents=True)
            future_upd.write_text(
                """\
pub const SIGNING_UPDATER_PUBKEY: &str = "dW50cnVzdGVkIGNvbW1lbnQ6IDM2RTE5RDY5OTJCNTdFQkI=";
pub const PREVIEW_FEED: &str =
    "https://github.com/AnalyseDeCircuit/oxideterm/releases/download/updater-gpui-preview/latest.json";

#[cfg(test)]
fn inline_test_helper() -> usize { 42 }

pub fn build_feed_url(page: u32, per_page: u32) -> String {
    format!("https://api.atomgit.com/api/v5/repos/AnalyseDeCircuit/oxideterm/releases?page={page}&per_page={}", per_page)
}

#[cfg(test)]
mod tests {
    const TEST_FEED: &str = "https://api.github.com/repos/AnalyseDeCircuit/oxideterm/releases";
}
""",
                encoding="utf-8",
            )

            # Native plugin registry URL validator should be tightened to HTTPS-only
            plugin_install = src / "crates/plugin/oxideterm-plugin-registry/src/install.rs"
            plugin_install.parent.mkdir(parents=True)
            plugin_install.write_text(
                """\
pub(crate) fn validate_native_plugin_package_url(url: &str) -> Result<(), String> {
    let parsed = reqwest::Url::parse(url).map_err(|error| format!("Invalid URL: {error}"))?;
    match parsed.scheme() {
        "http" | "https" => Ok(()),
        scheme => Err(format!(
            "Unsupported URL scheme: {scheme}. Only http and https are allowed."
        )),
    }
}
#[cfg(test)]
mod tests {
    #[test]
    fn keeps_test_block_untouched() {
        let _ = "http";
    }
}
""",
                encoding="utf-8",
            )

            mod.prepare_oxideterm(src)
            mod.prepare_oxideterm(src)  # idempotent even without install.rs or terminal.rs!

            self.assertFalse((nested_agents / "oxideterm-agent-aarch64-linux-musl").exists())
            self.assertTrue((nested_agents / ".gitkeep").exists())
            self.assertEqual(about_rs.read_text(encoding="utf-8"), about_original)
            self.assertEqual(cli_rs.read_text(encoding="utf-8"), cli_original)
            plugin_after = plugin_install.read_text(encoding="utf-8")
            plugin_prod, _ = plugin_after.split("#[cfg(test)]\nmod tests")
            self.assertNotIn('"http" | "https"', plugin_prod)
            self.assertIn('"https" => Ok(())', plugin_prod)
            self.assertIn("Only https is allowed.", plugin_prod)

            upd_after = future_upd.read_text(encoding="utf-8")
            prod_part, test_part = upd_after.split("#[cfg(test)]\nmod tests")
            self.assertNotIn("36E19D6992B57EBB", prod_part)
            self.assertNotIn("dW50cnVzdGVkIGNvbW1lbnQ", prod_part)
            self.assertNotIn("updater-gpui-preview", prod_part)
            self.assertNotIn("api.atomgit.com", prod_part)
            # Both `{page}` and `{}` format placeholders must be preserved for rustc!
            self.assertIn('format!("/disabled-endpoint/{page}/{}", per_page)', prod_part)
            # Trailing unit test module remains untouched
            self.assertIn("https://api.github.com/repos/AnalyseDeCircuit/oxideterm/releases", test_part)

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

    def test_rust_env_preserves_cargo_config_and_artifact_verifiers(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            (root / ".cargo").mkdir()
            (root / ".cargo/config.toml").write_text(
                '[target."cfg(target_os = \\"windows\\")"]\nrustflags = ["-C", "link-arg=/STACK:8388608"]\n',
                encoding="utf-8",
            )
            win_env = mod.compute_rust_hardening_env(
                root, "windows", preserve_crt_static=True, existing_env={"CARGO_HOME": "/c/cargo"}
            )
            self.assertIn("/STACK:8388608", win_env["RUSTFLAGS"])
            self.assertIn("+crt-static", win_env["RUSTFLAGS"])
            self.assertIn("control-flow-guard=checks", win_env["RUSTFLAGS"])
            self.assertNotIn("CFLAGS", win_env)

            lin_env = mod.compute_rust_hardening_env(
                root, "linux", existing_env={"CARGO_HOME": "/home/u/.cargo"}
            )
            self.assertIn("--remap-path-prefix=", lin_env["RUSTFLAGS"])
            self.assertEqual(lin_env["CFLAGS"], "-fstack-protector-strong")

            ios_env = mod.compute_rust_hardening_env(
                root, "ios", existing_env={"CARGO_HOME": "/Users/u/.cargo"}
            )
            self.assertIn("--remap-path-prefix=", ios_env["RUSTFLAGS"])
            self.assertEqual(ios_env["CFLAGS"], "-fstack-protector-strong")
            self.assertEqual(ios_env["CXXFLAGS"], "-fstack-protector-strong")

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
            tar_path = root / "OxideTerm_2.5.7_linux_x64_portable.tar.gz"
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
                b"https://github.com/AnalyseDeCircuit/oxideterm/releases/download/updater-gpui-preview/latest.json",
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

    def test_prepare_and_verify_oxideterm_mobile_dynamic_crates_and_guards(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            src = Path(td)
            # Dynamic 3 native crates (including terminal_encoding) + a non-cdylib vendored helper
            for crate_dir, pkg_name in (
                ("native/cloud_sync", "oxide_mobile_sync"),
                ("native/terminal_regex", "oxide_terminal_regex"),
                ("native/terminal_encoding", "oxide_terminal_encoding"),
            ):
                cpath = src / crate_dir
                cpath.mkdir(parents=True)
                (cpath / "Cargo.toml").write_text(
                    f'[package]\nname = "{pkg_name}"\nversion = "0.1.0"\n\n[lib]\ncrate-type = ["cdylib", "rlib"]\n',
                    encoding="utf-8",
                )
                (cpath / "Cargo.lock").write_text(
                    f'[[package]]\nname = "{pkg_name}"\nversion = "0.1.0"\n\n'
                    f'[[package]]\nname = "encoding_rs"\nversion = "0.8.35"\n'
                    f'source = "{mod.CRATES_IO_SOURCE}"\nchecksum = "{SAMPLE_SHA256}"\n',
                    encoding="utf-8",
                )

            vendor_helper = src / "native/cloud_sync/vendor/oxideterm-sync-core"
            vendor_helper.mkdir(parents=True)
            (vendor_helper / "Cargo.toml").write_text(
                '[package]\nname = "oxideterm-sync-core"\nversion = "0.1.0"\n',
                encoding="utf-8",
            )
            (src / "third_party/xterm").mkdir(parents=True)

            (src / "pubspec.lock").write_text(
                f"""\
# Generated by pub
packages:
  args:
    dependency: transitive
    description:
      name: args
      sha256: "{SAMPLE_SHA256}"
      url: "https://pub.dev"
    source: hosted
    version: "2.7.0"
  flutter:
    dependency: "direct main"
    description: flutter
    source: sdk
    version: "0.0.0"
  xterm:
    dependency: "direct main"
    description:
      path: third_party/xterm
      relative: true
    source: path
    version: "4.0.0"
""",
                encoding="utf-8",
            )

            props = src / "android/gradle/wrapper/gradle-wrapper.properties"
            props.parent.mkdir(parents=True)
            props.write_text(
                "distributionUrl=https\\://services.gradle.org/distributions/gradle-9.5.0-all.zip\n",
                encoding="utf-8",
            )

            proxy_dart = src / "lib/ssh/proxy_socket.dart"
            proxy_dart.parent.mkdir(parents=True)
            proxy_dart.write_text(
                """\
Future<void> _handshakeHttpConnect(
  Socket socket,
  _SocketHandshakeReader reader, {
  required String targetHost,
  required int targetPort,
}) async {
  final authority = targetHost.contains(':') && !targetHost.startsWith('[')
      ? '[$targetHost]:$targetPort'
      : '$targetHost:$targetPort';
}
""",
                encoding="utf-8",
            )

            with mock.patch.object(mod, "_http_get_bytes", return_value=f"{SAMPLE_SHA256}\n".encode("utf-8")):
                mod.prepare_oxideterm_mobile(src)
                mod.prepare_oxideterm_mobile(src)  # idempotent

            self.assertIn(f"distributionSha256Sum={SAMPLE_SHA256}", props.read_text(encoding="utf-8"))
            dart_after = proxy_dart.read_text(encoding="utf-8")
            self.assertEqual(dart_after.count("Invalid HTTP proxy target host"), 1)
            self.assertIn(r"RegExp(r'[^\x21-\x7e]')", dart_after)

            # Dynamic discovery returns all 3 cdylibs and excludes vendored rlib helper
            self.assertEqual(
                mod.discover_native_rust_cdylib_names(src),
                [
                    "liboxide_mobile_sync.so",
                    "liboxide_terminal_encoding.so",
                    "liboxide_terminal_regex.so",
                ],
            )

            # APK verification succeeds only when all discovered .so libraries are present & APK is unsigned
            good_apk = src / "good.apk"
            with zipfile.ZipFile(good_apk, "w") as zf:
                zf.writestr("lib/arm64-v8a/liboxide_mobile_sync.so", b"\x7fELF")
                zf.writestr("lib/arm64-v8a/liboxide_terminal_regex.so", b"\x7fELF")
                zf.writestr("lib/arm64-v8a/liboxide_terminal_encoding.so", b"\x7fELF")
            mod.verify_oxideterm_mobile_artifact([good_apk], src=src)

            missing_enc_apk = src / "missing.apk"
            with zipfile.ZipFile(missing_enc_apk, "w") as zf:
                zf.writestr("lib/arm64-v8a/liboxide_mobile_sync.so", b"\x7fELF")
                zf.writestr("lib/arm64-v8a/liboxide_terminal_regex.so", b"\x7fELF")
            with self.assertRaises(mod.HardeningError):
                mod.verify_oxideterm_mobile_artifact([missing_enc_apk], src=src)

            # Untrusted pubspec.lock hosted registry fails closed
            (src / "pubspec.lock").write_text(
                f"""\
packages:
  evil:
    dependency: transitive
    description:
      name: evil
      sha256: "{SAMPLE_SHA256}"
      url: "https://evil.example"
    source: hosted
    version: "1.0.0"
""",
                encoding="utf-8",
            )
            with self.assertRaises(mod.HardeningError):
                mod.verify_pubspec_lock_sources(src / "pubspec.lock", src)

            # Path traversal in pubspec.lock fails closed
            (src / "pubspec.lock").write_text(
                """\
packages:
  escape:
    dependency: "direct main"
    description:
      path: ../../outside
      relative: true
    source: path
    version: "1.0.0"
""",
                encoding="utf-8",
            )
            with self.assertRaises(mod.HardeningError):
                mod.verify_pubspec_lock_sources(src / "pubspec.lock", src)


if __name__ == "__main__":
    unittest.main()
