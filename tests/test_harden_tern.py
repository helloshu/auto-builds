#!/usr/bin/env python3
"""Unit tests for .github/scripts/harden-tern.py."""

from __future__ import annotations

import importlib.util
import io
from pathlib import Path
import sys
import tarfile
import tempfile
import unittest
import zipfile

REPO_ROOT = Path(__file__).resolve().parents[1]
SCRIPT_PATH = REPO_ROOT / ".github/scripts/harden-tern.py"

spec = importlib.util.spec_from_file_location("harden_tern", SCRIPT_PATH)
assert spec and spec.loader
mod = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = mod
spec.loader.exec_module(mod)

SAMPLE_SHA256 = "a" * 64
SAMPLE_GIT_SHA = "b" * 40


class HardenTernTests(unittest.TestCase):
    def test_cargo_lock_prefix_allowlist_and_sha_pinning(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            lock = Path(td) / "Cargo.lock"
            lock.write_text(
                f"""\
version = 4

[[package]]
name = "tern"
version = "1.0.2"

[[package]]
name = "serde"
version = "1.0.219"
source = "{mod.CRATES_IO_SOURCE}"
checksum = "{SAMPLE_SHA256}"

[[package]]
name = "omp-voice"
version = "0.1.0"
source = "git+https://github.com/can1357/oh-my-pi#{SAMPLE_GIT_SHA}"

[[package]]
name = "stencil-extra"
version = "0.1.0"
source = "git+https://github.com/stencil-hq/extra.git?rev={SAMPLE_GIT_SHA}#{SAMPLE_GIT_SHA}"
""",
                encoding="utf-8",
            )
            mod.verify_cargo_lock_sources(lock)

            # Untrusted git host fails closed
            lock.write_text(
                f"""\
version = 4

[[package]]
name = "evil"
version = "0.1.0"
source = "git+https://github.com/evil-org/crate#{SAMPLE_GIT_SHA}"
""",
                encoding="utf-8",
            )
            with self.assertRaises(mod.HardeningError):
                mod.verify_cargo_lock_sources(lock)

    def test_prepare_tern_preserves_format_placeholders_and_tolerates_refactors(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            src = Path(td)
            (src / "Cargo.lock").write_text(
                f'[[package]]\nname = "s"\nversion = "1.0.0"\nsource = "{mod.CRATES_IO_SOURCE}"\nchecksum = "{SAMPLE_SHA256}"\n',
                encoding="utf-8",
            )
            # Simulate upstream moving files into arbitrary sub-crates & renaming constants
            upd = src / "lib/future_updater/src/endpoint.rs"
            upd.parent.mkdir(parents=True)
            upd.write_text(
                """\
pub const RENAMED_BUILD_ORIGIN: &str = "https://build.stencil.so";
pub const PUSH_GW: &str = "https://push.stencil.so";
pub(crate) const KEYS: &[&str] = &["-----BEGIN PUBLIC KEY-----\nMIIBojANBgkqhkiG9w0BAQEFAAOCAY8AMIIBigKCAYEA2TicY6aI2WCeyXRkWzQi\n-----END PUBLIC KEY-----\n"];

#[cfg(test)]
fn helper() -> &'static str { "ok" }

pub const AUTH_ORIGIN: &str = "https://auth.stencil.so";

#[cfg(test)]
mod tests {
    const TEST_PIC: &str = "https://auth.stencil.so/avatars/u_1/pic.png";
}
""",
                encoding="utf-8",
            )
            av = src / "lib/git/src/avatars.rs"
            av.parent.mkdir(parents=True)
            av.write_text(
                """\
pub fn urls(id: &str, key: &str, owner: &str, repo: &str, email: &str) -> Vec<String> {
    let size = 64;
    vec![
        format!("https://avatars.githubusercontent.com/u/{id}?s={size}"),
        format!("https://www.gravatar.com/avatar/{key}?d=404&s={size}"),
        format!("https://api.github.com/repos/{owner}/{repo}/commits?per_page=1&author={}", email),
    ]
}
""",
                encoding="utf-8",
            )
            st = src / "app/tern/src/settings.rs"
            st.parent.mkdir(parents=True)
            st.write_text(
                """\
pub struct Settings {
    pub auto_update: bool = true,
    pub crash_reports: bool = true,
    pub plugins: bool = true,
}
""",
                encoding="utf-8",
            )

            mod.prepare_tern(src)
            mod.prepare_tern(src)  # idempotent

            upd_after = upd.read_text(encoding="utf-8")
            self.assertIn('pub const RENAMED_BUILD_ORIGIN: &str = "";', upd_after)
            self.assertIn('pub const AUTH_ORIGIN: &str = "";', upd_after)
            self.assertIn("pub(crate) const KEYS: &[&str] = &[];", upd_after)
            self.assertIn('const TEST_PIC: &str = "https://auth.stencil.so/avatars/u_1/pic.png";', upd_after)

            av_after = av.read_text(encoding="utf-8")
            self.assertNotIn("avatars.githubusercontent.com", av_after)
            self.assertNotIn("gravatar.com", av_after)
            self.assertIn('"/disabled-endpoint/u/{id}?s={size}"', av_after)
            self.assertIn('"/disabled-endpoint/avatar/{key}?d=404&s={size}"', av_after)
            self.assertIn('"/disabled-endpoint/{owner}/{repo}/commits?per_page=1&author={}"', av_after)

            st_after = st.read_text(encoding="utf-8")
            self.assertIn("pub auto_update: bool = false,", st_after)
            self.assertIn("pub crash_reports: bool = false,", st_after)
            self.assertIn("pub plugins: bool = false,", st_after)

    def test_rust_env_preserves_upstream_cargo_config_flags_and_verifies_artifacts(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            src = Path(td)
            (src / ".cargo").mkdir()
            (src / ".cargo/config.toml").write_text(
                """\
[target.'cfg(all(windows, target_env = "msvc"))']
rustflags = ["-C", "target-feature=+crt-static", "-C", "link-arg=/IGNORE:4099", "-C", "link-arg=/STACK:8388608"]

[target.'cfg(any(target_os = "linux", target_os = "android"))']
rustflags = ["-C", "force-frame-pointers=yes"]
""",
                encoding="utf-8",
            )
            win_env = mod.compute_rust_hardening_env(
                src, "windows", existing_env={"CARGO_HOME": "/c/cargo"}
            )
            self.assertIn("/STACK:8388608", win_env["RUSTFLAGS"])
            self.assertIn("+crt-static", win_env["RUSTFLAGS"])
            self.assertIn("control-flow-guard=checks", win_env["RUSTFLAGS"])

            lin_env = mod.compute_rust_hardening_env(
                src, "linux", existing_env={"CARGO_HOME": "/home/u/.cargo"}
            )
            self.assertIn("force-frame-pointers=yes", lin_env["RUSTFLAGS"])
            self.assertEqual(lin_env["CFLAGS"], "-fstack-protector-strong")

            tar_ok = src / "Tern-1.0.2-linux-x86_64.tar.gz"
            with tarfile.open(tar_ok, "w:gz") as tf:
                payload = b"\x7fELFclean-tern-binary"
                ti = tarfile.TarInfo("tern/tern")
                ti.size = len(payload)
                tf.addfile(ti, io.BytesIO(payload))
            mod.verify_tern_artifacts([tar_ok])

            zip_bad = src / "Tern-1.0.2-windows-x86_64.zip"
            with zipfile.ZipFile(zip_bad, "w") as zf:
                zf.writestr("tern/tern.exe", b"MZ" + b"\x00" * 64 + b"https://build.stencil.so")
            with self.assertRaises(mod.HardeningError):
                mod.verify_tern_artifacts([zip_bad])


if __name__ == "__main__":
    unittest.main()
