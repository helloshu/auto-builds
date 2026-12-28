import hashlib
import importlib.util
import os
from pathlib import Path
import sys
import tempfile
import unittest
from unittest import mock
import zipfile


SCRIPT_PATH = (
    Path(__file__).resolve().parents[1] / ".github" / "scripts" / "harden-android-root-stack.py"
)
SPEC = importlib.util.spec_from_file_location("harden_android_root_stack", SCRIPT_PATH)
assert SPEC is not None and SPEC.loader is not None
MOD = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = MOD
SPEC.loader.exec_module(MOD)


class HardenAndroidRootStackTests(unittest.TestCase):
    def test_prepare_hookeuicc_sanitizes_repos_and_snapshots(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "hookeuicc"
            (root / "app" / "src" / "main").mkdir(parents=True)
            (root / "gradle" / "wrapper").mkdir(parents=True)
            (root / "gradle" / "wrapper" / "gradle-wrapper.jar").write_bytes(b"PK\x03\x04dummy")
            (root / "app" / "src" / "main" / "AndroidManifest.xml").write_text(
                '<manifest xmlns:android="http://schemas.android.com/apk/res/android"><application/></manifest>',
                encoding="utf-8",
            )
            (root / "build.gradle").write_text(
                "buildscript { repositories { maven { url 'https://maven.aliyun.com/repository/public/' } }\n"
                "dependencies { classpath 'com.android.tools.build:gradle:8.6.0' } }\n",
                encoding="utf-8",
            )
            (root / "app" / "build.gradle").write_text(
                "plugins { id 'com.android.application' }\n"
                "android { namespace 'cn.unicorn369.HookEuicc' }\n"
                "dependencies { compileOnly 'io.github.libxposed:api:102.0.0-SNAPSHOT' }\n",
                encoding="utf-8",
            )
            api_jar = Path(tmp) / "api.jar"
            api_jar.write_bytes(b"PK\x03\x04verified-api")

            MOD.prepare_hookeuicc(root, api_jar)

            self.assertFalse((root / "gradle" / "wrapper" / "gradle-wrapper.jar").exists())
            self.assertTrue((root / "app" / "libs" / "libxposed-api.jar").is_file())
            self.assertNotIn("aliyun", (root / "build.gradle").read_text(encoding="utf-8"))
            app_g = (root / "app" / "build.gradle").read_text(encoding="utf-8")
            self.assertIn("compileOnly files('libs/libxposed-api.jar')", app_g)
            self.assertNotIn("SNAPSHOT", app_g)

    def test_prepare_vector_and_repack_zip(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "vector"
            (root / "daemon").mkdir(parents=True)
            (root / "daemon" / "build.gradle.kts").write_text(
                "abstract class GenerateSignInfoTask : DefaultTask() {\n"
                "  @TaskAction\n"
                "  fun generate() {\n"
                '    val outSrc = outputDir.get().file("org/matrix/vector/daemon/utils/SignInfo.kt").asFile\n'
                "    outSrc.parentFile.mkdirs()\n"
                "    val certificateInfo =\n"
                "        KeystoreHelper.getCertificateInfo(\n"
                "            storeType.orNull,\n"
                "            storeFilePath.orNull?.let { File(it) },\n"
                "            storePassword.orNull,\n"
                "            keyPassword.orNull,\n"
                "            keyAlias.orNull,\n"
                "        )\n\n"
                "    PrintStream(outSrc)\n"
                "        .print(\n"
                '            """\n'
                "            |package org.matrix.vector.daemon.utils\n"
                "            |\n"
                "            |object SignInfo {\n"
                "            |    @JvmField\n"
                "            |    val CERTIFICATE = byteArrayOf(${\n"
                '                certificateInfo.certificate.encoded.joinToString(",")\n'
                "            })\n"
                '            |}"""\n'
                "                .trimMargin()\n"
                "        )\n"
                "  }\n"
                "}\n",
                encoding="utf-8",
            )
            der = bytes([0x30, 0x82, 0x01, 0x00]) + b"\xab" * 256
            cert_file = Path(tmp) / "cert.der"
            cert_file.write_bytes(der)

            MOD.prepare_vector(root, cert_file)
            patched = (root / "daemon" / "build.gradle.kts").read_text(encoding="utf-8")
            self.assertIn("48,-126,1,0,-85", patched)
            self.assertNotIn("KeystoreHelper.getCertificateInfo(", patched)

            in_zip = Path(tmp) / "unsigned.zip"
            out_zip = Path(tmp) / "signed.zip"
            files = {
                "module.prop": b"id=vector_zygisk\n",
                "customize.sh": b"echo hi\n",
                "service.sh": b"echo svc\n",
                "daemon": b"#!/system/bin/sh\n",
                "manager.apk": b"unsigned-mgr",
                "daemon.apk": b"unsigned-dmn",
                "framework/vector.dex": b"dex\n035\x00",
                "lib/arm64-v8a/libzygisk.so": b"\x7fELFzygisk",
            }
            with zipfile.ZipFile(in_zip, "w") as zf:
                for k, v in files.items():
                    zf.writestr(k, v)
                    zf.writestr(f"{k}.sha256", hashlib.sha256(v).hexdigest())

            mgr_signed = Path(tmp) / "mgr-signed.apk"
            dmn_signed = Path(tmp) / "dmn-signed.apk"
            mgr_signed.write_bytes(b"signed-mgr-payload")
            dmn_signed.write_bytes(b"signed-dmn-payload")

            MOD.repack_vector_zip(in_zip, mgr_signed, dmn_signed, out_zip)
            MOD.verify_artifact("vector", out_zip)



if __name__ == "__main__":
    unittest.main()
