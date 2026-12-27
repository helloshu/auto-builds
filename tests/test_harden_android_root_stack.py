import hashlib
import importlib.util
from pathlib import Path
import tempfile
import unittest
import zipfile


SCRIPT_PATH = (
    Path(__file__).resolve().parents[1] / ".github" / "scripts" / "harden-android-root-stack.py"
)
SPEC = importlib.util.spec_from_file_location("harden_android_root_stack", SCRIPT_PATH)
assert SPEC is not None and SPEC.loader is not None
MOD = importlib.util.module_from_spec(SPEC)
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

    def test_prepare_oplus_preserves_wireless_adb_and_strips_updater(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "oplus"
            pkg_dir = root / "apk-multi" / "src" / "com" / "littlecodesauce" / "oplusroot"
            (root / "apk-multi" / "assets").mkdir(parents=True)
            (root / "apk-multi" / "jniLibs" / "arm64-v8a").mkdir(parents=True)
            pkg_dir.mkdir(parents=True)

            # Prebuilt binaries that must be purged
            (root / "apk-multi" / "assets" / "uhidroot_tool").write_bytes(b"\x7fELFprebuilt")
            (root / "apk-multi" / "assets" / "kernelsu-332-515.ko").write_bytes(b"\x7fELFko")
            (root / "apk-multi" / "jniLibs" / "arm64-v8a" / "libk66118.so").write_bytes(b"\x7fELFshark")
            (root / "apk-multi" / "assets" / "profile_op13t_g7e1f3c083cc6.json").write_text("{}", encoding="utf-8")

            (root / "apk-multi" / "AndroidManifest.xml").write_text(
                '<?xml version="1.0" encoding="utf-8"?>\n'
                '<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.littlecodesauce.oplusroot">\n'
                '    <uses-permission android:name="android.permission.INTERNET" />\n'
                '    <uses-permission android:name="android.permission.ACCESS_LOCAL_NETWORK" />\n'
                '    <uses-permission android:name="android.permission.NEARBY_WIFI_DEVICES" />\n'
                '    <uses-permission android:name="android.permission.CHANGE_WIFI_MULTICAST_STATE" />\n'
                '    <uses-permission android:name="android.permission.REQUEST_INSTALL_PACKAGES" />\n'
                "    <application>\n"
                '        <service android:name=".WirelessDebugService" android:exported="false" />\n'
                '        <receiver android:name=".WirelessPairReceiver" android:exported="false" />\n'
                '        <receiver android:name=".UpdateCleanupReceiver" android:exported="false" />\n'
                "    </application>\n"
                "</manifest>\n",
                encoding="utf-8",
            )
            (pkg_dir / "UpdateCleanupReceiver.java").write_text("class UpdateCleanupReceiver {}", encoding="utf-8")
            (pkg_dir / "MainActivity.java").write_text(
                "public class MainActivity {\n"
                '    private static final String[] UPDATE_URLS = {\n'
                '        "https://gh.dpik.top/https://raw.githubusercontent.com/touchscale/Oplus-Multi-Root/main/update.json",\n'
                '        "https://gh-proxy.com/https://raw.githubusercontent.com/touchscale/Oplus-Multi-Root/main/update.json"\n'
                "    };\n"
                '    private static final String LANZOU_FOLDER_DEFAULT = "https://wwavo.lanzouq.com/b00g4qq8eb";\n'
                '    private static final String LANZOU_UA = "Mozilla/5.0";\n'
                "    private static final class Option {\n"
                "        final String id, title, desc, kind, lib, arg, payload;\n"
                "        final boolean available;\n"
                "        Option(String id, String title, String desc, String kind, String lib, String arg, String payload, boolean available) {\n"
                "            this.id = id; this.title = title; this.desc = desc; this.kind = kind;\n"
                "            this.lib = lib; this.arg = arg; this.payload = payload;\n"
                "            this.available = available;\n"
                "        }\n"
                "    }\n"
                "    void uiBuild() {\n"
                "        header.addView(updateBtn, ublp);\n"
                "    }\n"
                "    static void cleanupOldUpdateApks(Context context, boolean fromAlarm) {\n"
                "        int x = 1;\n"
                "    }\n"
                "    static void scheduleUpdateCleanup(Context context) {\n"
                "        Class<?> c = UpdateCleanupReceiver.class;\n"
                "    }\n"
                "    private void checkForUpdates(final boolean silent) {\n"
                '        String u = "https://wwavo.lanzouq.com/b00g4qq8eb";\n'
                "    }\n"
                "}\n",
                encoding="utf-8",
            )

            shz_jni = Path(tmp) / "shz-jni"
            shz_jni.mkdir()
            (shz_jni / "adb_pairing.cpp").write_text(
                'env->FindClass("moe/shizuku/manager/adb/PairingContext");\n', encoding="utf-8"
            )
            (shz_jni / "adb_pairing.h").write_text("#pragma once\n", encoding="utf-8")
            (shz_jni / "logging.h").write_text("#pragma once\n", encoding="utf-8")
            adb_out = Path(tmp) / "adb-out"

            MOD.prepare_oplus_multi_root(root, shz_jni, adb_out)

            self.assertFalse((root / "apk-multi" / "assets" / "uhidroot_tool").exists())
            self.assertFalse((root / "apk-multi" / "jniLibs" / "arm64-v8a" / "libk66118.so").exists())
            self.assertTrue((root / "apk-multi" / "assets" / "profile_op13t_g7e1f3c083cc6.json").exists())
            self.assertFalse((pkg_dir / "UpdateCleanupReceiver.java").exists())

            m_txt = (root / "apk-multi" / "AndroidManifest.xml").read_text(encoding="utf-8")
            self.assertNotIn("REQUEST_INSTALL_PACKAGES", m_txt)
            self.assertNotIn("UpdateCleanupReceiver", m_txt)
            self.assertIn(".WirelessDebugService", m_txt)
            self.assertIn(".WirelessPairReceiver", m_txt)
            self.assertIn("NEARBY_WIFI_DEVICES", m_txt)

            adb_cpp = (adb_out / "adb_pairing.cpp").read_text(encoding="utf-8")
            self.assertIn("roro/stellar/manager/adb/PairingContext", adb_cpp)
            self.assertNotIn("moe/shizuku/manager/adb/PairingContext", adb_cpp)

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

    def test_repack_kernelsu_apk_strips_sig_and_riscv64(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            in_apk = Path(tmp) / "in.apk"
            out_apk = Path(tmp) / "out.apk"
            with zipfile.ZipFile(in_apk, "w") as zf:
                zf.writestr("AndroidManifest.xml", b"manifest")
                zf.writestr("classes.dex", b"dex\n035\x00")
                zf.writestr("META-INF/CERT.RSA", b"sig")
                zf.writestr("META-INF/MANIFEST.MF", b"mf")
                zf.writestr("lib/arm64-v8a/libkernelsu.so", b"\x7fELFjni64")
                zf.writestr("lib/x86_64/libkernelsu.so", b"\x7fELFjnix64")
                zf.writestr("lib/riscv64/libkernelsu.so", b"\x7fELFjnirv")
            ksud64 = Path(tmp) / "ksud-arm64"
            ksudx64 = Path(tmp) / "ksud-x64"
            ksud64.write_bytes(b"\x7fELFksud64")
            ksudx64.write_bytes(b"\x7fELFksudx64")

            MOD.repack_kernelsu_apk(in_apk, ksud64, ksudx64, out_apk)
            with zipfile.ZipFile(out_apk, "r") as zf:
                names = set(zf.namelist())
                self.assertIn("lib/arm64-v8a/libksud.so", names)
                self.assertIn("lib/x86_64/libksud.so", names)
                self.assertNotIn("META-INF/CERT.RSA", names)
                self.assertFalse(any("riscv64" in n for n in names))

    def test_prepare_oplus_custom_stealth_packages_and_labels(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "oplus-stealth"
            pkg_dir = root / "apk-multi" / "src" / "com" / "littlecodesauce" / "oplusroot"
            assets_dir = root / "apk-multi" / "assets"
            timer_dir = root / "third_party" / "CVE-2026-98260-timer"
            uhid_dir = root / "third_party" / "uhidroot" / "native" / "tool" / "src"
            for d in (pkg_dir, assets_dir, timer_dir, uhid_dir):
                d.mkdir(parents=True)

            (assets_dir / "uhidroot_tool").write_bytes(b"\x7fELFprebuilt")
            (assets_dir / "late-load.sh").write_text(
                "#!/system/bin/sh\nMGR_PKG=${MGR_PKG:-me.weishu.kernelsu}\n",
                encoding="utf-8",
            )
            (assets_dir / "oplus98260_stage.sh").write_text(
                '[ -n "$MGR_PKG" ] || MGR_PKG=me.weishu.kernelsu\n',
                encoding="utf-8",
            )
            (assets_dir / "profile_op13t_g7e1f3c083cc6.json").write_text(
                '{"ksu_manager": "me.weishu.kernelsu"}\n',
                encoding="utf-8",
            )
            (timer_dir / "timer.c").write_text(
                'const char *mgr = "me.weishu.kernelsu";\n',
                encoding="utf-8",
            )
            (uhid_dir / "profile.h").write_text(
                'snprintf(out->ksu_manager, sizeof(out->ksu_manager), "%s", "me.weishu.kernelsu");\n',
                encoding="utf-8",
            )

            (root / "apk-multi" / "AndroidManifest.xml").write_text(
                '<?xml version="1.0" encoding="utf-8"?>\n'
                '<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.littlecodesauce.oplusroot">\n'
                '    <uses-permission android:name="android.permission.INTERNET" />\n'
                '    <uses-permission android:name="android.permission.ACCESS_LOCAL_NETWORK" />\n'
                '    <uses-permission android:name="android.permission.NEARBY_WIFI_DEVICES" />\n'
                '    <uses-permission android:name="android.permission.CHANGE_WIFI_MULTICAST_STATE" />\n'
                '    <uses-permission android:name="android.permission.REQUEST_INSTALL_PACKAGES" />\n'
                "    <queries>\n"
                '        <package android:name="me.weishu.kernelsu" />\n'
                '        <package android:name="com.rifsxd.ksunext" />\n'
                "    </queries>\n"
                '    <application android:label="Oplus Root">\n'
                '        <activity android:name=".MainActivity" android:exported="true" android:label="Oplus Root" />\n'
                '        <service android:name=".WirelessDebugService" android:exported="false" />\n'
                '        <service android:name=".Cve98432VpnService" android:exported="false" />\n'
                '        <receiver android:name=".WirelessPairReceiver" android:exported="false" />\n'
                '        <receiver android:name=".UpdateCleanupReceiver" android:exported="false" />\n'
                '        <provider android:name="rikka.shizuku.ShizukuProvider" android:authorities="com.littlecodesauce.oplusroot.shizuku" />\n'
                '        <provider android:name="com.monetcarlos.monetsu.MonetSUProvider" android:authorities="com.littlecodesauce.oplusroot.monetsu" />\n'
                "    </application>\n"
                "</manifest>\n",
                encoding="utf-8",
            )
            (pkg_dir / "WirelessDebugService.java").write_text(
                "package com.littlecodesauce.oplusroot;\n"
                "public class WirelessDebugService {\n"
                '    public static final String ACTION_START = "com.littlecodesauce.oplusroot.WADB_START";\n'
                '    public static final String ACTION_PAIR = "com.littlecodesauce.oplusroot.WADB_PAIR";\n'
                '    public static final String ACTION_STATE = "com.littlecodesauce.oplusroot.WADB_STATE";\n'
                "}\n",
                encoding="utf-8",
            )
            (pkg_dir / "WirelessPairReceiver.java").write_text(
                "package com.littlecodesauce.oplusroot;\n"
                "public class WirelessPairReceiver {\n"
                '    public static final String ACTION_REPLY = "com.littlecodesauce.oplusroot.WADB_REPLY";\n'
                "}\n",
                encoding="utf-8",
            )
            (pkg_dir / "MainActivity.java").write_text(
                "package com.littlecodesauce.oplusroot;\n"
                "public class MainActivity {\n"
                "    private static final String[][] MANAGERS = {\n"
                '        {"kernelsu", "me.weishu.kernelsu", "KernelSU"},\n'
                '        {"ksunext", "com.rifsxd.ksunext", "KernelSU Next"}\n'
                "    };\n"
                '    private String managerPkg = "me.weishu.kernelsu";\n'
                '    private String managerLabel = "KernelSU";\n'
                '    private static final String[] UPDATE_URLS = {"https://gh.dpik.top/x"};\n'
                '    private static final String LANZOU_FOLDER_DEFAULT = "https://wwavo.lanzouq.com/b00g4qq8eb";\n'
                '    private static final String LANZOU_UA = "Mozilla/5.0";\n'
                "    private static final class Option {\n"
                "        final String id, title, desc, kind, lib, arg, payload;\n"
                "        final boolean available;\n"
                "        Option(String id, String title, String desc, String kind, String lib, String arg, String payload, boolean available) {\n"
                "            this.id = id; this.title = title; this.desc = desc; this.kind = kind;\n"
                "            this.lib = lib; this.arg = arg; this.payload = payload;\n"
                "            this.available = available;\n"
                "        }\n"
                "    }\n"
                "    void uiBuild() {\n"
                '        label("Oplus Root", 24f);\n'
                "        header.addView(updateBtn, ublp);\n"
                "    }\n"
                "    /* comment mentioning me.weishu.kernelsu should not break */\n"
                "    static void cleanupOldUpdateApks(Context context, boolean fromAlarm) {}\n"
                "    static void scheduleUpdateCleanup(Context context) {}\n"
                "    private void checkForUpdates(final boolean silent) {}\n"
                "}\n",
                encoding="utf-8",
            )

            ksu_pkg = "com.example.memo.core"
            ksu_lbl = "便签助手"
            oplus_pkg = "com.example.weather.lite"
            oplus_lbl = "天气日历"

            MOD.prepare_oplus_multi_root(
                root,
                ksu_package=ksu_pkg,
                ksu_label=ksu_lbl,
                oplus_package=oplus_pkg,
                oplus_label=oplus_lbl,
            )

            m_txt = (root / "apk-multi" / "AndroidManifest.xml").read_text(encoding="utf-8")
            self.assertIn(f'package="{oplus_pkg}"', m_txt)
            self.assertIn(f'<package android:name="{ksu_pkg}" />', m_txt)
            self.assertNotIn("me.weishu.kernelsu", m_txt)
            self.assertIn(f'android:label="{oplus_lbl}"', m_txt)
            self.assertIn('android:name="com.littlecodesauce.oplusroot.MainActivity"', m_txt)
            self.assertIn('android:name="com.littlecodesauce.oplusroot.WirelessDebugService"', m_txt)
            self.assertIn('android:name="com.littlecodesauce.oplusroot.WirelessPairReceiver"', m_txt)
            self.assertIn(f'android:authorities="{oplus_pkg}.shizuku"', m_txt)
            self.assertIn(f'android:authorities="{oplus_pkg}.monetsu"', m_txt)

            j_txt = (pkg_dir / "MainActivity.java").read_text(encoding="utf-8")
            self.assertIn(f'{{"kernelsu", "{ksu_pkg}", "{ksu_lbl}"}}', j_txt)
            self.assertIn(f'private String managerPkg = "{ksu_pkg}";', j_txt)
            self.assertIn(f'private String managerLabel = "{ksu_lbl}";', j_txt)
            self.assertIn(f'label("{oplus_lbl}", 24f);', j_txt)
            self.assertNotIn('"me.weishu.kernelsu"', j_txt)

            self.assertIn(
                f'"{oplus_pkg}.WADB_START"',
                (pkg_dir / "WirelessDebugService.java").read_text(encoding="utf-8"),
            )
            self.assertIn(
                f'"{oplus_pkg}.WADB_REPLY"',
                (pkg_dir / "WirelessPairReceiver.java").read_text(encoding="utf-8"),
            )
            self.assertIn(ksu_pkg, (assets_dir / "late-load.sh").read_text(encoding="utf-8"))
            self.assertIn(ksu_pkg, (assets_dir / "oplus98260_stage.sh").read_text(encoding="utf-8"))
            self.assertIn(ksu_pkg, (assets_dir / "profile_op13t_g7e1f3c083cc6.json").read_text(encoding="utf-8"))
            self.assertIn(f'"{ksu_pkg}"', (timer_dir / "timer.c").read_text(encoding="utf-8"))
            self.assertIn(f'"{ksu_pkg}"', (uhid_dir / "profile.h").read_text(encoding="utf-8"))

    def test_stealth_identity_validation_does_not_echo_secrets(self) -> None:
        bad_pkgs = [
            "single_segment",
            "com.123bad.app",
            "com.example.default.app",
            "com.example.switch.tool",
            "com.example." + ("a" * 60),
            "com.example.app;id",
        ]
        for secret_val in bad_pkgs:
            with self.assertRaises(MOD.HardeningError) as ctx:
                MOD.validate_android_package_name(secret_val, field_name="CUSTOM_KSU_PACKAGE")
            self.assertNotIn(secret_val, str(ctx.exception))

        for bad_label in ("", "a" * 33, 'Bad"Quote', "Bad<Xml>", "Bad$Gradle", "Bad/Path"):
            with self.assertRaises(MOD.HardeningError) as ctx:
                MOD.validate_app_label(bad_label, field_name="CUSTOM_KSU_NAME")
            if bad_label:
                self.assertNotIn(bad_label, str(ctx.exception))

        with self.assertRaises(MOD.HardeningError):
            MOD.resolve_stealth_identities(
                ksu_package="com.example.same.pkg",
                oplus_package="com.example.same.pkg",
            )


if __name__ == "__main__":
    unittest.main()
