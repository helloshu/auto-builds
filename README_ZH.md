# Auto-Builds (自动编译打包中心)

这是一个用于自动同步上游开源软件最新发布 Tag、跨平台编译打包并发布至 GitHub Releases 的工具仓库。

---

## 📦 已集成的应用 (Apps Status)

| 应用名称 | 说明 / 架构 | 上游源码仓库 | 编译工作流 | 构建状态 |
| :--- | :--- | :--- | :--- | :--- |
| **MuffinStore** | iOS App Store 降级 / 安装工具 (TrollStore) | [mineek/MuffinStore](https://github.com/mineek/MuffinStore) | [`build-muffinstore.yml`](.github/workflows/build-muffinstore.yml) | ![MuffinStore Build Status](https://github.com/helloshu/auto-builds/actions/workflows/build-muffinstore.yml/badge.svg) |
| **Geranium** | iOS 定位模拟、守护进程管理、清理与监管工具 (TrollStore) | [c22dev/Geranium](https://github.com/c22dev/Geranium) | [`build-geranium.yml`](.github/workflows/build-geranium.yml) | ![Geranium Build Status](https://github.com/helloshu/auto-builds/actions/workflows/build-geranium.yml/badge.svg) |
| **Asspp** | Swift 多区域 App Store 管理工具 (iOS + macOS) | [Lakr233/Asspp](https://github.com/Lakr233/Asspp) | [`build-asspp.yml`](.github/workflows/build-asspp.yml) | ![Asspp Build Status](https://github.com/helloshu/auto-builds/actions/workflows/build-asspp.yml/badge.svg) |
| **OPPO Health Export** | Android LSPosed 模块 — 导出加密健康数据对接 AI Agent | [foxlesbiao/oppo-health-export](https://github.com/foxlesbiao/oppo-health-export) | [`build-oppo-health-export.yml`](.github/workflows/build-oppo-health-export.yml) | ![OPPO Health Export Build Status](https://github.com/helloshu/auto-builds/actions/workflows/build-oppo-health-export.yml/badge.svg) |
| **DSH NEXT** | DeepSeek Harness 桌面客户端 (Electron, Next 通道; Linux x64/arm64 AppImage/deb, Windows x64, macOS 通用包) | [anywhere-labs/dsh-desktop](https://github.com/anywhere-labs/dsh-desktop) | [`build-dsh-desktop.yml`](.github/workflows/build-dsh-desktop.yml) | ![DSH Desktop Build Status](https://github.com/helloshu/auto-builds/actions/workflows/build-dsh-desktop.yml/badge.svg) |
| **OneDriveGUI** | 支持多账号的 OneDrive Linux 图形客户端 (Python / PySide6; Linux x64 AppImage, deb, wheel) | [bpozdena/OneDriveGUI](https://github.com/bpozdena/OneDriveGUI) | [`build-onedrivegui.yml`](.github/workflows/build-onedrivegui.yml) | ![OneDriveGUI Build Status](https://github.com/helloshu/auto-builds/actions/workflows/build-onedrivegui.yml/badge.svg) |
| **DSH Go** | 内置 Linux 运行时的 DeepSeek Harness 移动端客户端 (Flutter; Android arm64 & x64 APK) | [ccch1mneyyy/dsh-Go](https://github.com/ccch1mneyyy/dsh-Go) | [`build-dsh-go.yml`](.github/workflows/build-dsh-go.yml) | ![DSH Go Build Status](https://github.com/helloshu/auto-builds/actions/workflows/build-dsh-go.yml/badge.svg) |
| **c001apk** | 轻量级 Flutter 第三方酷安客户端 (Android 3 架构, Windows x64, Linux x64, iOS 未签名 IPA) | [TG-Twilight/c001apk](https://github.com/TG-Twilight/c001apk) | [`build-c001apk.yml`](.github/workflows/build-c001apk.yml) | ![c001apk Build Status](https://github.com/helloshu/auto-builds/actions/workflows/build-c001apk.yml/badge.svg) |
| **Orion Store** | 原生 Kotlin / Jetpack Compose 开源 Android 应用商店客户端 | [RookieEnough/Orion-Store](https://github.com/RookieEnough/Orion-Store) | [`build-orion-store.yml`](.github/workflows/build-orion-store.yml) | ![Orion Store Build Status](https://github.com/helloshu/auto-builds/actions/workflows/build-orion-store.yml/badge.svg) |
| **APK Signer Pro** | 原生 Kotlin / Jetpack Compose Android APK 签名与包管理工具箱 | [ameermuawiya/apk-signer-pro](https://github.com/ameermuawiya/apk-signer-pro) | [`build-apk-signer-pro.yml`](.github/workflows/build-apk-signer-pro.yml) | ![APK Signer Pro Build Status](https://github.com/helloshu/auto-builds/actions/workflows/build-apk-signer-pro.yml/badge.svg) |
| **LibChecker** | 原生 Kotlin Android 应用架构与原生库查看工具 (FOSS 版) | [LibChecker/LibChecker](https://github.com/LibChecker/LibChecker) | [`build-libchecker.yml`](.github/workflows/build-libchecker.yml) | ![LibChecker Build Status](https://github.com/helloshu/auto-builds/actions/workflows/build-libchecker.yml/badge.svg) |
| **Round Sync** | 基于 Rclone 的 Android 云存储管理与同步客户端 (OSS 版, 4 架构 + universal) | [newhinton/Round-Sync](https://github.com/newhinton/Round-Sync) | [`build-round-sync.yml`](.github/workflows/build-round-sync.yml) | ![Round Sync Build Status](https://github.com/helloshu/auto-builds/actions/workflows/build-round-sync.yml/badge.svg) |
| **Shizuku** | 通过 ADB / Root 调用系统 API 的 Android 服务框架 (内置 `rish` 与原生启动器) | [RikkaApps/Shizuku](https://github.com/RikkaApps/Shizuku) | [`build-shizuku.yml`](.github/workflows/build-shizuku.yml) | ![Shizuku Build Status](https://github.com/helloshu/auto-builds/actions/workflows/build-shizuku.yml/badge.svg) |
| **ShellRS** | 安全加固版 Rust / GPUI 原生 SSH 客户端 (Linux x64 tar.gz/deb/rpm/AppImage、Windows x64 安装版/便携版、macOS arm64/x64 dmg/app.zip；剥离遥测、开始页推广与在线更新，路径重映射脱敏) | [since2006/shell-rs](https://github.com/since2006/shell-rs) | [`build-shell-rs.yml`](.github/workflows/build-shell-rs.yml) | ![ShellRS Build Status](https://github.com/helloshu/auto-builds/actions/workflows/build-shell-rs.yml/badge.svg) |
| **ShellRS Android** | 安全加固版 Kotlin / Compose + Rust SSH 客户端 (Android arm64-v8a + x86_64 签名 APK；整文件空壳剥离 AdMob/UMP 闭源 SDK、官方 SHA-256 校验 Gradle CLI、移除自更新器、16 KiB 页对齐) | [since2006/shellrs-android](https://github.com/since2006/shellrs-android) | [`build-shellrs-android.yml`](.github/workflows/build-shellrs-android.yml) | ![ShellRS Android Build Status](https://github.com/helloshu/auto-builds/actions/workflows/build-shellrs-android.yml/badge.svg) |
| **OxideTerm** | 安全加固版原生 Rust / GPUI SSH 工作区与终端客户端 (Linux x64/arm64 AppImage/deb/rpm/便携版、Windows x64/arm64 安装版/便携版、macOS arm64/x64 dmg/app/便携版；清除预编译 Agent ELF、移除 CWD 无校验回退与在线更新源) | [AnalyseDeCircuit/oxideterm](https://github.com/AnalyseDeCircuit/oxideterm) | [`build-oxideterm.yml`](.github/workflows/build-oxideterm.yml) | ![OxideTerm Build Status](https://github.com/helloshu/auto-builds/actions/workflows/build-oxideterm.yml/badge.svg) |
| **OxideTerm Mobile** | Flutter / Rust 原生移动端 SSH、Mosh、Telnet 与 SFTP 客户端 (Android 3 架构签名 APK、iOS arm64 未签名 IPA) | [AnalyseDeCircuit/OxideTerm-mobile](https://github.com/AnalyseDeCircuit/OxideTerm-mobile) | [`build-oxideterm-mobile.yml`](.github/workflows/build-oxideterm-mobile.yml) | ![OxideTerm Mobile Build Status](https://github.com/helloshu/auto-builds/actions/workflows/build-oxideterm-mobile.yml/badge.svg) |
| **MP Manager** | 双栏 Material Design Android 文件管理器与 APK 逆向/签名工具箱 (Full 完整版, 4 架构通用签名 APK) | [AbdurazaaqMohammed/MP-Manager](https://github.com/AbdurazaaqMohammed/MP-Manager) | [`build-mp-manager.yml`](.github/workflows/build-mp-manager.yml) | ![MP Manager Build Status](https://github.com/helloshu/auto-builds/actions/workflows/build-mp-manager.yml/badge.svg) |
| **HookEuicc** | 安全加固版 Android LSPosed 模块 — eSIM 特性伪装、激活码拦截与 OMAPI `AccessControlEnforcer` 绕过 (适配 libxposed API 102，官方 SHA-256 校验 Gradle CLI) | [Unicorn369/HookEuicc](https://github.com/Unicorn369/HookEuicc) | [`build-hookeuicc.yml`](.github/workflows/build-hookeuicc.yml) | ![HookEuicc Build Status](https://github.com/helloshu/auto-builds/actions/workflows/build-hookeuicc.yml/badge.svg) |
| **Oplus Multi Root** | 全源码安全加固版 Android 临时提权与 KernelSU 热加载启动器 (arm64-v8a；清空全部预编译 `.so`/`.ko`/`.aar`，从源码编译 `uhidroot_tool`、`libtimer98260.so` 与 `libadb.so`，保留内置本机无线调试，支持完成后自动清理开发者选项与无线/USB调试，剥离在线自更新源，支持全量 Java 命名空间与自定义包名/应用名重构) | [touchscale/Oplus-Multi-Root](https://github.com/touchscale/Oplus-Multi-Root) | [`build-oplus-multi-root.yml`](.github/workflows/build-oplus-multi-root.yml) | ![Oplus Multi Root Build Status](https://github.com/helloshu/auto-builds/actions/workflows/build-oplus-multi-root.yml/badge.svg) |
| **ReZygisk** | 纯 C 实现的独立 Zygisk 框架模块，适配 KernelSU 与 Magisk (4 架构模块刷机包) | [PerformanC/ReZygisk](https://github.com/PerformanC/ReZygisk) | [`build-rezygisk.yml`](.github/workflows/build-rezygisk.yml) | ![ReZygisk Build Status](https://github.com/helloshu/auto-builds/actions/workflows/build-rezygisk.yml/badge.svg) |
| **Vector** | 支持 libxposed API 102 热重载的现代 Zygisk LSPosed 框架 (4 架构 Zygisk 模块包 + 独立管理器 APK，隔离绑定 `SignInfo` 正式证书) | [JingMatrix/Vector](https://github.com/JingMatrix/Vector) | [`build-vector.yml`](.github/workflows/build-vector.yml) | ![Vector Build Status](https://github.com/helloshu/auto-builds/actions/workflows/build-vector.yml/badge.svg) |
| **KernelSU** | 全栈源码自编译 Android GKI 内核级 Root 方案 (全 KMI `kernelsu.ko` 含 `android15-6.6`、`ksuinit`、`ksud` 及隔离 v2 签名的 Manager APK 端到端绑定自有证书、支持指定上游 Commit SHA 编译及可选深度命名空间/JNI/原生库/Manifest 去特征化重构) | [tiann/KernelSU](https://github.com/tiann/KernelSU) | [`build-kernelsu.yml`](.github/workflows/build-kernelsu.yml) | ![KernelSU Build Status](https://github.com/helloshu/auto-builds/actions/workflows/build-kernelsu.yml/badge.svg) |

---

## 💡 使用说明

- **错峰定时触发**：工作流每天错峰检测上游版本，避免 GitHub Actions 整点拥堵。
- **手动触发**：可以在 GitHub Actions 页面选择具体的工作流手动点击 **Run workflow** 触发构建（可传入 `force` 重新编译、指定 `tag`，或在 `build-kernelsu.yml` 中传入 40 位 `upstream_commit` 直接编译指定提交）。
- **可选深度包名、代码命名空间与原生库去特征化重构**：`build-kernelsu.yml` 与 `build-oplus-multi-root.yml` 支持可选仓库 Secret `CUSTOM_KSU_PACKAGE` / `CUSTOM_KSU_NAME` 及 `CUSTOM_OPLUS_ROOT_PACKAGE` / `CUSTOM_OPLUS_ROOT_NAME`（未配置时自动回退至上游默认配置），在 `kernelsu.ko`、`ksud`、KernelSU 管理器 APK 与 Oplus Multi Root 间端到端同步自定义 `applicationId`、Kotlin/Java/AIDL/JNI 代码命名空间、确定性原生 `.so` 文件名、精简 `AndroidManifest.xml` 组件/Intent 过滤器及桌面名称，且不在公开工作流或 Release 页面暴露私有标识。
- **免漂移安全加固与补丁门禁**：安全加固工作流采用免上下文漂移的构建前常量/空壳净化引擎（`.github/scripts/harden-ssh-clients.py` 与 `.github/scripts/harden-android-root-stack.py`，配合预编译二进制清零及构建后二进制/DEX 字节流扫描门禁）或 `patches/<应用>/*.patch` 严格 `git apply --check` 校验，且绝不改动上游锁文件（严格 `--locked` / `npm ci`）。
- **干净源码归档**：每个 Release 都包含由固定上游提交通过 `git archive` 生成的 `[应用]-[版本]-source.tar.gz`，不会混入构建结果或构建时修改的文件。
- **发布完整性**：创建 Release 前会核对精确产物清单、生成 `SHA256SUMS`，并发布 GitHub 构建来源证明。
- **最小权限**：构建 Job 只有只读权限，外部 Checkout 不持久化凭据，只有最终发布 Job 获得写入与证明权限。
- **GitHub 基础设施偶发故障自动重跑**：[`rerun-runner-shortage.yml`](.github/workflows/rerun-runner-shortage.yml) 会在任务因 GitHub 托管 Runner 容量不足（0 步未分配即被取消：`not acquired by Runner of type hosted`）、构建来源证明服务偶发 5xx 故障（如 Sigstore 透明日志 `Attest release artifacts` 500 错误）、GitHub ArtifactService 传输超时 / 429 / 5xx 故障，或 `Create GitHub Release` 上传阶段 GitHub 5xx / Unicorn 瞬态故障时自动触发失败任务重跑（最多重试 2 次），直接复用已成功的构建产物。

---

## 📄 版权与声明

- 本仓库构建产物由 GitHub Actions 自动编译生成，仅供测试与个人参考。
- 所有上游项目的代码版权、商标及授权协议均归各自的原作者所有。
