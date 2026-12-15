# NekoBox (macOS + Windows + OpenWrt + Android Unified)

[![Build & Release NekoBox (macOS + Windows + OpenWrt + Android)](https://github.com/whypuss/nekobox/actions/workflows/build-whynet.yml/badge.svg)](https://github.com/whypuss/nekobox/actions/workflows/build-whynet.yml)
[![Release](https://img.shields.io/github/v/release/whypuss/nekobox)](https://github.com/whypuss/nekobox/releases)
[![License: GPL-3.0](https://img.shields.io/badge/license-GPL--3.0-orange.svg)](LICENSE)

統一倉庫管理的全平台代理客戶端，同時提供 **macOS（Universal / arm64 / x64）**、**Windows（amd64 / x86 / arm64）**、**OpenWrt 路由器（x86_64 / aarch64 / armv7 `.ipk` + `.tar.gz`）** 與 **Android APK**，全平台同步內建自研 **WhyNet v3.4.0（WhyBBRv3 + WhyTLS-Vision 0-RTT 直通 + BLAKE2b-256 掩碼 + ModeBond）**、**Cloudflare WARP MASQUE**、**Snell (v4–v6)**、**NaiveProxy (H2/H3 原生免插件)** 與 **AnyReality**。

## 下載安裝

前往 [GitHub Releases](https://github.com/whypuss/nekobox/releases) 一次取得全平台最新安裝包：

| 平台 | 安裝包 | 說明 |
|---|---|---|
| **macOS 通用版 (M1–M4 + Intel)** | `Nekobox-Mac-*-universal.dmg` | 推薦，macOS 12+ 原生 AppKit + WebKit 三內核客戶端 |
| **macOS Apple Silicon / Intel** | `Nekobox-Mac-*-arm64.dmg` / `*-x64.dmg` | 單架構獨立版本 |
| **Windows (64 / 32 / ARM64)** | `NekoBox-Windows-*-amd64.exe` / `*-x86.exe` / `*-arm64.exe` | 綠色單檔執行程式（內建系統托盤與 Web UI） |
| **OpenWrt (LuCI + init.d)** | `nekobox_*_x86_64.ipk` / `aarch64_generic.ipk` / `arm_cortex-a7.ipk` | 另附免 opkg `.tar.gz` 壓縮包 |
| **Android (多數現代手機)** | `NekoBox-*-arm64-v8a.apk` | 包名 `moe.nb4a.whynet`，支援直接覆蓋升級保留所有節點 |
| **Android 其他架構** | `NekoBox-*-armeabi-v7a.apk` / `x86.apk` / `x86_64.apk` | 32-bit ARM / 模擬器版本 |

### macOS 一鍵免隔離安裝（無 Gatekeeper 風險彈窗）

```bash
curl -fsSL https://raw.githubusercontent.com/whypuss/nekobox/main/mac/scripts/install.sh | bash
```

若已手動把 DMG 拖進「應用程式」：

```bash
xattr -cr /Applications/Nekobox-Mac.app && open -a /Applications/Nekobox-Mac.app
```

## 全平台支援的核心與協議

### macOS / Windows / OpenWrt 端 (`mac/` + `openwrt/`)
- **三內核融合**：sing-box `v1.14.4` + Xray-core + Mihomo (Clash.Meta)
- **WhyNet v3.4.0 (`WhyBBRv3` + `WhyTLS-Vision` + `ModeBond`)**：
  - 預設啟用專屬 **WhyBBRv3**（16-RTT 平滑巡航 `{1.15, 0.90, 1.0×14}`、1.50×BDP 淺佇列防溢流、`0.5×BDP` 無斷崖 ProbeRTT、5G 無線微丟包免疫、`1320B` 安全 MSS）；
  - **WhyTLS-Vision**：0-RTT 預熱連線池，前 6 塊動態填充防 TLS-in-TLS，隨後切換 100% 無幀頭 Raw Direct Splice；
  - **WhyUDP**：單次 BLAKE2b-256 掩碼（100% 靜默防探測）+ 原生 QUIC 多流 + RFC 9221 Datagrams；
  - 完整支援 `whynet://`、`hybrid | bond | udp | tls | race` 與 Clash YAML。
- **Snell (v1–v6)**、**NaiveProxy (H2 / H3)**、**MASQUE / AnyTLS / VLESS-REALITY / Hysteria 2 / TUIC v5 / WireGuard / AmneziaWG / Mieru**

### Android 端 (`app/` + `libcore/`)
- **基於 MatsuriDayo/NekoBoxForAndroid 深度擴展**：
  - **WhyNet v3.4.0**：與桌面/路由器端 100% 同步 WhyBBRv3 + WhyTLS-Vision + BLAKE2b-256 掩碼 + ModeBond
  - **Cloudflare WARP MASQUE (`type: masque`)**：原生 HTTP/3 `cf-connect-ip` + gVisor L3 雙棧，相容 `MASQUE-To-Clash-H3` YAML 一鍵匯入
  - **Snell (v4 / v5 / v6)**：原生內建 `sing-snell` 引擎
  - **NaiveProxy (原生免插件)**：直接內建於 `libcore`，免安裝外部插件 APK
  - **AnyReality / VLESS-REALITY / VMess / Trojan / Hysteria 1/2 / TUIC / Shadowsocks / WireGuard / ShadowTLS / SSH**

## 倉庫結構

```text
.
├── app/                   # Android App (Kotlin / Java / Material UI)
├── libcore/               # Android Go 核心 (sing-box + WhyNet v3.4.0 / MASQUE / Snell / Naive)
├── mac/                   # macOS / Windows / OpenWrt 共用 Go 三內核 + AppKit/WebKit UI
├── openwrt/               # OpenWrt init.d、LuCI 介面與 .ipk 打包腳本
└── .github/workflows/     # 四平台統一編譯與 GitHub Release 自動發佈流水線
```
