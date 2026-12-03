# SporeGuard（繁體中文說明）

**零第三方套件的 Linux 主機異常日誌與開啟埠巡檢工具（輕量 Host IDS 巡檢腳本 · 日誌基線相似度比對 · 對外監聽埠白名單守門）**

[English](./README.md) | [繁體中文](./README.zh-TW.md) | [AI / Agent 索引 (`llms.txt`)](./llms.txt) | [SporeFlow（向量引擎）](https://github.com/exefncs2/sporeflow) | [SporeVault（儲存庫）](https://github.com/exefncs2/sporevault) | [SporeDesk（P2P 遠端中樞）](https://github.com/exefncs2/sporedesk)

---

## 一、這是什麼？為什麼用純 Python 單檔實作？（設計定位）

**SporeGuard** 是一支專門巡檢 Linux 本機系統日誌（`systemd-journald`）與網路開啟埠（`ss`）的輕量資安監控腳本，採 **「純監控與報警（Monitor-Only）、不主動攔截或修改系統」** 的安全邊界設計。

在整個工具組中，底層高速比對與儲存（`SporeFlow`、`SporeVault`）皆以 Rust 撰寫，而 **SporeGuard 刻意採用「零第三方套件（0 `pip` packages）的 Python 3 標準函式庫單檔」**，原因有三：
1. **明確區分資料面（Data Plane）與控制面（Control Plane）**：每小時定時喚醒一次（`systemd --user` oneshot timer），負責擷取 `journalctl` 增量日誌與 `ss -tulnH` 監聽埠清單，再將向量相似度比對交給本機 Rust 服務處理，無須為定時腳本增加編譯複雜度。
2. **資安規則透明可稽核（Instant Auditability）**：不到 500 行的單一純文字腳本，資安與維運人員打開即可直接檢視所有高風險正規表示式（`HIGH_RISK_PATTERNS`）、白名單設定與去雜訊規則，修改立即生效。
3. **零外部供應鏈風險**：不依賴任何 PyPI 第三方套件，免建虛擬環境，直接以 Linux 系統內建 `/usr/bin/python3` 執行。

---

## 二、實際偵測機制與適用系統限制

### 1. 四層巡檢與防誤報機制

| 機制名稱 | 實際實作內容 |
| :--- | :--- |
| **正常日誌基線學習（`--learn`）** | 讀取過去 24 小時系統日誌，自動將變動的時間戳、`[PID]`、記憶體位址（`0x...`）與長數字正規化，排除已知高危關鍵字後存入 SporeVault 的 `security-baseline` 群組。 |
| **增量游標與陌生異常偵測（`--scan`）** | 透過 `journalctl --cursor-file` 按寫入順序增量讀取 `err..emerg` 錯誤紀錄（避免時區偏移漏報或重報），送交 SporeFlow 比對基線餘弦相似度；低於 `0.55` 即判定為未見過的異常事件。 |
| **高風險事件強制告警** | 針對身分驗證失敗（`authentication failure` / `failed password`）、SELinux 權限拒絕（`avc: denied`）、程序記憶體區段錯誤（`segfault` / OOM），不論是否曾出現過皆強制觸發告警。 |
| **非本機對外監聽埠檢查** | 解析 `ss -tulnH`，除 `127.0.0.0/8`、`::1` 本機迴路與 `~/.config/spore-guard/allowlist.toml` 明確允許之埠號外（缺失設定檔時採 Fail-Closed 最小預設值），發現任何對外開啟埠立即告警。 |
| **防洗版節流保護** | 同一事件 SHA-256 指紋於 2 小時冷卻期內不重複推播，且單次巡檢最多寫入 5 筆告警，防止異常風暴灌爆儲存庫。 |

### 2. 作業系統相依性與容器化說明

- **支援環境**：配備 `systemd`（`journalctl`）與 `iproute2`（`ss`）的主流 Linux 發行版（Fedora / Bazzite / Ubuntu / Debian / Arch 等）。
- **不支援環境**：Windows 與 macOS（因底層系統日誌架構並非 `systemd-journald`，即使包入 Docker Desktop 亦無法讀取宿主機原生事件紀錄）。
- **Linux 容器化巡檢支援**：本專案提供 [Dockerfile](./Dockerfile)，在 Linux 伺服器上可透過唯讀掛載 `/var/log/journal:/var/log/journal:ro` 與 `--network host` 免安裝直接巡檢宿主機。

---

## 三、正式安裝與使用方式

### 方式 A：Linux 本機原生安裝與定時排程（推薦，支援桌面通知）

```bash
# 1. 安裝單檔腳本至使用者執行目錄（需先啟動本機 SporeFlow 與 SporeVault）
install -m 755 spore-guard.py ~/.local/bin/spore-guard.py

# 2. 建立 24 小時正常系統日誌基線
~/.local/bin/spore-guard.py --learn

# 3. 執行單次手動巡檢，或發送測試通知驗證告警通道
~/.local/bin/spore-guard.py --scan
~/.local/bin/spore-guard.py --test-alert

# 4. 啟用 systemd --user 定時器（每 60 分鐘自動背景巡檢一次）
~/.local/bin/spore-guard.py --set-interval 60
```

### 方式 B：於 Linux 主機透過 Docker / Podman 唯讀容器執行單次巡檢

```bash
docker build -t sporeguard:local .
docker run --rm --network host \
  -v /var/log/journal:/var/log/journal:ro \
  -e SPOREVAULT_BASE_URL="http://127.0.0.1:8081" \
  sporeguard:local --scan
```

授權條款：MIT License（`SPDX-License-Identifier: MIT`）。

---
**All Rights Reserved** — 個人自用與展示專案（未授權商業使用、修改或再散佈，不接受外部 PR 或維護請求）。
