# Changelog

All notable changes to OhmShield（前身 OhmGateShield）. 版本規則：MVP = 1.0.0；小修改升最後碼、局部功能升中間碼、大改版升第一碼。

## 1.3.0 — 2026-10-27
- SecGuard 1.3.0（`pc/`）：
  - **根憑證逐張分級**：改看登錄檔實體存放位置（`SystemCertificates\{Root,AuthRoot}\Certificates`、Policies、Enterprise）＋用途（EKU 能否簽 HTTPS）＋ CAPI2 事件 4097（自動加入）／4108（自動移除）。只在微軟 AuthRoot 的變化 → info、自動接受（先備份基準）、不通知；不在微軟清單且可簽網站 → alert。修正：`Cert:\CurrentUser\Root` 是合併視圖，舊版把 Windows 自動根憑證更新誤報成中間人憑證。
  - **排程／開機啟動看數位簽章**：collector 新增 `sig`（Authenticode 狀態與簽署者）；白名單或 Microsoft 簽章 → info，別家簽章／無簽章／可疑指令 → warn。
  - **少見自啟動點**（新類別 `persist`）：Winlogon Shell/Userinit、BootExecute、Policies\Explorer\Run、RunOnceEx、啟動資料夾轉向、WMI 事件訂閱。
  - **系統強化建議**（新類別 `harden`，不計分、不自動改）：HVCI、易受攻擊驅動封鎖清單、LSA 保護、防竄改、SMBv1。
  - **讀空防呆**：根憑證／排程／自啟動數量掉到基準一半以下 → 判收集失敗，不比對、不寫基準；一次移除 >5 張根憑證不自動接受。
  - selftest 新增 3 例（使用者憑證庫 MITM 根憑證、Windows 自動更新、讀空），共 18 例全過。

## 1.2.1 — 2026-10-22
- SecGuard 1.2.2：資安只管我們自己的保護。防火牆（別家軟體負責）的開關與設定變化不再檢查、不列出、不計分（`SKIP_CATS`）。報告項目保留 `noscore` 欄位，`counts.noscore` 記不計分項數，供日後其他參考項使用。
- shield_status 1.2.1：不計分項不進待辦清單。

## 1.2.0 — 2026-10-22
- 併入 OhmSecGuard 1.2.1 成為 `pc/` 模組：一個倉庫涵蓋網頁門牌、漏洞情報、電腦三條線。
- `config.example.json` 的 `secguard_report` 預設指向 `pc/secguard_data/report.json`，裝好即自動合分。
- 原 OhmSecGuard 倉庫改為指向本倉庫的封存說明。

## [OhmShield 1.1.0] — 2026-10-22 · 精準判定「對外」＋真的修掉

### Added
- `core/exposure.py`: works out which packages your **public services actually use** — static import closure from each service entry script (incl. lazy imports and local modules) + compiled modules loaded by the live process (read with ctypes, no PowerShell) + the full dependency tree from package metadata. Configure `exposed_services` (entry + port) and `exposed_envs` (venvs that serve the public as a whole).
- `vuln_watch.py` 1.4: findings are `exposed` only when a public service really uses the package (`used_by` lists which); everything else is reported as local. Package inventory via `importlib.metadata`, so uv-created venvs without pip are no longer counted as 0 packages.
- `shield_status.py` 1.1: local (non-public) findings shown as an info to-do instead of being ignored.

### Fixed
- Locks held by a process that was killed are released immediately (PID liveness check), instead of blocking runs until the stale timeout.
- `patch --dry` with nothing to patch now clears the old "needs review" list.

### Real-world result
- Public services turned out to use 37 packages (not the whole 4,000+ package interpreter). Fixed for real: Pillow 9.5 → **13.0.0** (system Python and the phone-camera hub venv — the services resize/verify uploaded images, so this mattered), aiohttp 3.13.5 → **3.14.4** + yarl 1.25.1 (TTS service). Verified with functional tests (resize/JPEG/verify/formats/rembg/TTS synthesis) and service restarts. Score 65 🟡 → **95 🟢**.

## [OhmShield 1.0.0] — 2026-10-22 · 升級成完整資安中心

### Added
- **One score, three lines**: `core/shield_status.py` merges 網頁門牌 / 漏洞情報 / 電腦 (OhmSecGuard report, optional) into a total score, traffic light (green / yellow / red) and a prioritised to-do list → `shield_status.json`.
- **One API**: `core/shield_api.py` — the only implementation of `/api/shield/*` (ui, status, visits[?tail=N], notes, blocklist, vuln, secguard, jobs, block, unblock, scan, patch). Every entry point forwards to it, so behaviour and data are always identical.
- **One UI page**: `ui/shield.html` — adds the total-score banner, to-do list, scan / patch buttons with job polling, and the 電腦 tab; all data through the API (token header supported).
- **Desktop app** `app/ohmshield_app.py` → `OhmShield.exe`: pywebview window + tray shield coloured by status, token-protected 127.0.0.1 server with Origin check, single instance, close-to-tray, works without any web server. `app/build.ps1` builds it in an isolated venv.
- **File locks** (`core/shield_common.py`): engines, block / unblock and patch never run over each other, whichever entry point triggered them; stale locks auto-expire.
- `ip_intel.py` 1.1.0: `block` / `unblock` CLI, `owner_label`, blocklist merge-on-write under lock (manual blocks made during a run are kept).
- `vuln_watch.py` 1.3.0: run-level lock, `vuln_cache`, `vuln_backup_dir`, `scan_skip_regex`; status refresh after every run.

### Changed
- Repository renamed OhmGateShield → **OhmShield**（GitHub 會自動轉址）. Engines moved to `core/`; `dashboard.html` replaced by `ui/shield.html`.

## [OhmGateShield 1.0.0] — 2026-10-22 · 首次開源 First public release

### IP Intel `ip_intel.py` v1.0.3
- Added: identifies **every** visitor IP from PTR + RDAP + behaviour and writes a human-readable note with evidence (`ip_notes.json`).
  每個 IP 自動判定身分：自家 self／站長 owner（推定）／平台連結預覽 platform／搜尋引擎 searchbot／一般訪客 human／雲端主機 hosting／惡意 malicious。
- Added: **auto-block** vulnerability scanners (`.env`, `wp-login`, `phpmyadmin`, `.git`, `.php`, path traversal, zgrab/masscan/nuclei UA…) into `blocked_ips.json` (`reason=auto:intel`). Self / owner / platform / search bots are never auto-blocked.
- Added: Google / Bing / Apple crawler verification by official PTR domain — impostors are flagged (and blocked if they probe attack paths).
- Added: known-org labels — LINE / Facebook / Microsoft link-safety scanners, Palo Alto Cortex Xpanse / Censys / Shodan research scanners, AWS / Google Cloud / Akamai / Cloudflare.
- Added: Taiwan ISP recognition（中華電信、台灣大哥大、遠傳、亞太、凱擘、台灣固網、台灣智慧光網…）and LINE / FB in-app browser detection.
- Added: input as JSON Lines or nginx/Apache **combined** log; network cache per RDAP range; `recheck`, `recheck-empty`, `--max`, `--dry`.
- Fixed (pre-release): LINE in-app browser (`Line/` UA) was mistaken for a bot; `/admin` was mistaken for a scan path.
- Fixed (pre-release): RDAP person contacts are never stored (privacy) — RIPE `*-MAINT` maintainers and abuse-group names are used as the org name instead.

### Vuln Watch `vuln_watch.py` v1.2.1
- Added: inventory of pip packages (exposed interpreter + other interpreters + `.venv` under `scan_root`), npm `package-lock.json`, binaries (Node.js, cloudflared, Git, Python, Chrome, OS) and **server software that should not be there** (PHP / Apache / Nginx / XAMPP).
- Added: OSV.dev batch lookup (PyPI / npm / Go) with severity, CVE aliases and fixed versions; CISA KEV entries added in the last 30 days that match your products.
- Added: **safe auto-patch** of the exposed interpreter — one package at a time with `--no-deps`, same major version only (0.x: same minor), pip-freeze backup first, import test + `pip check` diff per package, per-package rollback, and a final safety net that restores anything else that changed. Core / cross-major packages are listed as "needs review".
- Fixed (pre-release): a plain `pip install` cascaded dependency upgrades (Pillow 9→13, starlette 0.37→1.0 broke fastapi). Rewritten to the `--no-deps` one-at-a-time flow above; the incident environment was restored exactly from the freeze backup.
- Added: optional `notify_command` hook — only for new CRITICAL findings in the exposed interpreter that auto-patch could **not** fix, or new KEV entries (with `--patch`, findings are compared against the pre-patch report).
- First real run: 4,179 packages / 20 environments; exposed-interpreter findings 212 → 112 after patching 19 packages, 0 new conflicts; 6 auto-rolled back (would break other packages), 11 cross-major listed for review.

### Dashboard `dashboard.html`
- Added: 網頁門牌 — KPIs, human-visit trend, risk ranking with identity notes, live feed split into human / bot / self / system, blocklist with manual block, IP detail drawer with evidence.
- Added: 漏洞情報 — inventory KPIs, findings table (exposed first), auto-patch results, KEV list.
- Added: version history tab; light / dark theme; responsive layout.

### Origin 起源
Built after a Taiwanese security advisory (HITCON, 2026-10-22) about PHP2Shell (CVE-2026-109618/109619, CVSS 9.2).
The real question for a one-person studio was not "do I know about this CVE" but "does anything I actually run have it — and who is knocking on my door right now?"
