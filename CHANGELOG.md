# Changelog

All notable changes to OhmShield（前身 OhmGateShield）. 版本規則：MVP = 1.0.0；小修改升最後碼、局部功能升中間碼、大改版升第一碼。

## V1.8.1 — 2026-12-22（觀察的項目可以「決定保留」）
- `pc/secguard.py` 1.5.1：`python secguard.py keep tasks "\\某排程" "備註"`。觀察一陣子決定要留的排程／開機啟動項，標成已決定保留：不再列在待辦，但每次巡檢照樣比對它執行的指令、數位簽章、權限層級，有變化就提醒。比「記入基準」安全——基準只記名稱，內容被換掉不會發現。它正常更新後，再執行一次 keep 就接受新的樣子。
- 高權限排程檢查改以「排程」為單位計數（同一個排程的多個檔案算一筆），已停用的另外標出，不混在一起。
- 總狀態 1.5.1：已決定保留且沒有變化的項目不列待辦。
- `selftest_triage.py` 增為 32 例。

## V1.8.0 — 2026-12-22（觀察名單、管理員輔助加固）

### 電腦線 `pc/secguard.py` 1.5.0
- **觀察名單**：還不確定要不要留的排程／開機啟動項，先列入觀察——`python secguard.py watch tasks "\\某排程" "備註"`。之後不扣分、不重複通知，只列一行「觀察中」；它執行的指令、數位簽章、權限層級有變化才提醒。`unwatch` 取消。
- **管理員輔助改裝到受保護的位置**（`install_admin_ADMIN.ps1` v2）：舊版讓 SYSTEM 排程直接執行工作資料夾裡的腳本，任何程式改那支腳本就拿到系統最高權限。新版把腳本與結果放進 `%ProgramData%\OhmSecGuard`（只有 Administrators／SYSTEM 能寫），排程改為每天一次。重新以系統管理員執行安裝腳本即可；引擎會提醒還在舊位置的安裝，並自我檢查受保護位置的腳本是否與原始檔相同、是否太久沒回報。
- **高權限排程檢查**：管理員輔助會列出「以 SYSTEM 或最高權限執行、但檔案放在一般程式改得到的位置」的排程（提權路徑），列為建議。
- 修正：1.4.0 的排程標記流程在使用自訂白名單（`own_hints`）時會出錯。離線測試 `selftest_triage.py` 增為 26 例，現在會用假資料跑完整個判斷流程。

### 總狀態
- 待辦列出觀察中的項目與高權限排程建議；對外服務有高風險（非嚴重）漏洞時也會講明是哪些套件、在哪個專案。

## V1.7.0 — 2026-12-22（對外服務自動盤點：手寫清單會過期）
起因：「哪些服務算對外」原本靠手寫的 `exposed_services`。兩個月內門牌又多代理了幾個服務，沒人回來登記，它們的漏洞一直被算成「不對外」，分數好看但不是真的。

### `core/exposure.py` 1.2.0
- 設定 `gateway_files`（你的反向代理／門牌伺服器的程式或設定檔）後，引擎會：
  - 從裡面找出**實際轉出去的本機埠**（`127.0.0.1:埠`、`localhost:埠`、`XXX_PORT = 埠` 常數）。註解、轉址表（`"路徑": "http://127.0.0.1:…"`）、`return 302`／`redirect` 不算，因為外面的人連不到。
  - 找出門牌**會啟動或載入的 Python 程式**（支援 `*` 萬用字元路徑），一併當成對外進入點。
  - 對照現在是哪支程式在聽那個埠：用 ctypes 讀行程的執行檔、命令列、工作目錄（不開 PowerShell），相對路徑的進入點會補成完整路徑；`python -m uvicorn main:app` 這種也認得。
  - 同一個直譯器的 Python 服務 → 自動當成對外服務追它用到的套件；跑在別的直譯器 → 整個環境算對外；Node 服務（含裝在專案 `node_modules` 裡的執行檔，例如 wrangler 的 workerd）→ 那個專案的 `package-lock.json` 算對外。
  - 現在沒在跑的（要用才啟動的服務）沿用 45 天內上次看到的樣子；被「守門程式」先佔著的埠會標示待命中。
  - 有程式在聽但認不出是什麼 → 待辦提醒並扣 5 分；綁在所有網路介面（0.0.0.0）的對外服務列為提醒（區網可直接連）。
- `python core/exposure.py discover`：只印盤點結果。
- 第一次發現的未登記服務會記一筆到自動處理紀錄。

### `core/vuln_watch.py` 1.6.0
- 盤點到的環境與 Node 專案納入對外判定。Node 專案只算**執行期會用到的套件**（沒有 dev 標記的，加上實際在跑的那支程式往下的相依），打包與測試工具不算。
- 報告多了 `exposure`（盤點結果）；自動修補成功的套件也會提示要重啟哪些服務。

### 總狀態 1.4.0、介面
- 待辦會講出漏洞在**哪個服務／哪個專案**（例如「Node 專案 my-shop」）。
- 漏洞分頁新增「對外服務盤點」：每個埠是已登記／自動納入／待命中／沒在跑／認不出來。

### 驗證
- `python core/selftest.py` 48/48（新增 9 例：門牌檔解析、行程判斷、Node 執行期套件）。
- 實機：手寫清單之外，自動找到 1 個 Python 服務、1 個 Node 專案與門牌載入的 10 支程式；先前沒被算到的 Node 專案漏洞納入計分，分數如實下降，修補後回升。

## V1.6.0 — 2026-12-22（自癒版：修好的不准悄悄壞回去）
起因：10/22 修到 95 分綠燈，10/24 有人在同一個 Python 裝了 `fastembed`，它宣告只支援 `pillow<13`，pip 就把 Pillow 13.0.0 悄悄降回 12.3.0，兩個嚴重漏洞又回來。引擎因為「跨大版本不自動升」每天只列「需人工評估」，燈號黃了 49 天、12/12 再因一筆 Defender 事件轉紅 10 天，都沒人發現。這一版讓資安中心自己把這類事處理掉，並把做過的事講出來。

### 漏洞線 `core/vuln_watch.py` 1.5.0
- **已驗證底線**（`data/verified_floors.json`）：自動修補成功、或你用 `vuln_watch.py floor <套件> <版本>` 標記「這版我驗證過」的版本，成為底線，只升不降。
- **被降版自動修回**：之後被別的安裝降到底線以下，下一次 `--patch` 直接修回底線（即使跨大版本，因為那一版本來就在這台機器上跑過）。
  - 動手前先查「誰降的」：看安裝時間前後 3 分鐘一起裝進來的套件，以及它們對這個套件的版本要求（`vuln_watch.py why <套件>`）。
  - 修回後一定會有套件「宣告」不支援這一版（就是當初把它降下去的那種宣告）。只跟這個套件有關的宣告，會實際載入那些套件測過；動手前就載不起來的不算在這次頭上；修回後才壞的 → 整個退回並通知。
  - 修不回去會走 `notify_command` 通知一次。
- **優先序**：每筆漏洞加上 CISA KEV（用 CVE 編號精準比對整份目錄）、FIRST EPSS（未來 30 天被實際利用的機率）→ `prio`：`now` 現在修／`soon` 盡快／`later` 排後面。門檻 EPSS ≥ 0.088 且嚴重度高（可用 `epss_threshold` 調），出自 Vulnerability Management Chaining（arXiv 2506.01220）。
- **KEV 不亂報**：產品名對上之後，再查 NVD 的受影響版本範圍，判定 `fixed` 已含修補／`affected` 還沒更新／`unknown` 無法判定。Windows 版本帶上修補層級（UBR）只跟同一個分支比。每輪最多問 NVD 6 次，結果進快取。
- 新指令：`floor`、`why`、`ack-restart`（受影響的服務已重啟，收掉「重啟後生效」提醒）。

### 電腦線 `pc/secguard.py` 1.4.0
- **Defender 偵測事件自動分診**：同一次偵測的 1116（偵測到）／1117（已處理）／1118、1119（處理失敗）合成一筆；把事件裡的 `-EncodedCommand` 解碼成看得懂的指令，判定三種結果：
  - `own_fp`：AI 助手工具（Windows-MCP 的固定開頭）下的指令、沒有下載／執行外部內容／改防毒設定／設開機啟動、用到的路徑都在 `own_roots`、而且 Defender 已擋下 → 只記錄，不警報。
  - `blocked`：可疑但已處理完 → 72 小時內警報，之後降為注意，等你確認。
  - `active`：沒有處理成功的紀錄 → 警報。
  - 冒用開頭但會下載執行、或碰到自家以外的路徑，一律不算誤判。沒設 `own_roots` 就不會自動判成誤判。
- **排程／開機啟動逐筆自動記入基準**：白名單自家、Microsoft 簽章、Windows 內建元件（COM 處理常式）、大廠簽章且裝在系統資料夾（Google、NVIDIA、Intel、AMD、Realtek、Mozilla、Apple）的新項目自動記入基準，只留真的要人看的；沒有可疑項目時，已移除的也一併從基準拿掉。捷徑（.lnk）會解析到真正的目標程式。
- **陰影複製看是誰建的**：不再只數個數，改對照 VSS 事件 8231（帶呼叫的程式）與系統還原點 8194。Windows 自己建的 → 不用處理；腳本／命令列工具建的 → 警報；查不到是誰且 ≥4 個 → 注意。
- **AI 代理被當後門**（2026-12 Microsoft 揭露的 ClickFix 新手法）：排程名 `PDFViewerMaintenance`、`run-ai.ps1`、`OPENCODE_CONFIG`，以及非白名單的 OpenCode 或「全部自動同意」模式的 AI 代理被排成自動執行 → 警報。
- 收集器 `collect.ps1`：Defender 偵測事件帶結構化欄位（威脅名稱、完整路徑、處理動作、錯誤碼、偵測 ID）、排程帶執行身分與權限層級、新增 `vss_events`。
- 新增離線測試 `pc/selftest_triage.py`（19 例，任何作業系統都能跑）。

### 總狀態 `core/shield_status.py` 1.3.0、API 1.2.0、介面
- **燈號持續多久＋分數走勢**（`data/score_history.jsonl`，分數或燈號變了、或隔一天才寫一筆）：介面總覽顯示「綠燈已持續 N 天／已 N 天不是綠燈（從哪天起）」與走勢線。
- **自動處理紀錄**（`data/actions.jsonl`，`GET /api/shield/actions`）：修補與修回、Defender 事件的判定、燈號變化，都記一筆並顯示在總覽，不用問也知道它做過什麼。
- **久未轉綠提醒**：連續 3 天以上不是綠燈、且有警報級待辦，走 `notify_command` 提醒一次，之後每 7 天一次。
- 待辦更具體：「跟基準線不一樣」會帶上第一筆實際內容；被降版、已修回、KEV 還沒更新／無法判定都有對應文字。電腦完整巡檢超過 35 天沒跑會扣分並提醒。
- 漏洞表多一欄「優先」（含被利用機率）；KEV 清單標示已含修補／還沒更新／無法自動判定；自動修補區顯示已修回的原因與已驗證底線；電腦發現標示「自動判定」並顯示建議。
- AI 風險顧問 1.1.0：狀態變了會標示「舊狀況的建議」；已含修補的 KEV、已自動修回的套件不再送去當待辦；沒有事要做時可以回答「目前不用做什麼」。

### 驗證
- `python core/selftest.py` 39/39；`python pc/selftest_triage.py` 19/19。
- 實機：Pillow 12.3.0 → 13.0.0 自動修回並指出元兇；功能驗收腳本修回前後結果一致；總分 52 紅燈 → 95 綠燈（門牌 100／漏洞 100／電腦 91）。

## V1.5.0 — 2026-11-04
- 內部版本（雲端帳號與 API 金鑰盜用的檢查清單與腳本），內容綁定特定環境，未隨開源釋出。

## 1.4.0 — 2026-10-29
- **AI 風險顧問**（`core/ai_advisor.py`，API 版本 1.1.0）：把漏洞編號和分數轉成「先做哪幾件事、為什麼、怎麼做」的白話建議，顯示在總覽卡下方。
  - 事實層與說人話層分離：漏洞比對、分數、自動修補仍全是規則程式；AI 只排序和解釋，**從不執行任何動作**。
  - 去識別化再上送：只送元件名稱、版本、公開的 CVE／KEV 資料、分數與計數；檔案路徑、使用者名稱、IP、訪客紀錄一律不送（`scrub()`）。
  - 輸出驗證：JSON 格式、元件必須是輸入裡真的有的、CVE 編號不可憑空出現、危險指令字樣丟掉；整份不合格就退回規則版。
  - 降級：沒金鑰、額度用完、網路或 API 錯誤、回覆壞掉，全部自動退回規則版（介面標示「規則版」），不中斷。
  - 省額度：相同輸入 6 小時內回快取；每日呼叫上限 400；手動重新解讀至少間隔 60 秒。
  - 仍只用 Python 標準函式庫（urllib），維持零依賴。金鑰不進專案：環境變數 `ANTHROPIC_API_KEY` 或 `config.json` 的 `ai.key_file`。
  - 新端點：`GET /api/shield/ai`（上次建議）、`POST /api/shield/ai {"refresh":bool}`（產生）。
  - selftest 25/25（新增 8 例：去識別化、驗證擋憑空 CVE／未知元件／危險指令、規則版、JSON 圍欄）。
  - 實測：provider=anthropic、claude-haiku-5-5；無金鑰／錯誤金鑰（HTTP 401）／上限 0 三種降級皆回規則版。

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
