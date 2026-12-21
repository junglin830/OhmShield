# OhmShield 🛡️ 歐姆資安中心

**一個分數、三條線、兩個入口。** 給自架網站和一人公司用的資安中心：

- 🌐 **網頁門牌**：連進你網站的每個 IP 是誰，自動查清楚並寫備註；惡意掃描自動封鎖。
- 🧬 **漏洞情報**：你實際在跑的軟體有沒有中已知漏洞，每天自動比對，安全範圍內自動修補。
- 💻 **電腦**：內建 `pc/` 模組（原 OhmSecGuard，已併入）——只看不改的 Windows 巡檢：Proxy 被改／斷網、Defender 排除清單、隱藏排程、根憑證、hosts 劫持、CMD 閃窗元兇。每月全掃＋事件觸發快檢，結果自動合進總分。

三條線合成**總分＋紅黃綠燈＋待處理清單**。入口有兩個，用的是同一套引擎、同一份資料、同一個介面頁：

| 入口 | 適合 |
|---|---|
| **桌面視窗程式** `OhmShield.exe` | 右下角盾牌常駐顯示紅黃綠燈；不依賴網站伺服器，離線也能用 |
| **網頁／你的後台**（例如 Flask） | 手機遠端看；也可以接到聊天機器人查狀態 |

引擎零依賴（只用 Python 標準函式庫）· Windows／Linux · MIT

> 前身是 OhmGateShield 1.0.0（網頁門牌＋漏洞情報）；1.2.0 起把 OhmSecGuard 併進來成為 `pc/` 模組，一個倉庫就是完整的資安中心。

---

## 1.8.0：觀察名單與管理員輔助加固

- 不確定要不要留的排程或開機啟動項，可以先 `python pc/secguard.py watch tasks "\\排程名稱" "備註"` 列入觀察：不扣分、不洗通知，有變化才提醒。決定要留就改用 `keep`：不再列待辦，但繼續比對。
- 管理員輔助改裝到 `%ProgramData%\OhmSecGuard`（只有管理員能寫）。舊版的裝法等於讓任何程式都能借它拿到系統最高權限——如果你裝過舊版，請以系統管理員重新執行一次 `pc/install_admin_ADMIN.ps1`。

## 1.7.0：對外服務自動盤點

「哪些服務算對外」如果靠手寫清單，一定會過期：之後新加的服務沒人記得回來登記，它的漏洞就被算成不對外。把門牌（反向代理）的程式或設定檔填進 `gateway_files`，引擎會自己找出實際轉出去的埠、對照是哪支程式在聽，沒登記的自動納入。我們自己第一次跑，就多找到一個 Python 服務和一個 Node 專案，對外漏洞從 12 筆變 91 筆、其中 4 個是嚴重等級。

```bash
python core/exposure.py discover     # 看盤點到什麼
```

## 1.6.0：修好的不准悄悄壞回去

實際發生的事：修好嚴重漏洞兩天後，有人在同一個 Python 裝了別的套件，pip 為了滿足它的版本上限，把修好的 Pillow 悄悄降回有漏洞的版本。沒有任何錯誤訊息，燈號就這樣黃了 49 天、再紅 10 天。

所以這一版做三件事：

- **自己修回來，並說是誰降的。** 驗證過的版本會記成底線；被降版後下一次巡檢自動修回，介面寫明「10-24 07:37 安裝 fastembed 0.9.0 時被一起換掉」。宣告不支援新版的套件會實際載入測過，壞了就整個退回。
- **自己分辨警報。** Defender 把 AI 助手下的編碼指令當成 ClickFix 木馬擋下時，引擎會把指令解碼出來看：是自家工具、沒有危險動作、只碰自家資料夾 → 記錄即可；不是 → 照樣警報。排程、開機啟動、陰影複製也改成逐筆看「是誰的」，只留真的要人看的。
- **做過的事講出來。** 總覽多了「自動處理紀錄」與「燈號持續多久」；連續 3 天不是綠燈會提醒一次，不讓紅燈默默掛著。

漏洞也不再只看嚴重度：加上 CISA KEV（已有人在利用）與 EPSS（被利用機率）排出「現在修／盡快／排後面」；KEV 會比對版本，早就更新過的瀏覽器不會再被列出來。

```bash
python core/vuln_watch.py floor                    # 看目前的已驗證底線
python core/vuln_watch.py floor pillow 13.0.0 "跑過功能測試"   # 手動標記一個驗證過的版本
python core/vuln_watch.py why pillow               # 它什麼時候被裝進來、跟誰一起
python pc/selftest_triage.py                       # 自動分診的離線測試（19 例）
```

---

## AI 風險顧問（選填）

漏洞清單通常是一排 CVE 編號，看完還是不知道先做什麼。開啟後，總覽下方會多一張卡：**先做哪幾件事、為什麼、怎麼做**，用白話寫給非資安人員。

- **AI 只建議，不動手**：比對、評分、自動修補全是規則程式；AI 只負責排序與解釋。
- **去識別化**：只上送元件名稱、版本、公開 CVE／KEV 資料和分數；路徑、使用者名稱、IP、訪客紀錄都不送。
- **輸出要驗證**：元件必須真的出現在輸入、CVE 不可憑空出現、危險指令字樣直接丟掉；驗證不過就退回規則版。
- **沒有 AI 也能用**：沒金鑰、額度用完、網路掛掉都自動退回規則版排序。
- 設定：`config.json` 加 `ai` 區塊（見 `config.example.json`），金鑰用環境變數 `ANTHROPIC_API_KEY` 或 `ai.key_file` 指向的檔案。只用標準函式庫。
- 指令：`python core/ai_advisor.py --dry` 只看「會送出去的內容」；`python core/ai_advisor.py --refresh` 重新解讀。

## 為什麼做這個

一人公司把網站從自己電腦經 tunnel 開給外面看。某天台灣駭客年會發了 PHP2Shell（CVSS 9.2）重大漏洞警示，真正想知道的是：

1. **我在跑的東西到底有沒有中？**（PHP 根本沒裝，但要能「自動」知道）
2. **現在連進來的這幾百個 IP，誰是真人、誰是機器、誰在找漏洞？**
3. **電腦本身有沒有被動過？** 而且這三件事不要各看各的，要一眼看懂。

實際第一次跑的結果：
- **IP 身分**：324 個 IP 全部辨識完。平台連結預覽 142、一般訪客 80、雲端主機 62（其中 31 個是資安公司的全網盤點）、自家 29、站長自己的手機 8、搜尋引擎 3。
- **漏洞**：盤點 20 個 Python／npm 環境、4,179 個套件。對外服務用到的套件原本有 212 筆已知漏洞，**安全自動修補 19 個套件後剩 112 筆**，新增依賴衝突 0。

## 架構：同一套核心、兩個入口

```
OhmShield/
├─ core/            唯一的引擎與 API（標準函式庫）
│  ├─ ip_intel.py       IP 身分辨識＋自動封鎖（建議每小時）
│  ├─ vuln_watch.py     漏洞情報＋安全自動修補（建議每天）
│  ├─ exposure.py       分析對外服務實際用到哪些套件
│  ├─ shield_status.py  三條線合成總分／燈號／待處理
│  ├─ shield_api.py     /api/shield/* 唯一實作（兩個入口都呼叫它）
│  ├─ shield_common.py  設定、檔案鎖、封鎖清單
│  ├─ ai_advisor.py     AI 風險顧問（選填；只建議、不動手）
│  └─ selftest.py       48 個情境，不連網
├─ pc/             電腦線（原 OhmSecGuard）：secguard.py＋PowerShell 收集器，詳見 pc/README_SecGuard.md
├─ ui/shield.html   唯一的介面頁
├─ app/             桌面視窗程式外殼（pywebview＋常駐圖示，打包成 exe）
└─ config.json      你的路徑與規則（從 config.example.json 複製）
```

- **只有引擎會寫資料**：巡檢、封鎖／解封、修補都經過 `shield_common.Lock` 檔案鎖。視窗程式和網頁同時按，也不會互相蓋掉。
- **兩個入口互不依賴**：視窗程式直接讀本機檔案；網頁那邊掛了，視窗照樣能用，反過來也一樣。
- **權限交給外殼**：視窗程式每次啟動產生隨機 token，只有帶 token 的請求能讀寫資料，也會檢查 Origin。網頁入口請接你自己的登入驗證。

## 電腦線（pc/）快速開始

```powershell
cd pc
copy config.example.json config.json   # 視需要填 hosts_must_block 等
python secguard.py scan                 # 第一次建立基準
powershell -ExecutionPolicy Bypass -File install_tasks.ps1   # 每月全掃＋事件觸發快檢（隱藏執行）
```

報告寫在 `pc/secguard_data/report.json`，`config.example.json` 的 `secguard_report` 已預設指到這裡，OhmShield 總分會自動帶入「電腦」線。只看不改：除非你自己執行 `python secguard.py fix <id>`，不會動任何設定。

## 引擎重點

### IP 情報 `core/ip_intel.py`
- 反查 **PTR**＋**RDAP**（網段擁有者，同網段快取），再看**行為**（掃描路徑、每分鐘峰值、UA、有沒有開站長專屬頁）。
- 判定 7 種身分：自家、站長（推定）、平台連結預覽、搜尋引擎、一般訪客、雲端主機、惡意。每個 IP 附把握度、一句話備註和證據。
- Googlebot／Bingbot／Applebot 會**驗證官方網域**，冒充的會被抓出來。
- 打 `.env`、`wp-login.php`、`phpmyadmin`、`.git`、路徑穿越，或用 zgrab／masscan／nuclei 的 → **自動封鎖**。自家、站長、平台預覽、搜尋引擎**永不自動封**。
- RDAP 裡的個人聯絡人一律不存，只記組織名。
- 指令：`run`、`run --dry`、`recheck [--max N]`、`recheck-empty`、`show <ip>`、`block <ip> [備註]`、`unblock <ip>`。

### 對外判定 `core/exposure.py`
不是整個 Python 都算「對外」。設定 `exposed_services`（每個對外服務的進入點腳本＋埠號）後，引擎會分析服務**實際用到**的套件：
- 靜態追 import，連函式裡的延遲 import 和本地模組都算。
- 加上執行中行程已載入的編譯模組。
- 再展開這些套件的依賴。

只有這些套件的漏洞算「對外」並扣分；其他列為本機，照樣顯示。整包對外的 venv 放進 `exposed_envs`。
> 實測：對外服務只用到 37 個套件，不是整個 4,000 多個。真正要修的是 Pillow（服務會縮放、驗證使用者上傳的圖片）和 aiohttp。修完後總分 65 🟡 → 95 🟢。

### 漏洞情報 `core/vuln_watch.py`
- **盤點**：對外服務用的 Python、其他直譯器與 `.venv`、`package-lock.json`，以及 Node.js／cloudflared／Git／Chrome／作業系統的版本。也會抓**不該存在的伺服器軟體**（PHP／Apache／Nginx／XAMPP）。
- **比對**：OSV.dev（PyPI／npm／Go），以及 CISA KEV（已遭實際攻擊利用的漏洞）近 30 天新增、且是你有裝的產品。
- **`--patch` 安全修補**：
  - 一次一個套件、`--no-deps`、只在同一個大版本內升級。
  - 修前先做 freeze 備份。每個套件做 import 測試，再跟修補前的 `pip check` 對照；有新衝突就只退回那一個。
  - 最後一道安全網：本輪修好的以外，任何版本變動都還原。
  - 核心套件和需要跨大版本的，只列「需評估」，絕不動。
  > 為什麼這麼保守？第一版用一般的 `pip install`，結果連帶把 Pillow 9→13、starlette 0.37→1.0 都升上去，fastapi 直接壞掉。後來用備份完整還原，才改成現在的流程。

## 快速開始

```bash
git clone https://github.com/junglin830/OhmShield
cd OhmShield
cp config.example.json config.json         # 改成你的路徑
python core/selftest.py                      # 48/48
python core/ip_intel.py run                  # 寫 ip_notes.json、封鎖惡意
python core/vuln_watch.py run --patch        # 漏洞盤點＋安全修補
python core/shield_status.py                 # 印出總分與待處理
```

### 桌面視窗程式（Windows）
```powershell
powershell -ExecutionPolicy Bypass -File app\build.ps1    # 建獨立 venv、打包成 OhmShield.exe（放在專案根目錄）
.\OhmShield.exe            # 開視窗；加 --hidden 只常駐右下角
```
- 打包用獨立 venv（`app\.venv`），**不碰你系統 Python 的套件**。
- exe 會讀專案裡的 `core/`、`ui/`、`config.json`，所以更新引擎或介面都不用重新打包。
- 開機自動常駐：在工作排程器建一個「登入時」的工作，執行 `OhmShield.exe --hidden`。

### 接到你自己的網站／後台
把 `/api/shield/<路徑>` 轉給 `core/shield_api.handle(method, path, query, body)`，它會回傳 `(狀態碼, content-type, bytes)`，再套上你的登入驗證就好。Flask 範例：
```python
@app.route("/api/shield/<path:sub>", methods=["GET", "POST"])
def shield(sub):
    code, ctype, data = shield_api.handle(request.method, sub, request.args.to_dict(), request.get_json(silent=True) or {})
    return Response(data, status=code, content_type=ctype)
```
介面頁在 `/api/shield/ui`。

### 排程
- Linux：`0 * * * * python3 core/ip_intel.py run`、`30 9 * * * python3 core/vuln_watch.py run --patch`
- Windows：工作排程器每小時／每天執行，建議用 `pythonw.exe` 經 VBS 隱藏執行，不會跳黑窗。

### 訪客紀錄格式
JSON Lines，一行一個請求：
```json
{"t": "10-22 10:02:00", "ip": "198.51.100.23", "cty": "TW", "p": "/shop", "q": "a=1", "ref": "https://www.google.com/", "ua": "Mozilla/5.0 ..."}
```
也可以直接用 nginx／Apache **combined** 格式（設定 `"log_format": "combined"`）。封鎖結果寫在 `blocked_ips.json`，讓你的伺服器每次請求讀它、命中就回 404／403。

## 設定 `config.json`（重點欄位）
| 欄位 | 說明 |
|---|---|
| `visit_log` / `blocklist` / `ip_notes` | 訪客紀錄、封鎖清單、身分備註 |
| `auto_block` | `false` ＝只判定、不封鎖 |
| `self_ua_markers` | 你自己監控程式的 UA，這些 IP 視為自家 |
| `owner_paths_regex` / `owner_label` | 只有站長能開的路徑，用來認出你自己的裝置；顯示用的稱呼 |
| `exposed_python` / `engine_python` | 跑對外服務的 Python（會被自動修補）；背景執行引擎用的直譯器 |
| `scan_root` / `scan_skip_regex` | 要掃 `.venv`、`package-lock.json` 的根目錄；要略過的大資料夾 |
| `notify_command` | 有修不掉的新嚴重漏洞或新的 KEV 時執行（訊息附在最後一個參數） |
| `secguard_report` | OhmSecGuard 的 `report.json`，讓「電腦」這條線算進總分 |
| `status_file` / `lock_dir` | 總狀態檔、鎖檔資料夾（走勢、自動處理紀錄、底線也放在狀態檔旁邊） |
| `gateway_files` | 門牌（反向代理）的程式或設定檔；填了就自動盤點對外服務，不用再手動維護 `exposed_services`（手寫的仍然有效） |
| `verified_floors` / `epss_threshold` | 已驗證底線的檔案位置；被利用機率達多少且嚴重度高就排「現在修」（預設 0.088）。都可省略 |

## 資料來源與隱私
- RDAP：[rdap.org](https://rdap.org)；只存組織名，不存個人聯絡人。
- 漏洞：[OSV.dev](https://osv.dev)、[CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog)、[FIRST EPSS](https://www.first.org/epss/)（被利用機率）、[NVD](https://nvd.nist.gov)（KEV 的受影響版本範圍）。送出去的只有 CVE 編號。
- 所有結果都存在你自己的機器上，不上傳任何訪客資料。

## English summary
OhmShield is a one-person security center for self-hosted sites: **IP intel** (PTR + RDAP + behaviour → 7 identities with evidence, auto-blocks scanners, verifies search-bot PTRs), **vuln watch** (pip/npm/binary inventory vs OSV.dev + CISA KEV, conservative auto-patching with per-package rollback) and an optional **PC line** from OhmSecGuard, merged into one score with a traffic light and a to-do list. One core, one data set, one UI page — two entry points: a Windows tray app (pywebview, token-protected local API, works offline) and any web backend that forwards `/api/shield/*` to `core/shield_api.handle()`. Engine: standard library only. MIT.

## 版本紀錄
見 [CHANGELOG.md](CHANGELOG.md)。

## 授權
MIT。個人、公司都可以免費使用。覺得有用請按顆 ⭐。
