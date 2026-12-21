# -*- coding: utf-8 -*-
"""
OhmSecGuard — 只看不改的 Windows 個人電腦資安巡檢（Proxy／ClickFix／隱藏排程／根憑證／Defender 排除清單…）

一句話：每月完整「只讀」巡檢一次，加上「事件觸發快查」（網路重新連上、Defender 設定被改或抓到威脅時才跑，不輪詢），
跟「已知正常的基準線」比對；只有需要你動手的才跳 Windows 通知，同一問題只通知一次。

設計原則：
  - 預設不改任何設定。唯一的修改動作是 Proxy 還原/關閉，且必須你親手下指令，改前自動備份。
  - 基準線比對 + 已知攻擊手法特徵（ClickFix、Tarrask 隱藏排程、Defender 排除、MITM 根憑證、hosts 劫持、Proxy 死埠）。
  - 偵測到自己跑在 MSIX 封裝容器（例如被某些桌面 AI App 叫起來）時，會自動跳出容器重跑，避免讀到虛擬化的假登錄。

用法：
  python secguard.py scan [--print] [--no-notify]   完整巡檢
  python secguard.py quick [--print]                 事件快查（Proxy/hosts/瀏覽器政策/根憑證/Win+R/Defender 事件）
  python secguard.py accept <類別|all>               把某類目前狀態接受為新基準
  python secguard.py fix restore_proxy|disable_proxy 還原/關閉 Proxy（先備份）
  python secguard.py html                            產生 report.html
  python secguard.py rebaseline                      全部重建基準線
資料夾：與本檔同層的 secguard_data\
"""
import base64
import datetime
import hashlib
import shutil
import json
import os
import re
import subprocess
import sys
import time

VERSION = '1.5.1'  # 1.5.1 觀察的項目可標成「已決定保留」：不再列在待辦，但繼續比對；高權限排程改以排程為單位並標出已停用的。 1.5.0 觀察名單：還不確定要不要留的排程／啟動項先列入觀察，不扣分不重複通知，有變化才提醒
# 舊：VERSION = '1.4.0'  # 1.4.0 Defender 偵測事件自動分診（解碼被擋指令、AI 工具誤判自動降級）、排程/啟動項逐筆自動記入基準、陰影複製看是誰建的、AI 代理被當後門的規則
# 舊：VERSION = '1.3.0'  # 1.3.0 根憑證自動分級（實體位置/用途/Windows 自動更新事件）、排程看簽章、少見自啟動點、系統強化、空讀防呆
QUICK_CATS = ('proxy', 'winhttp', 'env_proxy', 'tool_proxy', 'hosts', 'browser', 'rootcert', 'clickfix', 'defevents', 'admin')
HERE = os.path.dirname(os.path.abspath(__file__))
DATA = os.path.join(HERE, 'secguard_data')
COLLECT = os.path.join(HERE, 'collect.ps1')
CONFIG = os.path.join(HERE, 'config.json')
BASELINE = os.path.join(DATA, 'baseline.json')
REPORT = os.path.join(DATA, 'report.json')
EVENTS = os.path.join(DATA, 'events.jsonl')
NOTIFIED = os.path.join(DATA, 'notified.json')
ADMIN_FACTS_OLD = os.path.join(DATA, 'admin_facts.json')
# v1.5.0：管理員輔助的腳本與結果放在只有管理員／系統能寫的位置；舊位置（工作資料夾）一般程式改得到，等於送出系統最高權限
ADMIN_DIR = os.path.join(os.environ.get('ProgramData') or r'C:\ProgramData', 'OhmSecGuard')
ADMIN_FACTS_SAFE = os.path.join(ADMIN_DIR, 'admin_facts.json')
ADMIN_SRC = os.path.join(HERE, 'admin_collect.ps1')


def _admin_facts_path():
    return ADMIN_FACTS_SAFE if os.path.exists(ADMIN_FACTS_SAFE) else ADMIN_FACTS_OLD


ADMIN_FACTS = _admin_facts_path()      # 舊名稱保留給外部讀取；引擎內部一律用 _admin_facts_path()
BACKUPS = os.path.join(DATA, 'backups')
NOWIN = 0x08000000  # CREATE_NO_WINDOW

IOC_DOMAINS = []  # 由 config.json 的 hosts_must_block 提供（你在 hosts 封鎖過、必須一直封鎖的惡意網域）
SUSPICIOUS_ACT = [
    (r'(?i)-e(nc(odedcommand)?)?\s+[A-Za-z0-9+/=]{40,}', '用編碼過的 PowerShell 指令（常見惡意手法）'),
    (r'(?i)(iex|invoke-expression)\b', 'PowerShell 直接執行下載內容（iex）'),
    (r'(?i)(downloadstring|downloadfile|invoke-webrequest|iwr\s|curl\s|wget\s|bitsadmin)', '會從網路下載東西'),
    (r'(?i)add-mppreference|set-mppreference', '會改 Defender 防毒設定（排除清單）'),
    (r'(?i)\bmshta(\.exe)?\b', '用 mshta 執行（常見惡意手法）'),
    (r'(?i)rundll32(\.exe)?\s+[^,]*https?://', 'rundll32 載入網址'),
    (r'(?i)-w(indowstyle)?\s+h(idden)?\b.*https?://', '隱藏視窗並連網'),
    (r'(?i)\\system32\\[^\\]*versionagent', '與已知 ClickFix 惡意程式同名特徵（MicrosoftVersionAgent）'),
    (r'(?i)\bnode(\.exe)?\b.*\\(system32|programdata|temp)\\', 'node 從系統/暫存資料夾執行（已知竊密程式手法）'),
    (r'(?i)\\(appdata\\local\\temp|users\\public|programdata)\\[^"\s]+\.(exe|ps1|js|vbs|bat|cmd)', '從暫存/公用資料夾執行程式'),
]
OWN_HINTS = re.compile(r'(?i)(\\OhmSecGuard|OhmSecGuard|run_hidden\.vbs)')
# ---- v1.4.0（2026-12-22）----
OWN_PATH = None   # 自家資料夾：由 config.json 的 own_roots 提供（例如 ["D:\\Work\\"]）；沒設定就不會把任何被擋指令判成自家誤判
SYS_PATH = re.compile(r'(?i)^C:\\(Windows|Program Files( \(x86\))?)\\')
# 自家 AI 工具（Windows-MCP）下指令時固定加的開頭；Defender 的 ClickFix 模型常把這種編碼指令當成木馬
OWN_AGENT_PREFIX = re.compile(r'(?i)^\s*\$OutputEncoding\s*=\s*\[System\.Text\.Encoding\]::UTF8;\s*\[Console\]::OutputEncoding\s*=\s*\[System\.Text\.Encoding\]::UTF8;')
CMD_DANGER = [   # 被擋下的指令只要有這些，就不可能判成「自家誤判」
    (r'(?i)https?://(?!127\.0\.0\.1|localhost)', '連到外部網址'),
    (r'(?i)\b(iex|invoke-expression)\b', '直接執行下載內容（iex）'),
    (r'(?i)(downloadstring|downloadfile|invoke-webrequest|invoke-restmethod|\biwr\b|\birm\b|\bcurl\b|\bwget\b|bitsadmin|start-bitstransfer|certutil)', '會從網路下載東西'),
    (r'(?i)frombase64string|-e(nc(odedcommand)?)?\s+[A-Za-z0-9+/=]{40,}', '指令裡還包著一層編碼'),
    (r'(?i)add-mppreference|set-mppreference', '會改 Defender 防毒設定'),
    (r'(?i)\b(mshta|rundll32|regsvr32|wscript|cscript)(\.exe)?\b', '用系統工具代跑程式'),
    (r'(?i)(reg(\.exe)?\s+add|new-itemproperty|set-itemproperty).*\\run\b|schtasks(\.exe)?\s+/create|register-scheduledtask', '想把自己設成開機自動執行'),
    (r'(?i)-w(indowstyle)?\s+h(idden)?\b', '隱藏視窗執行'),
    (r'(?i)\b(vssadmin|diskshadow|ntdsutil|esentutl)\b|login data|cookies', '碰密碼／cookie 相關的東西'),
    (r'(?i)\b(net\s+user|net\s+localgroup|new-localuser)\b', '新增帳號'),
]
# 2026-12 新手法（Microsoft 揭露）：ClickFix 進來後裝「正牌」AI 代理 OpenCode，用全部自動同意模式定時跑攻擊者的提示詞偷瀏覽器 cookie
AGENT_IOC = [
    (r'(?i)PDFViewerMaintenance', '與 2026-12 ClickFix 攻擊同名的排程（PDFViewerMaintenance）'),
    (r'(?i)run-ai\.ps1|OPENCODE_CONFIG', '與 2026-12 ClickFix 攻擊相同的 AI 代理啟動腳本'),
]
AGENT_ABUSE = [   # 只對「不是自家」的項目檢查；自家的 claude -p 排程不受影響
    (r'(?i)\bopencode(\.exe|\.cmd|\.ps1)?\b', 'AI 代理 OpenCode 被排成自動執行（裝正牌 AI 代理當後門的新手法）'),
    (r'(?i)\b(claude|codex|gemini|aider|cursor-agent|goose)(\.exe|\.cmd)?\b.*(--dangerously-skip-permissions|--yolo|--full-auto|--auto-approve|--dangerously-bypass)', 'AI 代理以「全部自動同意」模式被排成自動執行'),
]
VSS_SYSTEM = re.compile(r'(?i)^(taskhostw|svchost|srtasks|tiworker|trustedinstaller|wbengine|vssvc|msiexec|sdclt|rstrui|systempropertiesprotection|dllhost|vc_redist[^\\]*|setup|wusa|dism)\.exe$')
VSS_BAD = re.compile(r'(?i)^(powershell|pwsh|cmd|wmic|vssadmin|diskshadow|node|python\w*|wscript|cscript|esentutl|ntdsutil|rundll32|mshta)\.exe$')
# 本來就會自己更新、自己掛啟動項的大廠：簽章有效＋執行檔在系統安裝資料夾（一般帳號改不了）才算；腳本直譯器（python/node…）不在此列
TRUSTED_SIGNERS = re.compile(r'(?i)^(CN=)?"?(Google LLC|NVIDIA Corporation|Intel Corporation|Intel\(R\)[^,"]*|Advanced Micro Devices[^,"]*|Realtek Semiconductor[^,"]*|Mozilla Corporation|Apple Inc\.)')
SAFE_DIR = re.compile(r'(?i)^"?C:\\(Program Files( \(x86\))?|Windows)\\')
DEF_OK_ACTIONS = {'1', '2', '3', '6', '10'}   # 清除／隔離／移除／封鎖／一律封鎖

CONN_ALERT = 800   # 單一行程 TCP 連線數（實際案例：惡意 node 開了約 6000 個）


# ------------------------------------------------------------------ io helpers
def _now():
    return time.strftime('%Y-%m-%d %H:%M:%S')


def _load(path, default):
    try:
        with open(path, encoding='utf-8') as f:
            return json.load(f)
    except Exception:
        return default


def _save(path, obj):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    tmp = path + '.tmp'
    with open(tmp, 'w', encoding='utf-8') as f:
        json.dump(obj, f, ensure_ascii=False, indent=1)
    os.replace(tmp, path)


def _event(kind, **kw):
    os.makedirs(DATA, exist_ok=True)
    try:
        if os.path.exists(EVENTS) and os.path.getsize(EVENTS) > 3_000_000:
            os.replace(EVENTS, EVENTS + '.1')
        with open(EVENTS, 'a', encoding='utf-8') as f:
            f.write(json.dumps(dict(ts=_now(), kind=kind, **kw), ensure_ascii=False) + '\n')
    except Exception:
        pass


OWN_HINTS_DEFAULT = OWN_HINTS


def _clean(s):
    return (s or '').replace('\x00', '').strip()


def _fp(obj):
    return hashlib.sha1(json.dumps(obj, ensure_ascii=False, sort_keys=True).encode('utf-8')).hexdigest()[:12]


# ------------------------------------------------------------------ collect
def collect(quick=False):
    env = dict(os.environ)
    env.pop('PSModulePath', None)  # 從 pwsh 7 底下呼叫時，PS5 會吃到錯的模組路徑而找不到 cmdlet
    os.makedirs(DATA, exist_ok=True)
    out_path = os.path.join(DATA, 'collect_last.json')
    try:
        os.remove(out_path)
    except OSError:
        pass
    # 2026-10-22 實測（排程 pythonw 環境）：
    #   直接 Popen powershell + CREATE_NO_WINDOW → PS5 卡死在啟動；conhost --headless → 立刻結束沒跑。
    #   可行：交給 wscript _run_hidden.vbs（SW_HIDE），結果走檔案。
    subprocess.Popen(['wscript.exe', os.path.join(HERE, 'run_hidden.vbs'), 'powershell.exe', '-NoProfile', '-NonInteractive',
                      '-ExecutionPolicy', 'Bypass', '-WindowStyle', 'Hidden', '-File', COLLECT, '-Out', out_path] + (['-Quick'] if quick else []),
                     stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, stdin=subprocess.DEVNULL, env=env)
    t_end = time.time() + 240   # conhost 不一定等子程式結束，所以等「結果檔」出現
    while time.time() < t_end and not os.path.exists(out_path):
        time.sleep(1)
    if not os.path.exists(out_path):
        raise RuntimeError('collector 240 秒內沒有產出結果（最後進度：%s）' % (open(os.path.join(DATA, 'collect_progress.txt'), encoding='utf-8', errors='replace').read() if os.path.exists(os.path.join(DATA, 'collect_progress.txt')) else '無'))
    with open(out_path, encoding='utf-8-sig') as f:
        d = json.load(f)
    for a in d.get('autostart') or []:
        a['cmd'] = _clean(a.get('cmd'))
    for t in d.get('tasks') or []:
        t['act'] = _clean(t.get('act'))
    return d


def _as_list(x):
    if x is None:
        return []
    return x if isinstance(x, list) else [x]


# ------------------------------------------------------------------ snapshot of comparable categories
def snapshot(d):
    pr = d.get('proxy') or {}
    return {
        'proxy': {k: pr.get(k, '') for k in ('ProxyEnable', 'ProxyServer', 'ProxyOverride', 'AutoConfigURL', 'AutoDetect')},
        'winhttp': d.get('winhttp') or 'direct',
        'env_proxy': d.get('env_proxy') or {},
        'tool_proxy': d.get('tool_proxy') or {},
        'hosts': sorted(_as_list((d.get('hosts') or {}).get('lines'))),
        'dns': sorted(['%s=%s' % (x.get('ifname'), ','.join(_as_list(x.get('servers')))) for x in _as_list(d.get('dns'))]),
        'firewall': d.get('firewall') or {},
        'tasks': sorted(t['key'] for t in _as_list(d.get('tasks'))),
        'autostart': sorted(a['key'] for a in _as_list(d.get('autostart'))),
        'browser': d.get('browser_policy') or {},
        'rootcert': sorted(_as_list(d.get('rootcerts'))),
        'clickfix': sorted(_as_list(d.get('runmru'))),
        'persist': sorted(_as_list(d.get('persist_extra'))),
    }


CAT_NAME = {
    'proxy': 'Proxy（瀏覽器/系統代理）', 'winhttp': 'WinHTTP 系統代理', 'env_proxy': '環境變數 Proxy',
    'tool_proxy': 'git / npm / pip 的 Proxy', 'hosts': 'hosts 檔', 'dns': 'DNS 伺服器', 'firewall': '防火牆',
    'tasks': '排程工作', 'autostart': '開機自動啟動', 'browser': '瀏覽器政策（代理/強制擴充功能）',
    'rootcert': '受信任根憑證', 'clickfix': 'Win+R / 檔案總管網址列紀錄',
    'persist': '少見自啟動點（Winlogon/BootExecute/WMI訂閱/啟動資料夾轉向/Policies Run）', 'harden': '系統強化設定',
}
CLICKFIX = re.compile(r'(?i)(powershell|pwsh|mshta|curl|wget|bitsadmin|certutil|rundll32|regsvr32|msiexec\s+/i\s*https?|\biex\b|invoke-(expression|webrequest|restmethod)|-enc(odedcommand)?\s|frombase64|\bcmd(\.exe)?\s+/c)')


def _diff(a, b):
    """return human readable list of changes from baseline a -> current b"""
    out = []
    if isinstance(a, dict) and isinstance(b, dict):
        for k in sorted(set(a) | set(b)):
            if a.get(k) != b.get(k):
                out.append('%s：%s → %s' % (k, a.get(k, '（無）') if a.get(k, '') != '' else '（空）', b.get(k, '（無）') if b.get(k, '') != '' else '（空）'))
    elif isinstance(a, list) and isinstance(b, list):
        sa, sb = set(a), set(b)
        out += ['新增：' + x for x in sorted(sb - sa)]
        out += ['移除：' + x for x in sorted(sa - sb)]
    else:
        out.append('%s → %s' % (a, b))
    return out


# ------------------------------------------------------------------ analysis
SKIP_CATS = ('firewall',)  # 別家軟體負責的類別：完全不檢查、不列出


def _score(findings):
    """計分只算 noscore=False 的項目；noscore 只列出供參考。"""
    sc = [f for f in findings if not f.get('noscore')]
    counts = {k: sum(1 for f in sc if f['level'] == k) for k in ('alert', 'warn', 'info')}
    counts['noscore'] = len(findings) - len(sc)
    return counts, max(0, 100 - counts['alert'] * 25 - counts['warn'] * 8 - counts['info'] * 1)


# ------------------------------------------------------------------ v1.4.0 Defender 抓到威脅：自動分診
def decode_enc(path):
    """把 Defender 事件裡的 -EncodedCommand（Base64 的 UTF-16）還原成看得懂的指令。事件紀錄常只留前段，被切斷也盡量解。"""
    m = re.search(r'(?i)-e(?:nc(?:odedcommand)?)?\s+([A-Za-z0-9+/=]{16,})', path or '')
    if not m:
        return ''
    b = m.group(1).rstrip('=')
    b = b[:len(b) // 4 * 4]
    try:
        raw = base64.b64decode(b)
        return raw[:len(raw) // 2 * 2].decode('utf-16-le', 'ignore').replace('\x00', '').strip()
    except Exception:
        return ''


def _age_hours(ts):
    try:
        return (time.time() - datetime.datetime.strptime(ts, '%Y-%m-%d %H:%M:%S').timestamp()) / 3600
    except Exception:
        return 0


def triage_defender(evs, own_path=None):
    """同一次偵測的事件（1116 偵測到／1117 已處理／1118、1119 處理失敗）合成一筆並判定：
       own_fp  自家 AI 工具的指令被誤判，Defender 已擋下 → 只記錄（info），不用人處理
       blocked 真的可疑但 Defender 已處理完 → 72 小時內警報，之後降為注意，等人看過按「已確認」
       active  沒有處理成功的紀錄 → 警報"""
    evs = sorted(evs, key=lambda e: str(e.get('time', '')))
    first, last = evs[0], evs[-1]
    path = max((str(e.get('path') or '') for e in evs), key=len) or max((str(e.get('msg') or '') for e in evs), key=len)
    threat = next((e.get('threat') for e in evs if e.get('threat')), '') or (re.search(r'name=([^&\s]+)', str(first.get('msg', ''))) or [None, ''])[1]
    cmd = decode_enc(path)
    failed = any(e.get('id') in (1118, 1119) for e in evs)
    done = [e for e in evs if e.get('id') == 1117]
    # 舊版收集器沒有 action/err 欄位：有 1117（已套用補救動作）就當作處理成功
    remediated = bool(done) and not failed and all((str(e.get('action') or '3') in DEF_OK_ACTIONS) and str(e.get('err') or '0x00000000').lower() in ('0x00000000', '0') for e in done)
    danger = [why for pat, why in CMD_DANGER if re.search(pat, cmd)] if cmd else []
    paths = re.findall(r'[A-Za-z]:\\[^\'"\s;|<>,]+', cmd)
    own_path = own_path or OWN_PATH
    foreign = [p for p in paths if not (own_path and own_path.search(p)) and not SYS_PATH.search(p)]
    own_agent = bool(cmd and OWN_AGENT_PREFIX.search(cmd))
    why = []
    if own_agent:
        why.append('指令開頭是自家 AI 工具（Windows-MCP）下指令的固定格式')
    if cmd and not danger:
        why.append('沒有下載、執行外部內容、改防毒設定、設開機啟動這類動作')
    if paths and not foreign:
        why.append('用到的檔案都在自家資料夾（%s 等）' % paths[0][:60])
    if remediated:
        why.append('Defender 已擋下並處理完成')
    if own_agent and cmd and not danger and not foreign and remediated:
        verdict, level = 'own_fp', 'info'
        title = 'Defender 擋下一筆自家 AI 工具的指令（判定誤判，不用處理）　%s' % first.get('time')
        advice = '不用處理。Defender 的 ClickFix 模型會把「編碼過的 PowerShell 指令」當成木馬；這筆是 AI 助手自己下的指令，而且已被擋下。'
    elif remediated:
        verdict = 'blocked'
        level = 'alert' if _age_hours(str(last.get('time', ''))) < 72 else 'warn'
        title = 'Defender 擋下威脅 %s（已處理）　%s' % (threat, first.get('time'))
        why += ['可疑點：' + x for x in danger[:3]] + (['用到自家以外的路徑：' + foreign[0][:80]] if foreign else [])
        advice = '已被 Defender 擋下。若當時是你照網頁指示貼上指令（假驗證碼／假修復），代表遇到 ClickFix 詐騙；確認沒有其他新增的排程／啟動項後執行 python secguard.py accept defevents。'
    else:
        verdict, level = 'active', 'alert'
        title = 'Defender 抓到威脅 %s，沒有處理成功的紀錄　%s' % (threat, first.get('time'))
        why += ['可疑點：' + x for x in danger[:3]]
        advice = '打開 Windows 安全性 › 保護歷程記錄確認處理結果，並做一次完整掃描；不確定就先斷網再查。'
    detail = '威脅名稱：%s\n判定依據：%s' % (threat or '（未知）', '；'.join(why) or '資料不足，保守處理')
    if cmd:
        detail += '\n被擋的指令（已解碼%s）：%s' % ('，事件紀錄只保留前段' if len(path) > 900 else '', cmd[:420])
    elif path:
        detail += '\n路徑：' + path[:300]
    return dict(verdict=verdict, level=level, title=title, detail=detail, advice=advice, cmd=cmd[:800], threat=threat)


def triage_shadows(shadows, vss):
    """陰影複製是誰建的：對照 VSS 事件（8231 帶呼叫的程式）與系統還原點（8194）。
       回傳 (explained, bad, unknown)：explained＝Windows 自己建的；bad＝腳本/命令列工具建的（偷瀏覽器密碼的手法）；unknown＝查不到是誰。"""
    def ts(s):
        try:
            return datetime.datetime.strptime(str(s)[:16], '%Y-%m-%d %H:%M').timestamp()
        except Exception:
            return None
    evs = [(ts(e.get('time')), e) for e in _as_list(vss) if isinstance(e, dict)]
    explained, bad, unknown = [], [], []
    for s in shadows:
        t = ts(s)
        near = sorted([(abs(t - et), e) for et, e in evs if t and et and abs(t - et) <= 240], key=lambda x: x[0])
        proc = ''
        for _, e in near:
            if e.get('id') == 8194:        # 系統還原點
                proc = proc or 'System Restore'
            elif e.get('proc'):
                proc = e['proc']
                break
        name = proc.replace('/', '\\').split('\\')[-1]
        if proc and VSS_BAD.search(name + ('' if name.lower().endswith('.exe') else '.exe')):
            bad.append('%s ← %s' % (s, proc))
        elif proc and (proc == 'System Restore' or VSS_SYSTEM.search(name)):
            explained.append('%s ← %s' % (s, name))
        else:
            unknown.append(s + (' ← ' + proc if proc else ''))
    return explained, bad, unknown


def _auto_accept_items(base, findings):
    """排程／開機啟動的新項目：自家、Microsoft 簽章、Windows 內建的逐筆自動記入基準，只留真的要人看的。"""
    done = {}
    if not base:
        return done
    for f in findings:
        ak = f.get('auto_keys')
        cur = (base.get('snap') or {}).get((ak or {}).get('cat'))
        if not ak or not isinstance(cur, list):
            continue
        new = sorted((set(cur) | set(ak['keys'])) - set(ak.get('drop') or []))
        if new != cur:
            base['snap'][ak['cat']] = new
            done[ak['cat']] = dict(add=ak['keys'], drop=ak.get('drop') or [])
    if done:
        shutil.copy2(BASELINE, BASELINE + '.bak_autoaccept')
        base['updated'] = _now()
        base.setdefault('accepted', {})['items_auto'] = _now()
        _save(BASELINE, base)
        _event('auto_accept_items', items=done)
    return done


# ------------------------------------------------------------------ v1.3.0 根憑證自動分級
EKU_TLS = '1.3.6.1.5.5.7.3.1'   # 伺服器驗證(HTTPS 網站) → 能拿來做中間人攔截
PHYS_NAME = {'user': '你帳號的憑證庫', 'user_policy': '帳號群組原則', 'machine': '電腦層級憑證庫(需管理員)',
             'ms_authroot': '微軟自動更新清單(AuthRoot)', 'machine_policy': '電腦群組原則', 'enterprise': '企業憑證庫'}


def _cn(subject):
    m = re.search(r'CN=([^,]+)', subject or '')
    return (m.group(1) if m else (subject or '')).strip()


def triage_roots(ch, d):
    """把根憑證的每一筆新增/移除分級。回傳 list[dict]。"""
    meta = d.get('rootcert_meta') or {}
    meta = {k.upper(): v for k, v in meta.items()} if isinstance(meta, dict) else {}
    ev = {}
    for e in _as_list(d.get('rootcert_events')):
        if isinstance(e, dict) and e.get('thumb'):
            ev.setdefault(e['thumb'].upper(), e)
    items = []
    seen = set()   # 同一張憑證在 CurrentUser/LocalMachine 合併視圖各出現一次 → 只算一筆
    for x in ch:
        kind = 'add' if x.startswith('新增：') else 'del'
        parts = x[3:].split('|', 2)
        thumb = parts[1].upper() if len(parts) > 1 else ''
        if (kind, thumb) in seen:
            continue
        seen.add((kind, thumb))
        subj = parts[2] if len(parts) > 2 else ''
        m = meta.get(thumb) or {}
        phys = [p for p in _as_list(m.get('phys')) if p]
        eku = [p for p in _as_list(m.get('eku')) if p]
        e = ev.get(thumb)
        tls = (not eku) or EKU_TLS in eku
        if kind == 'del':
            lvl = 'info'
            why = 'Windows 自動移除已退役的根憑證（%s）' % e['t'] if e and e.get('id') == 4108 else '根憑證被移除（移除不會造成攔截風險）'
        elif phys and set(phys) <= {'ms_authroot'}:
            lvl = 'info'
            why = 'Windows 自動根憑證更新，來自微軟信任清單' + ('（系統事件 %s）' % e['t'] if e and e.get('id') == 4097 else '')
        else:
            if any(p in ('user', 'user_policy') for p in phys):
                where = '裝在你自己帳號的憑證庫，不在微軟信任清單'
            elif phys:
                where = '裝在%s，不在微軟信任清單' % '、'.join(PHYS_NAME.get(p, p) for p in phys if p != 'ms_authroot')
            else:
                where = '找不到實際存放位置'
            lvl = 'alert' if (tls and phys) else 'warn'
            why = where + '；' + ('可以用來假冒 HTTPS 網站 → 有中間人攔截風險' if tls else '只能用在程式簽章，不能攔截 HTTPS')
        items.append(dict(kind=kind, thumb=thumb, name=_cn(m.get('subject') or subj), subject=m.get('subject') or subj,
                          level=lvl, why=why, phys=phys, tls=tls, nb=m.get('nb'), na=m.get('na'), event=e))
    if sum(1 for i in items if i['kind'] == 'del') > 5:
        for i in items:
            if i['kind'] == 'del' and not (i.get('event') and i['event'].get('id') == 4108):
                i['level'] = 'warn'
                i['why'] = '一次被移除很多張根憑證（少見），要確認'
    return items


def _auto_accept_roots(base, findings, snap):
    """全部都是 Windows 自動更新 → 自動寫進基準，下次不再列。"""
    f = next((f for f in findings if f.get('id') == 'changed_rootcert' and f.get('auto_accept')), None)
    if not f or not base or 'rootcert' not in snap:
        return False
    # 防呆：只接受「有 Windows 事件佐證或在微軟清單」的變化；一次移除超過 5 張不自動接受
    dels = [i for i in f.get('certs', []) if i['kind'] == 'del']
    if len(dels) > 5 or not snap.get('rootcert'):
        return False
    shutil.copy2(BASELINE, BASELINE + '.bak_autoaccept')
    base.setdefault('snap', {})['rootcert'] = snap['rootcert']
    base['updated'] = _now()
    base.setdefault('accepted', {})['rootcert_auto'] = _now()
    _save(BASELINE, base)
    _event('auto_accept', cat='rootcert', certs=[dict(k=i['kind'], name=i['name'], thumb=i['thumb'], why=i['why']) for i in f.get('certs', [])])
    return True


def _priv_tasks(pv, tasks):
    """管理員輔助回報的「高權限排程＋可改位置的檔案」整理成（標題, 明細）。同一個排程的多個檔案算一筆；已停用的另外標出。"""
    grp = {}
    for x in pv:
        tn, _, rest = str(x).partition('|')
        f = rest.partition('|')[2] or rest
        if tn and f and f not in grp.setdefault(tn, []):
            grp[tn].append(f)
    if not grp:
        return None
    st = {t.get('key'): str(t.get('state', '')).lower() for t in tasks if isinstance(t, dict)}
    off = [t for t in grp if st.get(t) == 'disabled']
    live = [t for t in grp if t not in off]
    if live:
        title = '%d 個高權限排程執行的檔案放在一般程式改得到的位置' % len(live) + ('（另有 %d 個已停用）' % len(off) if off else '')
    else:
        title = '%d 個已停用的高權限排程指向一般程式改得到的檔案' % len(off)
    lines = ['%s%s：%s' % (t.strip('\\'), '（已停用）' if t in off else '', '、'.join(grp[t][:4])) for t in live + off]
    return title, '\n'.join(lines[:20])


def analyse(d, base):
    F = []
    WATCH = []
    cfg = _cfg()
    ioc_domains = cfg.get('hosts_must_block', IOC_DOMAINS)
    own = re.compile(cfg['own_hints']) if cfg.get('own_hints') else OWN_HINTS
    own_path = re.compile('(?i)^(' + '|'.join(re.escape(x) for x in cfg['own_roots']) + ')') if cfg.get('own_roots') else None

    def add(fid, cat, level, title, detail='', fix=None, notify=False, data=None, advice='', noscore=False):
        # 防火牆通常由別家軟體負責：不列、不計分
        if cat in SKIP_CATS:
            return
        F.append(dict(id=fid, cat=cat, level=level, title=title, detail=detail, advice=advice,
                      fix=fix, notify=notify, noscore=noscore, fp=_fp([fid, level, title, detail, data])))

    snap = snapshot(d)
    listen = set(int(x) for x in _as_list(d.get('listen')) if str(x).isdigit())

    # ---------- Proxy：最重要（不小心改到會整台斷網）
    pr = snap['proxy']
    if pr.get('ProxyEnable') == 1:
        m = re.search(r'(?:^|[=;])(?:https?://)?(127\.0\.0\.1|localhost|\[::1\]):(\d+)', pr.get('ProxyServer') or '')
        if m and int(m.group(2)) not in listen:
            add('proxy_dead', 'proxy', 'alert', 'Proxy 開著，但指向的本機程式沒在跑 → 瀏覽器/很多程式會連不上網',
                '目前代理：%s（埠 %s 沒有程式在聽）。常見原因：VPN／翻牆／抓包工具關掉時沒把系統代理還原。' % (pr.get('ProxyServer'), m.group(2)),
                fix='disable_proxy', notify=True,
                advice='執行 python secguard.py fix disable_proxy（會先備份），或重新打開原本那支代理工具。')
        elif not m and pr.get('ProxyServer'):
            add('proxy_remote', 'proxy', 'warn', '系統 Proxy 指向外部主機：' + pr.get('ProxyServer'),
                '所有網頁流量會先經過這台主機。如果不是你自己設的，流量可能被監看。', fix='restore_proxy', notify=True,
                advice='不是自己設的 → 按「還原 Proxy 到基準」。')
    if pr.get('AutoConfigURL'):
        add('proxy_pac', 'proxy', 'warn', '有設定自動代理腳本（PAC）：' + pr.get('AutoConfigURL'),
            'PAC 可以決定哪些網站走哪個代理，常被惡意程式用來攔截流量。', fix='restore_proxy', notify=True)
    if snap['winhttp'] != 'direct':
        add('winhttp', 'winhttp', 'warn', 'WinHTTP 系統代理不是直連', d.get('winhttp') or '', notify=True,
            advice='Windows Update、很多背景服務會走這個設定；不是自己設的要處理（需管理員）。')

    # ---------- 與基準線比對（任何變化都記錄；Proxy 類變化一律通知）
    if base:
        bsnap = base.get('snap') or {}
        for cat in ('proxy', 'winhttp', 'env_proxy', 'tool_proxy', 'hosts', 'dns', 'firewall', 'tasks', 'autostart', 'browser', 'rootcert', 'persist'):
            failed = any(e.startswith(cat.split('_')[0] + ':') or e.startswith(cat + ':') or e.startswith(cat + 's:') for e in _as_list(d.get('errors')))
            if failed or (d.get('quick') and cat not in QUICK_CATS):
                continue
            if cat not in bsnap:
                continue  # 新增類別：第一次只建基準，不報差異
            # v1.3.0 防呆：在受限環境(封裝程式底下)執行時，憑證/排程清單可能整份讀成空的，
            # 不能當成「全部被刪除」→ 視為收集失敗，跳過比對、更不能自動接受寫進基準。
            if cat in ('rootcert', 'tasks', 'autostart') and isinstance(bsnap.get(cat), list) and len(bsnap[cat]) >= 10 \
                    and len(snap.get(cat) or []) < len(bsnap[cat]) * 0.5:
                add('collect_empty_' + cat, 'system', 'warn', '%s 這次讀到的數量異常少（%d → %d），判定為收集失敗，未比對' % (CAT_NAME[cat], len(bsnap[cat]), len(snap.get(cat) or [])),
                    '通常是巡檢在受限環境執行（例如從封裝的 App 底下啟動）。基準線沒有被改動。', noscore=True,
                    advice='重新巡檢一次；連續出現請確認巡檢不是從封裝 App（MSIX）底下啟動')
                continue
            if cat in bsnap and bsnap[cat] != snap[cat]:
                ch = _diff(bsnap[cat], snap[cat])
                if not ch:
                    continue
                net = cat in ('proxy', 'winhttp', 'env_proxy', 'tool_proxy', 'dns', 'hosts')
                trusted, hot, bad = [], False, False
                if cat == 'rootcert':
                    # v1.3.0：逐筆分級（實體位置/用途/Windows 自動更新事件），不再只看合併視圖的 CurrentUser 字頭
                    items = triage_roots(ch, d)
                    worst = 'alert' if any(i['level'] == 'alert' for i in items) else ('warn' if any(i['level'] == 'warn' for i in items) else 'info')
                    auto = worst == 'info'
                    note = {'alert': '（有不在微軟清單、可攔截 HTTPS 的新憑證）', 'warn': '（有不在微軟清單的新憑證，風險較低）',
                            'info': '（全部是 Windows 自動更新，已自動接受）'}[worst]
                    lines = ['%s：%s｜%s｜指紋 %s…' % ('新增' if i['kind'] == 'add' else '移除', i['name'], i['why'], i['thumb'][:8]) for i in items]
                    n0 = len(F)
                    add('changed_rootcert', cat, worst, '%s 有變化%s' % (CAT_NAME[cat], note), '\n'.join(lines[:30]),
                        notify=(worst != 'info'), data=ch, noscore=auto,
                        advice=('不用處理，系統已自動記錄並接受' if auto else
                                '自己裝的(例如抓包/VPN工具) → 按「接受為新基準」；不是 → 到 憑證管理(certmgr.msc) 刪掉該指紋，並全機掃毒'))
                    if len(F) > n0:
                        F[-1]['auto_accept'] = auto
                        F[-1]['certs'] = items
                    continue
                elif cat in ('tasks', 'autostart'):
                    # v1.3.0：新項目逐筆看「自家 / Microsoft 簽章 / 別家簽章 / 沒簽章」，可疑指令一律升級
                    added = [x[3:] for x in ch if x.startswith('新增：')]
                    src = {i.get('key'): i for i in _as_list(d.get(cat)) if isinstance(i, dict)}
                    tags = []
                    wl = (((base or {}).get('watch') or {}).get(cat) or {})
                    for k in [x for x in added if x in wl]:      # v1.5.0 觀察名單：不當成未知項目，另外列一筆
                        it = src.get(k) or {}
                        obs = dict(act=it.get('act') or it.get('cmd') or '', sig=it.get('sig') or '', rl=it.get('rl') or '')
                        old = wl[k].get('obs')
                        diff = [] if not old else ['%s：%s → %s' % (n, old.get(f, ''), obs[f]) for f, n in (('act', '執行的指令'), ('sig', '數位簽章'), ('rl', '權限層級')) if old.get(f, '') != obs[f]]
                        who_s = (re.search(r'CN="?([^",]+)', obs['sig']) or [None, obs['sig'].partition('|')[2]])[1]
                        base_txt = '%s\n執行：%s\n簽章：%s%s\n列入觀察：%s%s' % (k, obs['act'][:200], '有效｜' + who_s if obs['sig'].startswith('Valid') else '無有效簽章',
                                                                       '｜以最高權限執行' if obs['rl'] == 'Highest' else '', wl[k].get('since', ''), ('｜' + wl[k]['note']) if wl[k].get('note') else '')
                        kept = bool(wl[k].get('keep'))      # v1.5.1 已決定保留：不再是待決定的事，但照樣比對
                        if kept:
                            base_txt += '\n已決定保留：%s' % wl[k].get('decided', '')
                        if diff:
                            WATCH.append(dict(id='watch_changed_' + _fp([cat, k]), level='warn', title=('保留的項目有變化：' if kept else '觀察中的項目有變化：') + k.strip('\\'), detail=base_txt + '\n變化：' + '；'.join(diff),
                                              advice='看過沒問題 → 重新執行 %s 指令更新紀錄；不放心 → 停用這個排程／啟動項' % ('keep' if kept else 'watch'), obs=None, cat=cat, key=k, kept=kept))
                        else:
                            WATCH.append(dict(id='watch_' + _fp([cat, k]), level='info', title=('已保留、持續比對：' if kept else '觀察中：') + k.strip('\\'), detail=base_txt + '\n到目前為止沒有變化。',
                                              advice='不用處理；指令、簽章或權限有變化會提醒' if kept else '確定要留 → 執行 keep 指令（不再列待辦、繼續比對）；不要了 → 停用或移除',
                                              obs=obs if not old else None, cat=cat, key=k, kept=kept))
                    added = [x for x in added if x not in wl]
                    for k in added:
                        it = src.get(k) or {}
                        cmd = it.get('act') or it.get('cmd') or ''
                        st, _, who = (it.get('sig') or '').partition('|')
                        is_own = bool(own.search(k) or own.search(cmd))
                        sus = [why for pat, why in SUSPICIOUS_ACT if re.search(pat, cmd)]
                        ioc = [why for pat, why in AGENT_IOC if re.search(pat, k + ' ' + cmd)]
                        agent = [] if is_own else [why for pat, why in AGENT_ABUSE if re.search(pat, cmd)]
                        if ioc or agent or sus:
                            tags.append('%s ← 可疑：%s' % (k, (ioc or agent or sus)[0])); bad = True
                            hot = hot or bool(ioc or agent)
                        elif is_own:
                            tags.append(k + ' ← 白名單自家'); trusted.append(k)
                        elif st == 'Valid' and who.startswith('Microsoft'):
                            tags.append(k + ' ← Microsoft 簽章'); trusted.append(k)
                        elif st == 'Valid' and TRUSTED_SIGNERS.search(who) and SAFE_DIR.search(cmd):
                            tags.append('%s ← %s 簽章（裝在系統資料夾）' % (k, TRUSTED_SIGNERS.search(who).group(2))); trusted.append(k)
                        elif cat == 'tasks' and (k.startswith('\\Microsoft\\Windows\\') or k.startswith('\\SoftLanding\\')) and (cmd.startswith('COM:') or not cmd):
                            tags.append(k + ' ← Windows 內建元件'); trusted.append(k)     # 系統資料夾下、沒有外部執行檔的內建工作
                        else:
                            who_s = (re.search(r'CN="?([^",]+)', who) or [None, who])[1]      # 簽章主體只留公司名
                            hi = '，以最高權限執行' if (it.get('rl') == 'Highest') else ''
                            tags.append('%s ← %s%s｜%s' % (k, ('別家簽章：' + who_s) if st == 'Valid' else '沒有有效簽章，要看一下', hi, cmd[:120])); bad = True
                    lvl = 'alert' if hot else ('warn' if bad else 'info')
                    note = '（全部是白名單自家、Microsoft 簽章或 Windows 內建，已自動記入基準）' if added and not bad else \
                           ('（另有 %d 個自家／Microsoft／Windows 內建項目已自動記入基準）' % len(trusted) if trusted else '')
                    if tags or wl:
                        shown = [t for t in tags if not any(t.startswith(k + ' ← ') for k in trusted)] if bad else tags
                        ch = shown + [x for x in ch if not x.startswith('新增：')]
                    if not ch:
                        continue          # 剩下的都在觀察名單裡：不再報「跟基準線不一樣」
                else:
                    lvl = 'warn'
                    note = ''
                add('changed_' + cat, cat, lvl, '%s 跟基準線不一樣%s' % (CAT_NAME[cat], note), '\n'.join(ch[:30]),
                    fix='restore_proxy' if cat == 'proxy' else None, notify=(lvl != 'info'), data=ch,
                    advice='是自己改的 → 按「接受為新基準」；不是 → %s' % ('按「還原 Proxy 到基準」' if cat == 'proxy' else '看下方說明處理'))
                if cat in ('tasks', 'autostart') and F and F[-1]['id'] == 'changed_' + cat:
                    # scan() 會把可信的新項目逐筆記入基準；沒有可疑項目時，連「已移除」的也一起從基準拿掉（少一個啟動項不是風險）
                    F[-1]['auto_keys'] = dict(cat=cat, keys=trusted, drop=[] if bad else [x[3:] for x in ch if x.startswith('移除：')])
                    if not bad:
                        F[-1]['auto'] = True
                        F[-1]['noscore'] = True

    for w in WATCH:        # v1.5.0 觀察名單：沒變化只列出（不扣分、不通知）；有變化才提醒
        n0 = len(F)
        add(w['id'], w['cat'], w['level'], w['title'], w['detail'], notify=(w['level'] != 'info'), advice=w['advice'], noscore=(w['level'] == 'info'))
        if len(F) > n0:
            F[-1]['watch'] = True
            if w.get('kept'):
                F[-1]['kept'] = True
            if w['obs']:
                F[-1]['watch_obs'] = dict(cat=w['cat'], key=w['key'], obs=w['obs'])

    # ---------- v1.3.0 少見自啟動點：內容本身就不正常（不需基準線）
    pe = _as_list(d.get('persist_extra'))
    for x in pe:
        if x.startswith('winlogon|Shell=') and x.split('=', 1)[1].strip().lower() not in ('explorer.exe', ''):
            add('winlogon_shell', 'persist', 'alert', 'Winlogon 開機殼層被改掉了：' + x.split('=', 1)[1], '正常只能是 explorer.exe；被改代表登入就會先跑別的程式。', notify=True,
                advice='不是自己改的 → 以管理員還原為 explorer.exe 並全機掃毒')
        if x.startswith('winlogon|HKCU Shell='):
            add('winlogon_hkcu', 'persist', 'alert', '你的帳號另外設定了開機殼層：' + x.split('=', 1)[1], '一般電腦不會有這一項，常見於惡意程式持久化。', notify=True)
        if x.startswith('winlogon|Userinit=') and x.split('=', 1)[1].strip().lower().rstrip(',') not in ('c:\\windows\\system32\\userinit.exe', 'userinit.exe'):
            add('winlogon_userinit', 'persist', 'alert', 'Winlogon Userinit 多掛了程式：' + x.split('=', 1)[1], '正常只有 userinit.exe。', notify=True)
        if x.startswith('bootexec|') and x[9:].strip().lower() not in ('autocheck autochk *', ''):
            add('bootexec', 'persist', 'warn', '開機前執行（BootExecute）有額外項目', x[9:], notify=True, advice='磁碟工具有時會加；不認得就要查')
        if x.startswith('wmi|') and 'SCM Event Log Consumer' not in x and 'NEED_ADMIN' not in x:
            add('wmi_sub', 'persist', 'warn', '有 WMI 事件訂閱（無檔案型持久化常用）：' + x[4:], '這種自啟動不會出現在排程或啟動資料夾。', notify=True)
        if x.startswith('runkey|'):
            sus = [why for pat, why in SUSPICIOUS_ACT if re.search(pat, x)]
            if sus:
                add('runkey_sus', 'persist', 'alert', '少見自啟動點有可疑指令', x[7:] + '\n' + sus[0], notify=True)
    # ---------- v1.3.0 系統強化（只建議，不自動改；不計分）
    hd = d.get('hardening') or {}
    if hd:
        if hd.get('realtime') == 'False':
            add('harden_rt', 'harden', 'alert', 'Defender 即時保護被關掉', '', notify=True, advice='打開 Windows 安全性 › 病毒與威脅防護 › 即時保護')
        if hd.get('tamper') == 'False':
            add('harden_tamper', 'harden', 'warn', 'Defender 防竄改保護沒開', '惡意程式可以直接關掉防毒。', notify=True, advice='Windows 安全性 › 病毒與威脅防護設定 › 防竄改保護 打開')
        if hd.get('sig_age_days') not in (None, '', '0', '1', '2'):
            add('harden_sig', 'harden', 'warn', '病毒碼 %s 天沒更新' % hd.get('sig_age_days'), '', notify=True)
        if hd.get('driver_blocklist') == '0':
            add('harden_drv', 'harden', 'warn', '易受攻擊驅動程式封鎖清單被關閉', '2026 常見「自帶漏洞驅動(BYOVD)」關掉防毒的手法。', noscore=True)
        if hd.get('hvci') != '1':
            add('harden_hvci', 'harden', 'info', '建議：核心隔離「記憶體完整性」未開啟', '可擋惡意驅動程式；少數舊驅動/遊戲反作弊可能不相容，先確認再開。', noscore=True,
                advice='Windows 安全性 › 裝置安全性 › 核心隔離 › 記憶體完整性（自行決定，本工具不自動改）')
        if hd.get('lsa_ppl') not in ('1', '2'):
            add('harden_lsa', 'harden', 'info', '建議：LSA 保護未開啟', '可防止密碼被從記憶體偷走。', noscore=True)
        if hd.get('smb1') == '1':
            add('harden_smb1', 'harden', 'warn', 'SMBv1 舊協定開著（WannaCry 用的）', '', notify=True)
    # ---------- hosts 內容檢查
    hl = snap['hosts']
    for dom in (ioc_domains if (d.get('hosts') or {}).get('sha256') else []):
        if not any(re.match(r'^(0\.0\.0\.0|127\.0\.0\.1)\s+' + re.escape(dom) + r'\b', x) for x in hl):
            add('ioc_hosts_' + dom, 'hosts', 'alert', '已封鎖的惡意網站封鎖消失：' + dom,
                'hosts 檔裡原本把這個網站封到 0.0.0.0，現在不見了 → 可能有東西改回去。', notify=True)
    for x in hl:
        parts = x.split()
        if len(parts) >= 2 and parts[0] not in ('0.0.0.0', '127.0.0.1', '::1', '::'):
            add('hosts_redirect_' + parts[1], 'hosts', 'alert', 'hosts 把網站導到其他 IP：' + x,
                '實際案例：惡意程式把 hosts 改成指向自己的伺服器。', notify=True)

    # ---------- 排程工作可疑內容
    for t in _as_list(d.get('tasks')):
        act = t.get('act') or ''
        if own.search(act) or own.search(t.get('key', '')):
            continue
        for pat, why in SUSPICIOUS_ACT:
            if re.search(pat, act):
                lvl = 'alert' if (t.get('state') != 'Disabled') else 'warn'
                add('task_sus_' + t['key'], 'tasks', lvl, '可疑排程：' + t['key'], '%s\n動作：%s\n作者：%s　建立：%s　狀態：%s' % (
                    why, act[:400], t.get('author') or '?', t.get('date') or '?', t.get('state')), notify=True,
                    advice='確認不是自己裝的軟體 → 停用、備份後刪除。')
                break
    for a in _as_list(d.get('autostart')):
        cmd = a.get('cmd') or ''
        if own.search(cmd):
            continue
        for pat, why in SUSPICIOUS_ACT:
            if re.search(pat, cmd):
                add('auto_sus_' + a['key'], 'autostart', 'alert', '可疑開機啟動：' + a['key'], why + '\n' + cmd[:400], notify=True)
                break

    # ---------- v1.2.0 ClickFix：Win+R / 檔案總管網址列 被貼過可疑指令
    seen_ok = set(_as_list(((base or {}).get('snap') or {}).get('clickfix')))
    for x in _as_list(d.get('runmru')):
        cmd = x.split('|', 1)[-1]
        if x in seen_ok:
            continue
        if CLICKFIX.search(cmd) and not own.search(cmd.replace('/', '\\')):
            add('clickfix_' + _fp(x), 'clickfix', 'alert', 'Win+R 執行過可疑指令（ClickFix「貼上指令驗證」手法）',
                cmd[:400] + '\n這是網頁騙人按 Win+R 貼上執行的典型手法。', notify=True,
                advice='不是你自己打的 → 立刻斷網排查、改密碼；是你自己的 → python secguard.py accept clickfix。')
    # ---------- v1.2.0 瀏覽器政策：被設定代理或強制安裝擴充功能（惡意程式常用）
    bp = d.get('browser_policy') or {}
    for k, v in bp.items():
        if k in (((base or {}).get('snap') or {}).get('browser') or {}):
            continue
        if re.search(r'Proxy', k):
            add('browser_proxy_' + k, 'browser', 'alert', '瀏覽器被政策強制設定代理：' + k, str(v)[:300], notify=True,
                advice='不是你設的 → 流量可能被攔截，移除該瀏覽器政策。')
        elif 'ForceExt' in k:
            add('browser_ext_' + k, 'browser', 'warn', '瀏覽器被強制安裝擴充功能：' + str(v)[:120], k, notify=True,
                advice='強制安裝的擴充功能使用者無法移除，常被用來偷 cookie/密碼。')
    # ---------- v1.2.0 Defender 設定被改／抓到威脅（事件紀錄，近 35 天、在「已確認」之後）
    ack = ((base or {}).get('ack') or {}).get('defevents') or (base or {}).get('created') or ''
    dets = {}
    for ev in _as_list(d.get('def_events')):
        if str(ev.get('time', '')) <= ack:
            continue
        eid = ev.get('id')
        if eid in (1116, 1117, 1118, 1119):
            # v1.4.0：同一次偵測（1116 偵測到＋1117 已處理）合成一筆再分診，不再一個事件一筆警報
            key = ev.get('det') or (re.search(r'threatid=(\d+)', str(ev.get('msg', ''))) or [None, ''])[1] + '|' + str(ev.get('time', ''))[:13]
            dets.setdefault(key, []).append(ev)
            continue
        if eid == 5007:
            ttl, lvl = 'Defender 設定被修改（排除清單／關閉防護）', 'alert'
        else:
            ttl, lvl = 'Defender 防護被關閉（事件 %s）' % eid, 'alert'
        add('defev_%s' % ev.get('rec'), 'defevents', lvl, '%s　%s' % (ttl, ev.get('time')), ev.get('msg', ''), notify=True,
            advice='竊密程式常見第一步就是把自己加進 Defender 排除清單。不是你改的 → 立即排查；確認沒事 → python secguard.py accept defevents。')
    for key, evs in dets.items():
        t = triage_defender(evs, own_path)
        n0 = len(F)
        add('defdet_%s' % min(int(e.get('rec') or 0) for e in evs), 'defevents', t['level'], t['title'], t['detail'],
            notify=(t['level'] != 'info'), advice=t['advice'], data=[t['verdict'], key])
        if len(F) > n0:
            F[-1]['verdict'] = t['verdict']
            if t['verdict'] == 'own_fp':
                F[-1]['auto'] = True          # 自動分診完成：資安中心的「自動處理紀錄」會記一筆
                F[-1]['auto_note'] = '被擋的指令：' + OWN_AGENT_PREFIX.sub('', t['cmd']).strip()[:200]

    # ---------- v1.2.1 Defender 被群組原則關閉（惡意程式常寫 Policies\Windows Defender 的 Disable* 值）
    for k, v in (d.get('def_policy') or {}).items():
        name = k.split('\\')[-1]
        if re.match(r'(?i)^(Disable\w*|DisableAntiSpyware|DisableAntiVirus)$', name) and str(v).strip() == '1':
            add('defpol_' + name, 'defender', 'alert', 'Defender 被群組原則關閉：' + name + ' = 1',
                '登錄位置 HKLM\\SOFTWARE\\Policies\\Microsoft\\Windows Defender' + k.rsplit('\\', 1)[0] +
                '\n目前若「竄改防護」開著會被忽略；一旦竄改防護被關，這個設定就會讓防毒失效。家用電腦正常不會有這個值。', notify=True,
                advice='確認不是公司/學校管理的電腦 → 以系統管理員刪除這個原則值（先匯出備份）。')
        elif re.search(r'(?i)SubmitSamplesConsent|SpynetReporting', name) and str(v).strip() in ('0', '2'):
            add('defpol_' + name, 'defender', 'warn', 'Defender 雲端保護/樣本提交被原則降低：%s = %s' % (name, v), k, notify=False)

    # ---------- 已知 IOC
    for p in _as_list(d.get('ioc')):
        add('ioc_dir', 'ioc', 'alert', '已知惡意程式資料夾出現', p + '\n代表還有其他入口，要重新排查。', notify=True)

    # ---------- 異常連線數
    for c in _as_list(d.get('conn_top')):
        if c.get('pid') and c.get('count', 0) >= CONN_ALERT:
            add('conn_%s' % (c.get('name') or c.get('pid')), 'network', 'alert',
                '%s 開了 %s 條連線（異常大量）' % (c.get('name'), c.get('count')),
                '路徑：%s　PID %s。實際案例：惡意 node 開了約 6000 條。' % (c.get('path') or '（無權限讀取，可能是管理員行程）', c.get('pid')), notify=True)

    # ---------- 動態埠
    dp = d.get('dynport') or {}
    if dp and dp.get('start') and (dp.get('start') != 49152 or dp.get('num') != 16384):
        add('dynport', 'network', 'warn', '臨時連接埠範圍被改了：從 %s 開始共 %s 個' % (dp.get('start'), dp.get('num')),
            '10/22 已修為 49152 起 16384 個；被改回小範圍會跟本機服務搶埠。', notify=True)

    # ---------- Defender / UAC / 防火牆 / RDP
    df = d.get('defender') or {}
    if df:
        if not df.get('rtp') or not df.get('av'):
            add('def_off', 'defender', 'alert', 'Defender 即時防護被關掉了', json.dumps(df, ensure_ascii=False), notify=True)
        if df.get('sig_age', 0) > 3:
            add('def_sig', 'defender', 'warn', 'Defender 病毒碼 %s 天沒更新' % df.get('sig_age'), '', notify=False)
        if df.get('full_age', 0) > 30 and df.get('quick_age', 0) > 7:
            add('def_scan', 'defender', 'info', 'Defender 很久沒掃描（快速 %s 天／完整 %s 天）' % (df.get('quick_age'), df.get('full_age')))
    for th in _as_list(d.get('threats')):
        add('threat_' + str(th.get('id')), 'defender', 'alert', 'Defender 近 7 天抓到威脅（%s）' % th.get('time'), th.get('res', '')[:400], notify=True)
    if d.get('uac') == 0:
        add('uac_off', 'system', 'alert', 'UAC（使用者帳戶控制）被關掉了', '任何程式都能直接拿到管理員權限。', notify=True)
    fw = d.get('firewall') or {}
    if fw and not any(fw.values()):
        add('fw_off', 'firewall', 'info', 'Windows 防火牆三個設定檔全部關閉',
            '目前 Domain/Private/Public 都是關的。開啟前先確認你的區網服務會不會被擋；本工具只提醒、不自動開。', notify=False,
            advice='先列出需要放行的埠，再開啟防火牆。')
    if d.get('rdp_deny') == 0:
        add('rdp_on', 'system', 'info', '遠端桌面（RDP）是開啟的', '沒在用的話建議關掉。')

    errs = _as_list(d.get('errors'))
    if errs:
        add('collector_err', 'system', 'info', '有 %d 項資料這輪沒讀到（下一輪會再試）' % len(errs), '\n'.join(e[:200] for e in errs))

    # ---------- 管理員輔助（Defender 排除清單、隱藏排程）
    af = _load(_admin_facts_path(), None)
    safe = os.path.exists(ADMIN_FACTS_SAFE)
    if af and not safe:
        add('admin_helper_old', 'system', 'warn', '管理員輔助還裝在舊位置：系統最高權限會去執行一支一般程式就改得到的腳本',
            '任何程式只要改那支腳本，下次排程執行時就拿到系統最高權限。新版把腳本與結果放進只有管理員能寫的 %ProgramData%\\OhmSecGuard。',
            advice='以系統管理員重新執行安裝腳本一次（會跳 UAC）')
    if safe:
        try:
            h = lambda p: hashlib.sha256(open(p, 'rb').read()).hexdigest()
            if h(os.path.join(ADMIN_DIR, 'admin_collect.ps1')) != h(ADMIN_SRC):
                add('admin_helper_diff', 'system', 'info', '管理員輔助腳本與原始檔內容不同（有新版還沒安裝，或其中一邊被改過）',
                    '受保護位置：%s\\admin_collect.ps1　原始檔：%s' % (ADMIN_DIR, ADMIN_SRC), noscore=True, advice='確認原始檔是你要的版本後，重新執行安裝腳本')
        except OSError:
            pass
        if af and _age_hours(str(af.get('ts', ''))) > 24 * 4:
            add('admin_helper_stale', 'system', 'warn', '管理員輔助 %d 天沒有回報（排程可能停了）' % (_age_hours(str(af.get('ts', ''))) / 24), '', advice='重新執行安裝腳本')
        pt = _priv_tasks(_as_list((af or {}).get('priv_user_tasks')), _as_list(d.get('tasks')))
        if pt:
            add('priv_user_tasks', 'harden', 'info', pt[0],
                pt[1] + '\n這些檔案被改掉，改的人就拿到該排程的權限。能不用最高權限就不要用；一定要用就把檔案放進受保護的資料夾。',
                noscore=True, advice='逐一確認是否真的需要最高權限；已停用又用不到的可以刪掉')
    if af:
        for ex in _as_list(af.get('excl_path')) + _as_list(af.get('excl_process')) + _as_list(af.get('excl_ext')):
            ex = _clean(str(ex))
            if not ex:
                continue
            exists = os.path.exists(ex) if re.match(r'^[A-Za-z]:\\', ex) else None
            danger = re.search(r'(?i)^(c:\\windows(\\system32)?\\?|c:\\|powershell(\.exe)?|cmd(\.exe)?|node(\.exe)?|\.exe|\.ps1|\.js)$', ex)
            lvl = 'alert' if danger else 'warn'
            add('excl_' + ex, 'admin', lvl, 'Defender 排除清單：' + ex,
                ('這個路徑已經不存在。' if exists is False else '') + ('這種排除等於讓防毒對大範圍失明。' if danger else '確認是自己加的；不需要就移除。'),
                notify=bool(danger))
        for t in _as_list(af.get('hidden_tasks')):
            add('hidden_task_' + str(t), 'admin', 'alert', '隱藏排程（安全描述被刪，工作排程器看不到）：' + str(t),
                'Tarrask 等惡意程式的隱藏手法：排程照跑但清單裡看不到。', notify=True, advice='用管理員權限查它跑什麼（HiddenTaskHunter 等工具）並隔離。')
        for w in _as_list(af.get('wmi_persist')):
            if re.search(r'(?i)SCM Event Log Consumer|BVTConsumer', str(w)):
                continue
            add('wmi_' + _fp(w), 'admin', 'alert', 'WMI 事件訂閱常駐（無檔案型後門常用）', str(w)[:400], notify=True)
        sh = _as_list(af.get('shadows'))
        if sh:
            # v1.4.0：不再只數個數，改看「是誰建的」（VSS 事件帶呼叫的程式）。快速巡檢沒有這份資料時沿用上次完整巡檢的。
            vss = d.get('vss_events')
            if vss is None:
                vss = ((_load(REPORT, {}) or {}).get('raw') or {}).get('vss_events')
            ok_, bad_, unk_ = triage_shadows(sh, vss)
            if bad_:
                add('shadows_bad', 'admin', 'alert', '有腳本／命令列工具自己建立磁碟陰影複製（%d 次）' % len(bad_), '\n'.join(bad_[-12:]) +
                    '\n陰影複製可以繞過鎖定，讀到瀏覽器的密碼／cookie 資料庫；實際案例：竊密程式每 1～2 天建一次。', notify=True,
                    advice='不是你自己跑的備份工具 → 查出是哪支程式並停用')
            if len(unk_) >= 4:
                add('shadows', 'admin', 'warn', '近 35 天有 %d 個磁碟陰影複製查不到是誰建的' % len(unk_), '、'.join(unk_[-12:]) +
                    ('\n另有 %d 個確認是 Windows 自己建的（系統還原／更新）。' % len(ok_) if ok_ else '') +
                    '\n若不是系統還原點或備份軟體造成的要查。', notify=True)
            elif ok_ and not bad_:
                add('shadows_ok', 'admin', 'info', '近 35 天 %d 個磁碟陰影複製都是 Windows 自己建的（系統還原／更新）' % len(ok_),
                    '\n'.join(ok_[-12:]), noscore=True, advice='不用處理')
                if F and F[-1]['id'] == 'shadows_ok':
                    F[-1]['auto'] = True
    else:
        add('admin_helper', 'system', 'info', '管理員輔助還沒裝（看不到 Defender 排除清單）',
            '以系統管理員執行 install_admin_ADMIN.ps1 一次 → 之後每月由 SYSTEM 只讀抓排除清單/隱藏排程/WMI/陰影複製。')

    return F, snap


# ------------------------------------------------------------------ extras shown on page
def extras():
    return {}


# ------------------------------------------------------------------ notify (deduped by fingerprint)
def _cfg():
    return _load(CONFIG, {})


def _toast(title, body):
    """Windows 原生通知（不需安裝模組）。config.json 的 notify 可設 "none" 關閉，或設成自訂指令（{title}/{body} 會被替換）。"""
    mode = _cfg().get('notify', 'toast')
    if mode == 'none':
        return
    if mode != 'toast':
        subprocess.Popen(mode.replace('{title}', title).replace('{body}', body), shell=True, creationflags=NOWIN)
        return
    esc = lambda t: (t or '').replace('&', '&amp;').replace('<', '&lt;').replace('>', '&gt;').replace("'", "''")
    ps = ("[Windows.UI.Notifications.ToastNotificationManager, Windows.UI.Notifications, ContentType = WindowsRuntime] > $null;"
          "$x = [Windows.Data.Xml.Dom.XmlDocument, Windows.Data.Xml.Dom.XmlDocument, ContentType = WindowsRuntime]::new();"
          "$x.LoadXml('<toast><visual><binding template=\"ToastGeneric\"><text>%s</text><text>%s</text></binding></visual></toast>');"
          "[Windows.UI.Notifications.ToastNotificationManager]::CreateToastNotifier('Windows PowerShell').Show([Windows.UI.Notifications.ToastNotification]::new($x))"
          % (esc(title), esc(body)))
    subprocess.run(['powershell.exe', '-NoProfile', '-NonInteractive', '-Command', ps], capture_output=True, timeout=60, creationflags=NOWIN)


def _notify(findings):
    sent = []
    state = _load(NOTIFIED, {})
    live = {f['id'] for f in findings}
    for f in findings:
        if not f.get('notify') or f['level'] not in ('warn', 'alert'):
            continue
        if state.get(f['id']) == f['fp']:
            continue
        try:
            _toast('電腦資安：' + f['title'], ((f.get('detail') or '').split('\n')[0][:160]) + (('\n建議：' + f['advice']) if f.get('advice') else ''))
            state[f['id']] = f['fp']
            sent.append(f['id'])
        except Exception as e:
            _event('notify_error', id=f['id'], err=repr(e))
    # 問題消失 → 清掉狀態（之後再出現會再通知一次）
    for k in list(state):
        if k not in live:
            state.pop(k)
    _save(NOTIFIED, state)
    return sent


# ------------------------------------------------------------------ main ops
def _extend_baseline(base, snap, d):
    """新版本新增的類別（瀏覽器政策、根憑證）第一次看到時直接記為基準；clickfix 例外（要你確認才算正常）。"""
    errs = ' '.join(_as_list(d.get('errors')))
    added = []
    for cat in ('browser', 'rootcert', 'persist'):
        if cat not in base.get('snap', {}) and cat in snap and (cat + ':') not in errs and (cat + 's:') not in errs:
            base['snap'][cat] = snap[cat]
            added.append(cat)
    if added:
        base['updated'] = _now()
        _save(BASELINE, base)
        _event('baseline_extended', cats=added)


def _packaged():
    """是否跑在 Claude 桌面版等 MSIX 封裝容器裡（HKCU/AppData 被虛擬化，讀到的不是真的）。"""
    try:
        import ctypes
        n = ctypes.c_uint32(0)
        rc = ctypes.windll.kernel32.GetCurrentPackageFullName(ctypes.byref(n), None)
        if rc != 15700:  # APPMODEL_ERROR_NO_PACKAGE → 本身有封裝身分
            return True
    except Exception:
        pass
    # 2026-10-22 實測：Claude 桌面版底下開的子孫程式沒有封裝身分，但 HKCU/AppData 照樣被虛擬化 → 看祖先有沒有 WindowsApps 裡的程式
    try:
        import psutil
        p = psutil.Process().parent()
        for _ in range(12):
            if p is None:
                break
            exe = (p.exe() or '').lower()
            if '\\windowsapps\\' in exe:
                return True
            p = p.parent()
    except Exception:
        pass
    return False


def _escape_and_rerun(argv):
    """在封裝容器裡被叫到時，自動改用 WMI 在容器外重跑同一指令（避免讀到假的登錄、把基準線弄髒）。"""
    out = os.path.join(DATA, 'escaped_%d.txt' % os.getpid())
    py = sys.executable.replace('pythonw.exe', 'python.exe')
    cmdline = 'conhost.exe --headless cmd.exe /c "set PYTHONIOENCODING=utf-8&& "%s" "%s" %s --escaped > "%s" 2>&1 & echo __SECGUARD_DONE__>> "%s""' % (
        py, os.path.abspath(__file__), ' '.join(argv[1:]), out, out)
    ps = "$r = Invoke-CimMethod Win32_Process -MethodName Create -Arguments @{CommandLine='%s'; CurrentDirectory='%s'}; $r.ProcessId" % (
        cmdline.replace("'", "''"), HERE)
    subprocess.run(['powershell.exe', '-NoProfile', '-NonInteractive', '-Command', ps], capture_output=True, timeout=60, creationflags=NOWIN)
    t_end = time.time() + 300
    txt = ''
    while time.time() < t_end:
        time.sleep(2)
        try:
            txt = open(out, encoding='utf-8', errors='replace').read()
        except OSError:
            continue
        if '__SECGUARD_DONE__' in txt:
            break
    try:
        os.remove(out)
    except OSError:
        pass
    txt = txt.replace('__SECGUARD_DONE__', '').rstrip() + '\n'
    sys.stdout.write(txt)
    return 0


def _escaped_running(out):
    try:
        p = subprocess.run(['powershell.exe', '-NoProfile', '-NonInteractive', '-Command',
                            "(Get-CimInstance Win32_Process -Filter \"Name='cmd.exe'\" | Where-Object { $_.CommandLine -like '*%s*' }).Count" % os.path.basename(out)],
                           capture_output=True, timeout=30, creationflags=NOWIN)
        return (p.stdout.decode(errors='replace').strip() or '0') != '0'
    except Exception:
        return False


def scan(do_notify=True):
    os.makedirs(DATA, exist_ok=True)
    t0 = time.time()
    d = collect()
    base = _load(BASELINE, None)
    findings, snap = analyse(d, base)
    if not base:
        base = dict(created=_now(), updated=_now(), snap=snap, note='第一次巡檢自動建立；之後可逐類 accept 接受為新基準')
        _save(BASELINE, base)
        _event('baseline_created')
    else:
        _extend_baseline(base, snap, d)
        _auto_accept_roots(base, findings, snap)
        _auto_accept_items(base, findings)
        # 觀察名單第一次看到時，把當下的樣子（指令／簽章／權限）記下來，之後拿來比
        wo = [f['watch_obs'] for f in findings if f.get('watch_obs')]
        for o in wo:
            base.setdefault('watch', {}).setdefault(o['cat'], {}).setdefault(o['key'], {})['obs'] = o['obs']
        if wo:
            base['updated'] = _now()
            _save(BASELINE, base)
    order = {'alert': 0, 'warn': 1, 'info': 2, 'ok': 3}
    findings.sort(key=lambda f: (order.get(f['level'], 9), f['cat']))
    sent = _notify(findings) if do_notify else []
    counts, score = _score(findings)
    prev = _load(REPORT, {})
    rep = dict(version=VERSION, ts=_now(), took=round(time.time() - t0, 1), score=score, counts=counts, findings=findings,
               raw=dict(proxy=d.get('proxy'), winhttp=d.get('winhttp'), env_proxy=d.get('env_proxy'), tool_proxy=d.get('tool_proxy'),
                        dns=d.get('dns'), firewall=d.get('firewall'), defender=d.get('defender'), dynport=d.get('dynport'),
                        hosts=(d.get('hosts') or {}), conn_top=d.get('conn_top'), uac=d.get('uac'), rdp_deny=d.get('rdp_deny'),
                        tasks_n=len(_as_list(d.get('tasks'))), timing=d.get('timing'),
                        browser_policy=d.get('browser_policy'), def_policy=d.get('def_policy'), rootcerts_n=len(_as_list(d.get('rootcerts'))),
                        runmru_n=len(_as_list(d.get('runmru'))), def_events_n=len(_as_list(d.get('def_events'))),
                        admin=_load(_admin_facts_path(), None), autostart=d.get('autostart'), errors=d.get('errors'),
                        persist_extra=d.get('persist_extra'), hardening=d.get('hardening'), rootcert_events=d.get('rootcert_events'), vss_events=d.get('vss_events')),
               baseline=dict(created=base.get('created'), updated=base.get('updated'), accepted=base.get('accepted', {})),
               admin_helper=os.path.exists(_admin_facts_path()), extras=extras(), notified=sent)
    _save(REPORT, rep)
    if [f['id'] for f in prev.get('findings', [])] != [f['id'] for f in findings]:
        _event('findings_changed', counts=counts, ids=[f['id'] for f in findings if f['level'] != 'info'])
    return rep


def quick_scan():
    """網路重新連線時跑：只查 Proxy/WinHTTP/環境變數/工具代理/hosts（約 3 秒），結果併進 report.json。"""
    os.makedirs(DATA, exist_ok=True)
    t0 = time.time()
    d = collect(quick=True)
    base = _load(BASELINE, None)
    if not base:
        return scan()
    fq, qsnap = analyse(d, base)
    fq = [f for f in fq if f['cat'] in QUICK_CATS]
    _auto_accept_roots(base, fq, qsnap)
    rep = _load(REPORT, None)
    if not rep:
        return scan()
    keep = [f for f in rep.get('findings', []) if f['cat'] not in QUICK_CATS]
    allf = fq + keep
    order = {'alert': 0, 'warn': 1, 'info': 2, 'ok': 3}
    allf.sort(key=lambda f: (order.get(f['level'], 9), f['cat']))
    sent = _notify(allf)
    counts, score = _score(allf)
    rep.update(findings=allf, counts=counts, score=score,
               quick_ts=_now(), quick_took=round(time.time() - t0, 1), notified=sent)
    for k in ('proxy', 'winhttp', 'env_proxy', 'tool_proxy', 'hosts', 'browser_policy', 'rootcerts', 'rootcert_meta', 'rootcert_events', 'runmru', 'def_events'):
        if d.get(k) is not None:
            rep.setdefault('raw', {})[k] = d.get(k)
    _save(REPORT, rep)
    _event('quick', counts=counts)
    return rep


def watch(cat, key, note='', remove=False, keep=False):
    """把一個排程／開機啟動項列入觀察（還不確定要不要留）：不扣分、不重複通知，指令／簽章／權限有變化才提醒。"""
    if cat not in ('tasks', 'autostart'):
        raise ValueError('觀察名單只支援 tasks（排程）與 autostart（開機啟動）')
    base = _load(BASELINE, None) or dict(created=_now(), snap={})
    wl = base.setdefault('watch', {}).setdefault(cat, {})
    if remove:
        wl.pop(key, None)
    elif keep:      # v1.5.1 已決定保留：留在名單裡繼續比對，但不再當成待決定的事；重新執行＝接受現在的樣子
        e = wl.setdefault(key, dict(since=_now()))
        e.update(keep=True, decided=_now())
        e.pop('obs', None)
        if note:
            e['note'] = note[:200]
    else:
        wl[key] = dict(since=_now(), note=note[:200])      # 重新執行＝以現在的樣子重新開始觀察
    base['updated'] = _now()
    _save(BASELINE, base)
    _event('unwatch' if remove else ('keep' if keep else 'watch'), cat=cat, key=key, note=note)
    return dict(ok=True, cat=cat, key=key, watching=not remove, keep=bool(keep and not remove))


def accept(cat):
    base = _load(BASELINE, None)
    d = collect()
    snap = snapshot(d)
    if not base:
        base = dict(created=_now(), snap={})
    if cat == 'defevents':
        base.setdefault('ack', {})['defevents'] = _now()
    elif cat == 'all':
        base['snap'] = snap
        base.setdefault('ack', {})['defevents'] = _now()
    else:
        if cat not in snap:
            raise ValueError('未知類別：' + cat)
        base['snap'][cat] = snap[cat]
    base['updated'] = _now()
    base.setdefault('accepted', {})[cat] = _now()
    _save(BASELINE, base)
    _event('accept', cat=cat)
    return dict(ok=True, cat=cat)


def _refresh_wininet():
    try:
        import ctypes
        w = ctypes.windll.wininet
        w.InternetSetOptionW(0, 39, 0, 0)  # INTERNET_OPTION_SETTINGS_CHANGED
        w.InternetSetOptionW(0, 37, 0, 0)  # INTERNET_OPTION_REFRESH
    except Exception:
        pass


def fix(action):
    """只在你親手下指令時執行。改前先備份到 secguard_data\\backups\\。"""
    import winreg
    KEY = r'Software\Microsoft\Windows\CurrentVersion\Internet Settings'
    names = ('ProxyEnable', 'ProxyServer', 'ProxyOverride', 'AutoConfigURL', 'AutoDetect')
    os.makedirs(BACKUPS, exist_ok=True)
    cur = {}
    with winreg.OpenKey(winreg.HKEY_CURRENT_USER, KEY, 0, winreg.KEY_READ) as k:
        for n in names:
            try:
                cur[n] = winreg.QueryValueEx(k, n)
            except FileNotFoundError:
                cur[n] = None
    bk = os.path.join(BACKUPS, 'proxy_%s.json' % time.strftime('%Y%m%d_%H%M%S'))
    _save(bk, {n: (list(v) if v else None) for n, v in cur.items()})
    if action == 'disable_proxy':
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, KEY, 0, winreg.KEY_SET_VALUE) as k:
            winreg.SetValueEx(k, 'ProxyEnable', 0, winreg.REG_DWORD, 0)
    elif action == 'restore_proxy':
        base = _load(BASELINE, None)
        bp = ((base or {}).get('snap') or {}).get('proxy')
        if not bp:
            raise ValueError('沒有 Proxy 基準線可還原')
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, KEY, 0, winreg.KEY_SET_VALUE) as k:
            winreg.SetValueEx(k, 'ProxyEnable', 0, winreg.REG_DWORD, int(bp.get('ProxyEnable') or 0))
            for n in ('ProxyServer', 'ProxyOverride', 'AutoConfigURL'):
                v = bp.get(n) or ''
                if v:
                    winreg.SetValueEx(k, n, 0, winreg.REG_SZ, v)
                else:
                    try:
                        winreg.DeleteValue(k, n)
                    except FileNotFoundError:
                        pass
    else:
        raise ValueError('未知修復動作：' + action)
    _refresh_wininet()
    _event('fix', action=action, backup=bk)
    return dict(ok=True, action=action, backup=bk)


def write_html():
    """把 report.json 轉成一頁可直接開的 report.html（不需伺服器）。"""
    import html as H
    r = _load(REPORT, None) or scan(do_notify=False)
    col = {'alert': '#ef7d7d', 'warn': '#e7b96a', 'info': '#8db6d6'}
    rows = ''.join('<div class="f" style="border-left-color:%s"><b>[%s] %s</b><pre>%s</pre>%s</div>' % (
        col.get(f['level'], '#888'), f['level'].upper(), H.escape(f['title']), H.escape(f.get('detail') or ''),
        ('<p class="a">→ %s</p>' % H.escape(f['advice'])) if f.get('advice') else '') for f in r.get('findings', [])) or '<p class="ok">✓ 沒有任何發現</p>'
    page = ('<!doctype html><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>OhmSecGuard report</title>'
            '<style>body{margin:0;background:#0b0d12;color:#ece7dc;font:14px/1.6 system-ui,"Noto Sans TC",sans-serif}main{max-width:900px;margin:auto;padding:24px 16px}'
            'h1{font-weight:600}.s{font-size:44px;color:#d5bd8c}.f{background:#141823;border-left:4px solid;border-radius:10px;padding:12px 16px;margin:10px 0}'
            'pre{white-space:pre-wrap;color:#a9a59c;margin:6px 0 0;font:12px/1.5 Consolas,monospace}.a{color:#d5bd8c;margin:6px 0 0}.ok{color:#8fc8b2}</style>'
            '<main><h1>OhmSecGuard <small style="color:#a9a59c;font-size:14px">%s · v%s</small></h1><div class="s">%s</div>%s</main>') % (
        H.escape(r.get('ts', '')), H.escape(r.get('version', '')), r.get('score', ''), rows)
    out = os.path.join(DATA, 'report.html')
    with open(out, 'w', encoding='utf-8') as f:
        f.write(page)
    return out


def main(argv):
    cmd = argv[1] if len(argv) > 1 else 'scan'
    if cmd in ('scan', 'quick', 'accept', 'fix', 'rebaseline', 'watch', 'unwatch', 'keep') and '--escaped' not in argv and _packaged():
        return _escape_and_rerun(argv)
    argv = [a for a in argv if a != '--escaped']
    if cmd == 'scan':
        r = scan(do_notify='--no-notify' not in argv)
        if '--print' in argv:
            print('score', r['score'], r['counts'], 'took', r['took'], 's', 'notified', r['notified'])
            for f in r['findings']:
                print('[%s] %s | %s' % (f['level'], f['id'], f['title']))
    elif cmd == 'quick':
        r = quick_scan()
        if '--print' in argv:
            print('quick', r.get('quick_ts'), r['counts'], [f['id'] for f in r['findings']])
    elif cmd == 'accept':
        print(json.dumps(accept(argv[2]), ensure_ascii=False))
    elif cmd in ('watch', 'unwatch', 'keep'):      # watch tasks "\\某排程" "備註"；keep＝已決定保留
        print(json.dumps(watch(argv[2], argv[3], ' '.join(a for a in argv[4:] if a != '--escaped'), remove=(cmd == 'unwatch'), keep=(cmd == 'keep')), ensure_ascii=False))
    elif cmd == 'fix':
        print(json.dumps(fix(argv[2]), ensure_ascii=False))
    elif cmd == 'html':
        print(write_html())
    elif cmd == 'rebaseline':
        print(json.dumps(accept('all'), ensure_ascii=False))
    else:
        print(__doc__)


if __name__ == '__main__':
    import faulthandler
    os.makedirs(DATA, exist_ok=True)
    _hang_log = open(os.path.join(DATA, 'hang_trace.txt'), 'w', encoding='utf-8')
    faulthandler.dump_traceback_later(int(os.environ.get('SECGUARD_HANG_SEC') or 200), exit=False, file=_hang_log)  # 卡住時自動留下堆疊
    try:
        main(sys.argv)
    except Exception as e:
        _event('error', err=repr(e))
        raise
