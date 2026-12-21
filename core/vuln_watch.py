# -*- coding: utf-8 -*-
"""
OhmShield · Vuln Watch — 「我們實際在跑的軟體，有沒有中已知漏洞？」每天自動回答，並在安全範圍內自動修補。
Daily answer to "is anything we actually run affected by a known vulnerability?" — plus safe auto-patching.

  1. Inventory: pip packages of the exposed Python (+ other interpreters / .venv under scan_root),
     npm packages from package-lock.json under scan_root, binaries (Node.js, cloudflared, Git, Python,
     Chrome, OS) and server software that should NOT be there (PHP / Apache / Nginx / XAMPP).
  2. OSV.dev batch lookup (PyPI / npm / Go) → known vulns + fixed versions.
  3. CISA KEV (Known Exploited Vulnerabilities) entries added in the last 30 days matching products you have.
  4. Writes vuln_watch.json (dashboard.html reads it).
  5. patch: upgrades vulnerable packages of the *exposed* interpreter one at a time with --no-deps,
     only within the same major version, after a pip-freeze backup; import test + `pip check` diff per
     package, rolls back that package on any new conflict, and a final safety net restores anything else
     that changed. Cross-major / core packages are listed as "needs review" and never touched.

  6. Verified floors (1.5.0): a version that was patched and verified here becomes that package's floor. If another
     install silently drags it back down (pip does this whenever a newly installed package declares an upper bound),
     the next patch run restores the floor — even across a major version, because that exact version already ran
     here — and names what pulled it down. Packages complaining about the restored version are import-tested first.
  7. Prioritisation (1.5.0): CISA KEV by CVE id + FIRST EPSS exploit probability + severity → fix now / soon / later.
     KEV hits on binaries are checked against NVD version ranges so an already-updated browser is not reported.

  python vuln_watch.py run [--patch] [--no-notify]
  python vuln_watch.py patch [--dry]
  python vuln_watch.py floor [<package> <version> [note]]     # list floors / mark a version as verified by hand
  python vuln_watch.py why <package>                          # when was it installed, and what came in with it
  python vuln_watch.py ack-restart [note]                     # affected services were restarted: clear the "restart to take effect" hint
  python vuln_watch.py show
Standard library only. MIT License.
"""
import sys, os, re, json, glob, time, datetime, subprocess, urllib.request, collections

VERSION = "1.6.0"
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
from shield_common import CFG, Lock, log_action   # 設定、鎖、自動處理紀錄（兩個入口共用）
_abs = lambda p: p
ROOT = CFG.get("scan_root", "")                                    # 掃 .venv / package-lock.json 的根目錄（空＝不掃）
OUT = CFG["vuln_report"]
LOG = CFG.get("vuln_log") or os.path.join(CFG["_dir"], "vuln_watch.log")
CACHE = CFG.get("vuln_cache") or os.path.join(os.path.dirname(OUT), "vuln_watch_cache.json")
SYS_PY = CFG.get("exposed_python", sys.executable)                 # interpreter running your public services (auto-patched)
EXTRA_PY = CFG.get("other_pythons", [])                            # other interpreters to report on (never patched)
UA = "OhmShield-VulnWatch/1.3 (+https://github.com/junglin830/OhmShield)"
CREATE_NO_WINDOW = 0x08000000 if os.name == "nt" else 0
SKIP_DIRS = re.compile(r"[\\/](node_modules|site-packages|\.git|trash|_tmp|backup[^\\/]*)([\\/]|$)", re.I)
if CFG.get("scan_skip_regex"):   # 額外略過的大型資料夾（模型、備份…）
    SKIP_DIRS = re.compile(SKIP_DIRS.pattern[:-len(")([\\\\/]|$)")] + "|" + CFG["scan_skip_regex"] + ")([\\\\/]|$)", re.I)
SEV_RANK = {"CRITICAL": 4, "HIGH": 3, "MODERATE": 2, "MEDIUM": 2, "LOW": 1, "": 0}
FLOORS = CFG.get("verified_floors") or os.path.join(os.path.dirname(CFG["status_file"]), "verified_floors.json")
# 優先序門檻：KEV（已有人在利用）或 EPSS ≥ 0.088 且嚴重度高 → 現在修。門檻出自 Vulnerability Management Chaining（arXiv 2506.01220）
EPSS_ACT = float(CFG.get("epss_threshold", 0.088))
PRIO_RANK = {"now": 3, "soon": 2, "later": 1}
NVD_CPE = {"Chrome": r":google:chrome:", "Node.js": r":nodejs:node\.js:", "Git": r":git-scm:git:|:git_for_windows", "Python": r":python:python:",
           "cloudflared": r":cloudflare:cloudflared", "Windows": r":microsoft:windows_", "PHP": r":php:php:", "7-Zip": r":7-zip:7-zip", "WinRAR": r":rarlab:winrar"}
NVD_BUDGET = 6      # 每輪最多問 NVD 幾次（免金鑰限 30 秒 5 次，問完進快取）
KEV_MATCH = [  # (我們的元件, CISA KEV vendorProject/product 關鍵字)
    ("Node.js", r"node\.?js"), ("Python", r"\bpython\b"), ("cloudflared", r"cloudflare"), ("Git", r"^git$|\bgit\b"),
    ("Chrome", r"chrom(e|ium)"), ("Windows", r"microsoft.*windows|windows"), ("PHP", r"\bphp\b"),
    ("Apache", r"apache http"), ("Nginx", r"nginx"), ("7-Zip", r"7-zip"), ("WinRAR", r"winrar|rarlab"),
]


def now_s():
    return datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")


def log(m):
    try:
        with open(LOG, "a", encoding="utf-8") as f:
            f.write("[%s] %s\n" % (now_s(), m))
    except Exception:
        pass


def sh(args, timeout=60):
    try:
        r = subprocess.run(args, capture_output=True, timeout=timeout, creationflags=CREATE_NO_WINDOW)
        return (r.stdout or b"").decode("utf-8", "replace").strip()
    except Exception:
        return ""


def http_json(url, body=None, timeout=30):
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(url, data=data, headers={"User-Agent": UA, "Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return json.loads(r.read().decode("utf-8", "replace"))


def load(p, d):
    try:
        with open(p, encoding="utf-8") as f:
            return json.load(f)
    except Exception:
        return d


def save(p, data):
    tmp = p + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(data, f, ensure_ascii=False, indent=1)
    os.replace(tmp, p)


# ---------------- 1. 盤點 ----------------
def running_pythons():
    """exposed_python is treated as the interpreter running public services; everything else is report-only."""
    return {SYS_PY.lower(): ["exposed services"], SYS_PY.lower().replace("python.exe", "pythonw.exe"): []}


def _walk(root, depth=4):
    if not root or not os.path.isdir(root):
        return
    base = root.rstrip("\\/").count(os.sep)
    for d, dirs, files in os.walk(root):
        if SKIP_DIRS.search(d + os.sep) or d.count(os.sep) - base >= depth:
            dirs[:] = []
            continue
        yield d, dirs, files


def find_venvs():
    pys = []
    for d, dirs, files in _walk(ROOT, 4):
        for v in (".venv", "venv", "env"):
            if v in dirs:
                for exe in (os.path.join(d, v, "Scripts", "python.exe"), os.path.join(d, v, "bin", "python")):
                    if os.path.exists(exe):
                        pys.append(exe)
    return sorted(set(pys + [p for p in EXTRA_PY if os.path.exists(p)]))


def _norm(n):
    return re.sub(r"[-_.]+", "-", n).lower()


def pip_list(py):
    """用 importlib.metadata 列套件（uv 建的 venv 沒有 pip，用 pip list 會得到 0 個）"""
    code = ("import json,importlib.metadata as m\n"
            "r={}\n"
            "for d in m.distributions():\n"
            "  n=(d.metadata.get('Name') or '').strip()\n"
            "  if n: r[n]=d.version\n"
            "print(json.dumps(sorted(r.items())))")
    out = sh([py, "-c", code], 120)
    try:
        return [tuple(x) for x in json.loads(out.splitlines()[-1])]
    except Exception:
        return []


def npm_locks():
    locks = [os.path.join(d, "package-lock.json") for d, dirs, files in _walk(ROOT, 5) if "package-lock.json" in files]
    res = []
    for p in sorted(set(locks)):
        d = load(p, {})
        pk = {}
        for k, v in (d.get("packages") or {}).items():
            if not k or not isinstance(v, dict) or not v.get("version"):
                continue
            name = v.get("name") or k.split("node_modules/")[-1]
            pk[name] = v["version"]
        if not pk:
            for name, v in (d.get("dependencies") or {}).items():
                if isinstance(v, dict) and v.get("version"):
                    pk[name] = v["version"]
        if pk:
            res.append((p, sorted(pk.items())))
    return res


def npm_runtime_names(lock, entry_pkgs=()):
    """Node 專案裡「執行期會用到」的套件：不是純開發用的（沒有 dev 標記），加上實際在跑的那支程式（例如 wrangler 的 workerd）往下的相依。
    打包、測試工具不算對外。"""
    P = (load(lock, {}) or {}).get("packages") or {}
    nm = lambda k: (P[k].get("name") or k.split("node_modules/")[-1])
    out = {nm(k) for k, v in P.items() if k and isinstance(v, dict) and not v.get("dev")}
    todo, seen = [p for p in entry_pkgs if p], set()
    while todo:
        n = todo.pop()
        if n in seen:
            continue
        seen.add(n)
        v = P.get("node_modules/" + n) or {}
        todo += list((v.get("dependencies") or {}).keys()) + list((v.get("optionalDependencies") or {}).keys())
    return out | seen


def ver_of(args, rx=r"(\d+\.\d+(?:\.\d+)*)"):
    m = re.search(rx, sh(args, 30))
    return m.group(1) if m else ""


def binaries():
    b = {}
    b["Node.js"] = ver_of(["node", "--version"])
    cf = glob.glob(os.path.expandvars(r"%LOCALAPPDATA%\Microsoft\WinGet\Packages\Cloudflare.cloudflared*\cloudflared.exe")) if os.name == "nt" else []
    b["cloudflared"] = ver_of([cf[0], "--version"]) if cf else ver_of(["cloudflared", "--version"])
    b["Git"] = ver_of(["git", "--version"])
    b["Python"] = ver_of([SYS_PY, "--version"])
    chrome = [p for p in (r"C:\Program Files\Google\Chrome\Application\chrome.exe", r"C:\Program Files (x86)\Google\Chrome\Application\chrome.exe") if os.path.exists(p)]
    b["Chrome"] = ""
    try:
        import winreg
        for hive, key in ((winreg.HKEY_CURRENT_USER, r"Software\Google\Chrome\BLBeacon"), (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Wow6432Node\Google\Update\Clients\{8A69D345-D564-463c-AFF1-A69D9E530F96}")):
            try:
                with winreg.OpenKey(hive, key) as k:
                    b["Chrome"] = winreg.QueryValueEx(k, "version" if "BLBeacon" in key else "pv")[0]
                    break
            except OSError:
                pass
    except Exception:
        pass
    if not b["Chrome"] and chrome:
        b["Chrome"] = "已安裝"
    try:
        w = sys.getwindowsversion()
        b["Windows"] = "%d.%d.%d" % (w.major, w.minor, w.build)
        import winreg
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows NT\CurrentVersion") as k:
            b["Windows"] += ".%d" % int(winreg.QueryValueEx(k, "UBR")[0])     # 修補層級（每月更新會往上加）
    except Exception:
        b["Windows"] = ""
    # 不該存在／我們沒用的伺服器軟體：有裝就要列出
    php = sh(["where" if os.name == "nt" else "which", "php"], 15)
    b["PHP"] = ver_of(["php", "-v"]) if php and "php" in php.lower() else ""
    for name, paths in (("Apache", [r"C:\Apache24", r"C:\xampp\apache"]), ("Nginx", [r"C:\nginx"]), ("XAMPP", [r"C:\xampp"])):
        b[name] = "已安裝" if any(os.path.exists(p) for p in paths) else ""
    return b


# ---------------- 2. OSV 比對 ----------------
def osv_batch(queries):
    """queries: [(ecosystem, name, version)] → {index: [vuln ids]}"""
    hits = {}
    for i in range(0, len(queries), 900):
        chunk = queries[i:i + 900]
        body = {"queries": [{"package": {"ecosystem": e, "name": n}, "version": v} for e, n, v in chunk]}
        try:
            r = http_json("https://api.osv.dev/v1/querybatch", body, 60)
        except Exception as ex:
            log("OSV batch 失敗：%s" % ex)
            continue
        for j, res in enumerate(r.get("results", [])):
            ids = [v["id"] for v in (res.get("vulns") or [])]
            if ids:
                hits[i + j] = ids
        time.sleep(0.5)
    return hits


def osv_detail(vid, cache):
    if vid in cache and time.time() - cache[vid].get("_t", 0) < 7 * 86400:
        return cache[vid]
    try:
        d = http_json("https://api.osv.dev/v1/vulns/" + vid, None, 30)
    except Exception as ex:
        log("OSV detail 失敗 %s：%s" % (vid, ex))
        return cache.get(vid) or {"id": vid}
    sev = ((d.get("database_specific") or {}).get("severity") or "").upper()
    score = ""
    for s in d.get("severity") or []:
        if s.get("type", "").startswith("CVSS"):
            score = s.get("score", "")
    fixed = []
    for a in d.get("affected") or []:
        for rg in a.get("ranges") or []:
            for ev in rg.get("events") or []:
                if ev.get("fixed"):
                    fixed.append(ev["fixed"])
    aliases = [x for x in (d.get("aliases") or []) if x.startswith("CVE-")]
    info = {"id": vid, "cve": aliases[:2], "severity": sev, "cvss": score, "summary": (d.get("summary") or d.get("details") or "")[:200],
            "fixed": sorted(set(fixed))[-3:], "published": (d.get("published") or "")[:10], "_t": time.time()}
    cache[vid] = info
    return info


def ver_tuple(v):
    return tuple(int(x) for x in re.findall(r"\d+", v)[:4])


def pick_fixed(cur, fixed):
    """挑「高於目前版本」的最小修補版本"""
    c = ver_tuple(cur)
    cands = sorted((ver_tuple(f), f) for f in fixed if ver_tuple(f) > c)
    return cands[0][1] if cands else (fixed[-1] if fixed else "")


# ---------------- 3. CISA KEV ----------------
def kev_recent(bins, days=30):
    try:
        d = http_json("https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json", None, 60)
    except Exception as ex:
        log("KEV 失敗：%s" % ex)
        return [], "", set()
    cut = (datetime.date.today() - datetime.timedelta(days=days)).isoformat()
    have = {k for k, v in bins.items() if v}
    res = []
    allcve = {v.get("cveID") for v in d.get("vulnerabilities", []) if v.get("cveID")}
    for v in d.get("vulnerabilities", []):
        if (v.get("dateAdded") or "") < cut:
            continue
        txt = (v.get("vendorProject", "") + " " + v.get("product", "")).lower()
        for comp, rx in KEV_MATCH:
            if comp in have and re.search(rx, txt, re.I):
                res.append({"component": comp, "version": bins.get(comp, ""), "cve": v.get("cveID"), "name": v.get("vulnerabilityName", "")[:120],
                            "added": v.get("dateAdded"), "due": v.get("dueDate"), "action": (v.get("requiredAction") or "")[:160],
                            "ransomware": v.get("knownRansomwareCampaignUse", "")})
                break
    return res, d.get("catalogVersion", ""), allcve


_nvd_calls = [0]


def kev_decide(comp, ver, ranges):
    """NVD 的受影響版本範圍 vs 我們裝的版本 → affected（還沒修）／fixed（已含修補）／unknown（公告沒給範圍或分支不在清單）"""
    rx = NVD_CPE.get(comp)
    mine = [r for r in (ranges or []) if rx and re.search(rx, r[0], re.I)]
    if not mine or not re.search(r"\d", ver or ""):
        return "unknown", ""
    v = ver_tuple(ver)
    if comp == "Windows":   # 每個 Windows 分支各有自己的修補版號：只跟同一個 build 比
        mine = [r for r in mine if (r[2] or r[3]) and ver_tuple(r[2] or r[3])[:3] == v[:3]]
        if not mine:
            return "unknown", ""
    aff, known, fixed_in = False, False, ""
    for crit, s_inc, e_exc, e_inc in mine:
        lo_ok = (not s_inc) or v >= ver_tuple(s_inc)
        if e_exc:
            known = True
            if ver_tuple(e_exc) > ver_tuple(fixed_in or "0"):
                fixed_in = e_exc
            if v < ver_tuple(e_exc) and lo_ok:
                aff = True
        elif e_inc:
            known = True
            if v <= ver_tuple(e_inc) and lo_ok:
                aff = True
        else:
            cv = (crit.split(":") + ["*"] * 6)[5]
            if re.search(r"\d", cv):
                known = True
                if ver_tuple(cv) == v[:len(ver_tuple(cv))]:
                    aff = True
    if not known:
        return "unknown", ""
    return ("affected" if aff else "fixed"), fixed_in


def kev_status(comp, ver, cve, cache):
    box = cache.setdefault("_nvd", {})
    ent = box.get(cve)
    if ent is None or (ent.get("ranges") is None and time.time() - ent.get("t", 0) > 86400):
        if _nvd_calls[0] >= NVD_BUDGET:
            return "unknown", ""
        if _nvd_calls[0]:
            time.sleep(6.5)
        _nvd_calls[0] += 1
        ranges = None
        try:
            d = http_json("https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=" + cve, None, 40)
            ranges = []
            for vu in d.get("vulnerabilities", []):
                for conf in (vu.get("cve") or {}).get("configurations", []) or []:
                    for node in conf.get("nodes", []) or []:
                        for m in node.get("cpeMatch", []) or []:
                            if m.get("vulnerable") and any(re.search(rx, m.get("criteria", ""), re.I) for rx in NVD_CPE.values()):
                                ranges.append([m.get("criteria", ""), m.get("versionStartIncluding", ""), m.get("versionEndExcluding", ""), m.get("versionEndIncluding", "")])
            ranges = ranges[:80]
        except Exception as ex:
            log("NVD 查 %s 失敗：%s" % (cve, ex))
        ent = box[cve] = {"t": int(time.time()), "ranges": ranges}
    return kev_decide(comp, ver, ent.get("ranges"))


def epss_lookup(cves, cache):
    """FIRST EPSS：這個漏洞未來 30 天內被實際拿來攻擊的機率（0～1）。一天查一次，進快取。"""
    today = datetime.date.today().isoformat()
    box = cache.get("_epss") or {}
    if box.get("date") != today:
        box = {"date": today, "map": {}}
    cache["_epss"] = box
    mp = box["map"]
    todo = [c for c in dict.fromkeys(cves) if c and c not in mp][:400]
    for i in range(0, len(todo), 80):
        chunk = todo[i:i + 80]
        try:
            d = http_json("https://api.first.org/data/v1/epss?cve=" + ",".join(chunk), None, 30)
            got = {x["cve"]: [float(x.get("epss") or 0), float(x.get("percentile") or 0)] for x in d.get("data", [])}
        except Exception as ex:
            log("EPSS 失敗：%s" % ex)
            break
        for c in chunk:
            mp[c] = got.get(c)      # 查不到記 None，同一天不重查
    return mp


def priority(f):
    """現在修（now）＝已有人在利用，或被利用機率高且嚴重；盡快（soon）＝嚴重度高；其餘排後面（later）"""
    hi = f.get("severity") in ("CRITICAL", "HIGH")
    ep = f.get("epss")
    if f.get("kev") or (ep is not None and ep >= EPSS_ACT and hi):
        return "now"
    return "soon" if hi else "later"


# ---------------- 已驗證底線（修好的不准悄悄退回去） ----------------
def load_floors(py=None):
    d = load(FLOORS, {})
    return d if py is None else (d.get(py.lower()) or {})


def set_floor(py, pkg, version, how="manual", note=""):
    """把「這台機器實際跑過、驗證過」的版本記成底線。底線只升不降。"""
    with Lock("floors", timeout=10, stale=60):
        d = load(FLOORS, {})
        e = d.setdefault(py.lower(), {})
        old = e.get(_norm(pkg))
        if old and ver_tuple(old.get("version", "0")) >= ver_tuple(version):
            return old
        e[_norm(pkg)] = {"version": version, "since": now_s(), "how": how, "note": (note or "")[:200]}
        save(FLOORS, d)
        return e[_norm(pkg)]


def culprit(py, pkg, window=180):
    """誰把它換掉的：看這個套件裝進來的時間，列出前後 window 秒內一起裝進來的套件，以及它們對這個套件的版本要求。"""
    code = ("import json,os,re,importlib.metadata as m\n"
            "r={}\n"
            "try:\n"
            "  d=m.distribution(%r);p=str(d._path);t=os.path.getctime(p);base=os.path.dirname(p);near=[]\n"
            "  me=re.sub(r'[-_.]+','-',%r).lower()\n"
            "  for n in os.listdir(base):\n"
            "    q=os.path.join(base,n)\n"
            "    if n.endswith('.dist-info') and q!=p:\n"
            "      try:\n"
            "        c=os.path.getctime(q)\n"
            "        if abs(c-t)<=%d:\n"
            "          dd=m.Distribution.at(q)\n"
            "          rq=[x for x in (dd.requires or []) if re.sub(r'[-_.]+','-',re.split(r'[ ;<>=!~(\\[]',x,1)[0]).lower()==me]\n"
            "          near.append({'name':dd.metadata.get('Name') or n[:-10],'version':dd.version,'req':(rq[0] if rq else ''),'t':c})\n"
            "      except Exception: pass\n"
            "  r={'when':t,'near':sorted(near,key=lambda x:x['t'])[:12]}\n"
            "except Exception as e: r={'err':str(e)}\n"
            "print(json.dumps(r))") % (pkg, pkg, window)
    r = _py_json(py, code) or {}
    if not r.get("when"):
        return None
    near = [{"name": x["name"], "version": x["version"], "req": x.get("req", "")} for x in r.get("near", [])]
    return {"when": datetime.datetime.fromtimestamp(r["when"]).strftime("%Y-%m-%d %H:%M:%S"),
            "with": near, "suspect": [x for x in near if x["req"]]}


def culprit_text(c):
    if not c:
        return ""
    who = c.get("suspect") or c.get("with") or []
    if not who:
        return "%s 被重新安裝" % c["when"][:16]
    x = who[0]
    return "%s 安裝 %s %s 時被一起換掉%s" % (c["when"][:16], x["name"], x["version"], ("（它要求 %s）" % x["req"].split(";")[0].strip()) if x.get("req") else "")


def regressions(py, pkgs):
    """修好的套件有沒有被降回去：拿底線跟現在裝的版本比。"""
    cur = {_norm(n): v for n, v in pkgs}
    out = []
    for name, fl in load_floors(py).items():
        v = cur.get(name)
        if v and ver_tuple(v) < ver_tuple(fl.get("version", "0")):
            c = culprit(py, name)
            out.append({"pkg": name, "floor": fl["version"], "cur": v, "floor_since": fl.get("since", ""),
                        "culprit": c, "why": culprit_text(c)})
    return out


# ---------------- 主流程 ----------------
def run(notify=True, baseline=None):
    t0 = time.time()
    cache = load(CACHE, {})
    prev = load(OUT, {})
    running = running_pythons()
    pys = [SYS_PY] + find_venvs()
    try:
        import exposure
        used = exposure.analyze()          # {套件: [用到它的對外服務]}；None＝沒設定，整個系統 Python 視為對外
    except Exception as ex:
        log("對外暴露分析失敗，改用保守做法（整個系統 Python 視為對外）：%r" % ex)
        used = None
    exp_envs = {p.lower() for p in CFG.get("exposed_envs", [])}
    # 1.6.0：自動盤點到的對外服務——跑在別的直譯器的整個環境算對外；Node 專案的 package-lock 也算對外
    disc = None
    try:
        disc = exposure.LAST
    except Exception:
        pass
    disc_envs = [e for e in (disc or {}).get("envs", []) if os.path.exists(e)]
    exp_envs |= {e.lower() for e in disc_envs}
    pys += [e for e in disc_envs if e.lower() not in {p.lower() for p in pys}]
    exp_locks = {os.path.normcase(os.path.realpath(l)) for l in (disc or {}).get("npm_locks", [])}
    entry_pk = {os.path.normcase(os.path.realpath(l)): p for l, p in ((disc or {}).get("npm_entry_pkgs") or {}).items()}
    envs = []
    queries, qmeta = [], []
    sys_pkgs = []
    for py in pys:
        if not os.path.exists(py):
            continue
        pkgs = pip_list(py)
        if py == SYS_PY:
            sys_pkgs = pkgs
        live = running.get(py.lower(), [])
        live += running.get(py.lower().replace("python.exe", "pythonw.exe"), [])
        env_exposed = bool(live) or py.lower() in exp_envs
        envs.append({"type": "python", "path": py, "packages": len(pkgs), "running": sorted(set(live))[:12], "exposed": env_exposed,
                     "exposed_packages": (len([1 for n, _ in pkgs if _norm(n) in used]) if (used is not None and py == SYS_PY) else None)})
        for n, v in pkgs:
            if py == SYS_PY and used is not None:
                ex_ = _norm(n) in used
            else:
                ex_ = env_exposed
            queries.append(("PyPI", n, v))
            qmeta.append((py, "python", n, v, ex_))
    for lock, pk in npm_locks():
        lkey = os.path.normcase(os.path.realpath(lock))
        lex = lkey in exp_locks
        names = npm_runtime_names(lock, [entry_pk.get(lkey, "")]) if lex else set()     # 對外的 Node 專案：只有執行期會用到的套件算對外
        envs.append({"type": "npm", "path": lock, "packages": len(pk), "running": [], "exposed": lex, "exposed_packages": len(names) if lex else None})
        for n, v in pk:
            queries.append(("npm", n, v))
            qmeta.append((lock, "npm", n, v, lex and n in names))
    bins = binaries()
    if bins.get("cloudflared"):
        queries.append(("Go", "github.com/cloudflare/cloudflared", "v" + bins["cloudflared"] if not bins["cloudflared"].startswith("v") else bins["cloudflared"]))
        qmeta.append(("cloudflared.exe", "binary", "cloudflared", bins["cloudflared"], True))

    hits = osv_batch(queries)
    findings = []
    for i, ids in hits.items():
        where, typ, name, ver, exposed = qmeta[i]
        for vid in ids[:12]:
            info = osv_detail(vid, cache)
            fx = pick_fixed(ver, info.get("fixed") or [])
            findings.append({"component": name, "type": typ, "version": ver, "where": where, "exposed": exposed,
                             "used_by": (used or {}).get(_norm(name), []) if (used is not None and where == SYS_PY) else [],
                             "id": vid, "cve": info.get("cve", []), "severity": info.get("severity", ""), "cvss": info.get("cvss", ""),
                             "summary": info.get("summary", ""), "fixed": fx, "published": info.get("published", ""),
                             "fix_cmd": ('"%s" -m pip install -U "%s>=%s"' % (where, name, fx)) if typ == "python" and fx else
                                        ("npm i %s@%s（在 %s 目錄）" % (name, fx, os.path.dirname(where)) if typ == "npm" and fx else "")})
    kev, kev_ver, kev_all = kev_recent(bins)
    # 優先序：KEV（已有人在利用，用 CVE 編號精準比）＋ EPSS（被利用機率）＋ 嚴重度
    want = []
    for f in findings:
        f["kev"] = any(c in kev_all for c in f.get("cve") or [])
        if f["exposed"] or f["severity"] == "CRITICAL" or f["kev"]:
            want += f.get("cve") or []
    ep = epss_lookup(want, cache) if want else {}
    for f in findings:
        best = max([ep[c] for c in (f.get("cve") or []) if ep.get(c)] or [None], key=lambda x: x[0] if x else -1)
        f["epss"], f["epss_pct"] = (round(best[0], 4), round(best[1], 3)) if best else (None, None)
        f["prio"] = priority(f)
    findings.sort(key=lambda f: (-int(f["exposed"]), -PRIO_RANK[f["prio"]], -SEV_RANK.get(f["severity"], 0), -(f["epss"] or 0), f["component"]))
    for k in kev:       # 光看產品名會把早就更新過的也算進來：用 NVD 的版本範圍確認
        k["status"], k["fixed_in"] = kev_status(k["component"], k["version"], k["cve"], cache)
    reg = regressions(SYS_PY, sys_pkgs)

    # 新增的才通知（以 id+where 為鍵）
    base = baseline if baseline is not None else prev   # 修補模式：拿「修補前」那份比，修好的不通知、沒修好的新漏洞才通知
    old_keys = {(f["id"], f["where"]) for f in base.get("findings", [])}
    new = [f for f in findings if (f["id"], f["where"]) not in old_keys]
    urgent = [f for f in new if f["exposed"] and f["severity"] in ("CRITICAL",)]
    old_kev = {k["cve"] for k in base.get("kev", [])}
    new_kev = [k for k in kev if k["cve"] not in old_kev and k.get("status") != "fixed" and k["component"] in ("cloudflared", "Node.js", "Python", "PHP", "Apache", "Nginx")]

    sev_count = collections.Counter(f["severity"] or "UNKNOWN" for f in findings)
    meta = {"version": VERSION, "last_run": now_s(), "took_sec": round(time.time() - t0, 1), "packages_checked": len(queries),
            "envs": len(envs), "findings": len(findings), "exposed_findings": sum(1 for f in findings if f["exposed"]),
            "exposure_mode": "import-closure" if used is not None else "whole-interpreter", "exposed_packages": len(used or {}),
            "auto_services": len((disc or {}).get("auto_services", [])) + len(disc_envs) + len(exp_locks), "exposure_unresolved": len((disc or {}).get("unresolved", [])),
            "by_severity": dict(sev_count), "kev_catalog": kev_ver, "kev_recent": sum(1 for k in kev if k.get("status") != "fixed"),
            "kev_fixed": sum(1 for k in kev if k.get("status") == "fixed"), "new_this_run": len(new),
            "prio_now": sum(1 for f in findings if f["exposed"] and f["prio"] == "now"), "regressions": len(reg)}
    out = {"_meta": meta, "binaries": bins, "envs": envs, "findings": findings[:3000], "kev": kev, "patch": prev.get("patch"),
           "regressions": reg, "healed": (prev.get("healed") or [])[-20:], "floors": load_floors(SYS_PY), "exposure": disc,
           "notes": (["作業系統有近期已遭利用漏洞：確認 Windows Update／系統更新已裝 KEV 新增日之後的安全更新"] if any(k["component"] == "Windows" and k.get("status") != "fixed" for k in kev) else []) + ["PHP 未安裝：不受 PHP 類漏洞（例如 2026-10 PHP2Shell CVE-2026-109618/109619）影響" if not bins.get("PHP") else "⚠ 偵測到 PHP %s，需確認是否 ≥ 8.5.12／8.4.27／8.3.36／8.2.35" % bins["PHP"]]}
    save(OUT, out)
    save(CACHE, cache)
    log("run v%s：%d 套件、%d 環境、漏洞 %d（對外 %d）、KEV 近30天相關 %d、新增 %d，%.1fs" % (
        VERSION, len(queries), len(envs), len(findings), meta["exposed_findings"], len(kev), len(new), time.time() - t0))

    if notify and (urgent or new_kev):
        hook = CFG.get("notify_command")   # e.g. ["notify-send", "OhmGateShield"] — the message is appended as last arg
        for msg in ["%s %s 有嚴重漏洞 %s，修補版 %s" % (f["component"], f["version"], (f["cve"] or [f["id"]])[0], f["fixed"] or "?") for f in urgent[:3]] + \
                   ["%s 出現已遭攻擊利用的漏洞 %s（CISA KEV）" % (k["component"], k["cve"]) for k in new_kev[:2]]:
            log("ALERT " + msg)
            if hook:
                sh((hook if isinstance(hook, list) else [hook]) + [msg], 30)


# ---------------- 4. 自動修補（只修 exposed_python，安全範圍內） ----------------
BACKUP_DIR = CFG.get("vuln_backup_dir") or os.path.join(os.path.dirname(OUT), "vuln_watch_backup")
PATCH_HOLD = {"pip", "setuptools", "torch", "torchvision", "torchaudio", "numpy", "transformers", "diffusers", "gradio", "gradio-client", "fastapi", "starlette", "pydantic", "pydantic-core"}  # 牽動太大：只列出，不自動


def _py_json(py, code, timeout=120):
    out = sh([py, "-c", code], timeout)
    try:
        return json.loads(out.splitlines()[-1]) if out else None
    except Exception:
        return None


def _pip_check(py):
    out = sh([py, "-m", "pip", "check", "--disable-pip-version-check"], 180)
    return {l.strip() for l in out.splitlines() if l.strip() and not l.startswith("WARNING")}


def _major(v):
    t = ver_tuple(v)
    # 0.x 套件：把「次版號」當大版本（0.14 → 0.16 視為跨版）
    return t[:2] if t and t[0] == 0 else t[:1]


def patch(dry=False):
    data = load(OUT, {})
    py = SYS_PY
    need = collections.defaultdict(list)
    for f in data.get("findings", []):
        if f.get("type") == "python" and f.get("where", "").lower() == py.lower() and f.get("exposed") and f.get("fixed"):
            need[f["component"]].append(f)
    if not need:
        data["patch"] = {"ts": now_s(), "patched": [], "failed": [], "rolled_back": [], "held": [], "plan": [], "dry": dry,
                         "note": "對外服務沒有需要修補的已知漏洞"}
        save(OUT, data)
        log("patch：對外服務沒有要修的")
        return data["patch"]
    names = sorted(need)
    meta = _py_json(py, "import json,importlib.metadata as m;r={}\n"
                        "for n in %r:\n"
                        "  try:\n"
                        "    d=m.distribution(n);fs=[str(x) for x in (d.files or [])]\n"
                        "    r[n]={'v':d.version,'bin':any(x.lower().endswith(('.pyd','.dll','.so')) for x in fs),'top':(d.read_text('top_level.txt') or '').split()}\n"
                        "  except Exception as e: r[n]={'err':str(e)}\n"
                        "print(json.dumps(r))" % names) or {}
    plan, held = [], []
    floors = load_floors(py)
    for n in names:
        cur = (meta.get(n) or {}).get("v") or need[n][0]["version"]
        fixes = sorted({f["fixed"] for f in need[n] if f.get("fixed")}, key=ver_tuple)
        if n.lower() in ("certifi", "tzdata"):   # 日期版號（CA 憑證庫等）：一律升到最新修補版
            same = [x for x in fixes if ver_tuple(x) > ver_tuple(cur)]
        else:
            same = [x for x in fixes if _major(x) == _major(cur) and ver_tuple(x) > ver_tuple(cur)]
        cross = [x for x in fixes if _major(x) != _major(cur)]
        info = meta.get(n) or {}
        fl_v = (floors.get(_norm(n)) or {}).get("version")
        heal_to = fl_v if fl_v and ver_tuple(fl_v) > ver_tuple(cur) else None
        if n.lower() in PATCH_HOLD:
            held.append({"pkg": n, "cur": cur, "fix": fixes[-1] if fixes else "", "why": "核心套件，牽動太大，不自動升級"})
        elif heal_to and (not same or ver_tuple(heal_to) > ver_tuple(same[-1])):
            # 這個版本在這台機器上修過、驗證過，後來被別的安裝降回去 → 修回底線（即使跨大版本，因為它本來就跑過）
            c = culprit(py, n)      # 重裝後安裝時間會變，要在動手前先查
            plan.append({"pkg": n, "cur": cur, "to": heal_to, "top": info.get("top") or [n.replace("-", "_").lower()],
                         "left": [x for x in fixes if ver_tuple(x) > ver_tuple(heal_to)], "bin": bool(info.get("bin")),
                         "heal": True, "culprit": c, "why": culprit_text(c),
                         "services": sorted({u for f in need[n] for u in (f.get("used_by") or [])})})
        elif same:
            # 含編譯檔（.pyd）的也嘗試：檔案若被執行中服務鎖住，pip 會自動還原，記為「下次再試」，每天自動重試
            plan.append({"pkg": n, "cur": cur, "to": same[-1], "top": info.get("top") or [n.replace("-", "_").lower()],
                         "left": [x for x in cross if not (n.lower() in ("certifi", "tzdata"))], "bin": bool(info.get("bin")),
                         "services": sorted({u for f in need[n] for u in (f.get("used_by") or [])})})
        else:
            held.append({"pkg": n, "cur": cur, "fix": fixes[-1] if fixes else "", "why": "修補要跨大版本（可能不相容），需人工評估"})
    res = {"ts": now_s(), "patched": [], "failed": [], "rolled_back": [], "held": held, "plan": plan, "dry": dry}
    if dry or not plan:
        data["patch"] = res
        save(OUT, data)
        log("patch：計畫 %d、保留 %d（dry=%s）" % (len(plan), len(held), dry))
        return res
    os.makedirs(BACKUP_DIR, exist_ok=True)
    base_freeze = _freeze(py)
    bk = os.path.join(BACKUP_DIR, "freeze_%s.txt" % datetime.datetime.now().strftime("%Y%m%d_%H%M%S"))
    with open(bk, "w", encoding="utf-8") as f:
        f.write("\n".join("%s==%s" % kv for kv in sorted(base_freeze.items())))
    res["backup"] = bk
    base_check = _pip_check(py)
    # Lesson (2026-10-22): a plain `pip install` cascades dependency upgrades (Pillow 9→13, starlette 0.37→1.0 broke fastapi).
    # 改成「一次只換一個套件、--no-deps、換完 import 測試＋pip check 對照」，有新衝突就只退回那一個。
    for it in plan:
        before = _freeze(py)
        if it.get("heal"):      # 會對這一版有意見的套件，動手前先記下哪些本來就載不起來
            it["pre_bad"] = _import_fail(py, _objectors(py, it["pkg"], it["to"]))
        r = _pip(py, ["install", "--no-deps", "%s==%s" % (it["pkg"], it["to"])])
        if r.returncode != 0:
            err = (r.stderr or b"").decode("utf-8", "replace")
            locked = bool(re.search(r"Access is denied|存取被拒|WinError 5|WinError 32|being used by another process", err, re.I))
            res["failed"].append({"pkg": it["pkg"], "to": it["to"], "locked": locked,
                                  "why": "檔案被執行中的服務鎖住，pip 已自動還原，下次再試" if locked else "安裝失敗", "err": err[-300:]})
            _restore(py, before)
            continue
        imp = "; ".join("import %s" % t for t in it["top"][:3] if re.match(r"^[A-Za-z_][\w\.]*$", t)) or "pass"
        t = subprocess.run([py, "-c", imp], capture_output=True, timeout=120, creationflags=CREATE_NO_WINDOW)
        newc = sorted(_pip_check(py) - base_check)
        accepted = []
        if it.get("heal") and t.returncode == 0 and newc:
            # 修回底線時，別的套件可能「宣告」不支援這一版（當初把它降下去的就是這種宣告）。
            # 只跟這個套件有關的宣告：實際 import 那些套件測過，能用就接受並記下來；不能用或牽涉別的套件 → 照舊退回。
            # 「原本就壞的」不算在這次頭上：動手前先測過一次（pre_bad），只看修回後才壞的。
            mine = [c for c in newc if re.search(r"(?i)but you have %s " % re.sub(r"[-_.]+", "[-_.]", re.escape(it["pkg"])), c)]
            if len(mine) == len(newc):
                post, pre = _import_fail(py, [c.split()[0] for c in mine]), it.get("pre_bad")
                if post is None or pre is None:
                    newc = ["修回後無法驗證相依套件能不能載入"]
                elif {_norm(x) for x in post} - {_norm(x) for x in pre}:
                    newc = ["修回後 %s 無法載入" % "、".join(sorted({_norm(x) for x in post} - {_norm(x) for x in pre}))]
                else:
                    accepted, newc = mine, []
        if t.returncode != 0 or newc:
            _restore(py, before)
            res["rolled_back"].append({"pkg": it["pkg"], "to": it["to"],
                                       "why": ("升級後 import 失敗" if t.returncode != 0 else "升級後會和其他套件衝突：" + "；".join(newc)[:200]) + "，已退回 " + it["cur"]})
            continue
        res["patched"].append({"pkg": it["pkg"], "from": it["cur"], "to": it["to"], "left_cross_major": it["left"],
                               "heal": bool(it.get("heal")), "why": it.get("why", ""), "accepted_conflicts": accepted,
                               "services": it.get("services", [])})
    # 安全網：除了本輪成功修補的套件，任何版本變動都還原成備份
    after = _freeze(py)
    ok_pk = {x["pkg"].lower().replace("_", "-") for x in res["patched"]}
    stray = {k: v for k, v in base_freeze.items() if after.get(k) != v and k not in ok_pk}
    extra = [k for k in after if k not in base_freeze]
    if stray or extra:
        _pip(py, ["install", "--no-deps"] + ["%s==%s" % kv for kv in stray.items()])
        res["stray_restored"] = sorted(stray) + ["(新增)" + k for k in extra]
    acc = {c for x in res["patched"] for c in x.get("accepted_conflicts", [])}
    res["pip_check_new"] = sorted(_pip_check(py) - base_check - acc)
    data = load(OUT, {})
    data["patch"] = res
    # 修好的版本記成底線；自己做了什麼寫進「自動處理紀錄」
    healed = data.get("healed") or []
    for x in res["patched"]:
        set_floor(py, x["pkg"], x["to"], "auto", "自動修補後通過 import 與相依檢查")
        if x.get("heal"):
            healed.append({"ts": res["ts"], "pkg": x["pkg"], "from": x["from"], "to": x["to"], "why": x.get("why", ""),
                           "accepted_conflicts": x.get("accepted_conflicts", []), "services": x.get("services", [])})
            log_action("vuln", "把 %s %s 修回 %s" % (x["pkg"], x["from"], x["to"]),
                       (x.get("why") or "被其他安裝降版") + ("；宣告不支援此版但實測可載入：" + "、".join(c.split()[0] for c in x["accepted_conflicts"]) if x.get("accepted_conflicts") else "")
                       + ("；要重啟才生效的服務：" + "、".join(x["services"]) if x.get("services") else ""))
        else:
            log_action("vuln", "自動修補 %s %s → %s" % (x["pkg"], x["from"], x["to"]), "同一大版本內升級，import 與相依檢查通過"
                       + ("；要重啟才生效的服務：" + "、".join(x["services"]) if x.get("services") else ""))
            if x.get("services"):
                healed.append({"ts": res["ts"], "pkg": x["pkg"], "from": x["from"], "to": x["to"], "why": "", "accepted_conflicts": [], "services": x["services"], "kind": "patch"})
    for x in res["rolled_back"]:
        if any(p.get("heal") and p["pkg"] == x["pkg"] for p in plan):
            log_action("vuln", "想把 %s 修回底線但沒成功，已退回原狀" % x["pkg"], x.get("why", ""), level="warn")
    data["healed"] = healed[-20:]
    save(OUT, data)
    log("patch：修好 %d、下次再試 %d、退回 %d、需評估 %d；最終新衝突 %d" % (len(res["patched"]), len(res["failed"]), len(res["rolled_back"]), len(held), len(res["pip_check_new"])))
    return res


def _objectors(py, pkg, version):
    """裝成這一版之後，哪些已安裝的套件會「宣告」不支援（版本條件不含這一版）。"""
    code = ("import json,re,importlib.metadata as m\n"
            "me=re.sub(r'[-_.]+','-',%r).lower();out=[]\n"
            "try:\n"
            "  from pip._vendor.packaging.requirements import Requirement as R\n"
            "except Exception: R=None\n"
            "for d in m.distributions():\n"
            "  for x in (d.requires or []):\n"
            "    try:\n"
            "      if R:\n"
            "        r=R(x)\n"
            "        if re.sub(r'[-_.]+','-',r.name).lower()==me and r.specifier and not r.specifier.contains(%r,prereleases=True) and (r.marker is None or r.marker.evaluate({'extra':''})): out.append(d.metadata.get('Name'))\n"
            "      elif re.sub(r'[-_.]+','-',re.split(r'[ ;<>=!~(\\[]',x,1)[0]).lower()==me and re.search(r'[<>=!~]',x.split(';')[0]): out.append(d.metadata.get('Name'))\n"
            "    except Exception: pass\n"
            "print(json.dumps(sorted({o for o in out if o})))") % (pkg, version)
    return _py_json(py, code, 120) or []


def _import_fail(py, dists):
    """這些套件（發行名稱）還能不能載入；回傳載入失敗的名單。測不了（直譯器當掉、逾時）回傳 None。"""
    dists = sorted({d for d in dists if d})
    if not dists:
        return []
    code = ("import json,importlib,importlib.metadata as m\n"
            "bad=[]\n"
            "for n in %r:\n"
            "  try:\n"
            "    d=m.distribution(n)\n"
            "    tops=[t for t in (d.read_text('top_level.txt') or '').split() if not t.startswith('_')]\n"
            "    if not tops:\n"
            "      tops=sorted({str(f).replace('\\\\','/').split('/')[0] for f in (d.files or []) if str(f).replace('\\\\','/').endswith('/__init__.py') and str(f).replace('\\\\','/').count('/')==1})\n"
            "    importlib.import_module((tops or [n.replace('-','_')])[0])\n"
            "  except BaseException as e: bad.append(n)\n"
            "print(json.dumps(bad))") % (dists,)
    return _py_json(py, code, 420)


def _pip(py, args, timeout=600):
    return subprocess.run([py, "-m", "pip"] + args + ["--disable-pip-version-check", "--no-input"], capture_output=True, timeout=timeout, creationflags=CREATE_NO_WINDOW)


def _freeze(py):
    out = sh([py, "-m", "pip", "freeze", "--disable-pip-version-check"], 180)
    m = {}
    for l in out.splitlines():
        if "==" in l and not l.startswith("-e"):
            k, v = l.split("==", 1)
            m[k.strip().lower().replace("_", "-")] = v.strip()
    return m


def _restore(py, snap):
    cur = _freeze(py)
    diff = ["%s==%s" % (k, v) for k, v in snap.items() if cur.get(k) != v]
    if diff:
        _pip(py, ["install", "--no-deps"] + diff)


def main():
    a = sys.argv[1:] or ["run"]
    if a[0] == "show":
        print(json.dumps(load(OUT, {}).get("_meta"), ensure_ascii=False, indent=1))
        return
    if a[0] == "floor":
        if len(a) >= 3:
            print(json.dumps(set_floor(SYS_PY, a[1], a[2], "manual", " ".join(a[3:])), ensure_ascii=False))
        else:
            print(json.dumps(load_floors(SYS_PY), ensure_ascii=False, indent=1))
        return
    if a[0] == "ack-restart":       # 修回後受影響的服務已經重啟：把「重啟後生效」的提醒收掉
        data = load(OUT, {})
        todo = sorted({u for h in data.get("healed") or [] for u in h.get("services") or []})
        for h in (data.get("healed") or []) + ((data.get("patch") or {}).get("patched") or []):
            h["services"] = []
        save(OUT, data)
        if todo:
            log_action("vuln", "受影響的服務已重啟，修補生效", " ".join(a[1:]) or "、".join(todo))
        print("ok", todo)
        return
    if a[0] == "why" and len(a) >= 2:
        c = culprit(SYS_PY, a[1])
        print(culprit_text(c) or "查不到安裝紀錄")
        print(json.dumps(c, ensure_ascii=False, indent=1))
        return
    if a[0] not in ("run", "patch"):
        print(__doc__)
        return
    lk = Lock("vuln_watch", timeout=0, stale=3 * 3600)
    if not lk.acquire():
        log("另一輪漏洞巡檢／修補還在跑，這次略過")
        print("busy")
        return
    try:
        if a[0] == "run":
            if "--patch" in a:
                before = load(OUT, {})
                run(notify=False)
                res = patch() or {}
                run(notify="--no-notify" not in a, baseline=before)   # 修完重掃；只通知修不掉的新嚴重漏洞
                stuck = [x for x in res.get("rolled_back", []) if any(p.get("heal") and p["pkg"] == x["pkg"] for p in res.get("plan", []))]
                hook = CFG.get("notify_command")
                if stuck and hook and "--no-notify" not in a:
                    sh((hook if isinstance(hook, list) else [hook]) + ["%s 被降版後修不回去：%s" % (stuck[0]["pkg"], stuck[0].get("why", "")[:120])], 30)
            else:
                run(notify="--no-notify" not in a)
        else:
            patch(dry="--dry" in a)
    finally:
        lk.release()
    try:
        import shield_status
        shield_status.build()
    except Exception as e:
        log("總狀態更新失敗：%r" % e)


if __name__ == "__main__":
    try:
        main()
    except Exception as e:
        log("崩潰：%r" % e)
        raise
