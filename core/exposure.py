# -*- coding: utf-8 -*-
"""
OhmShield · 對外暴露分析：哪些套件「真的」被對外服務用到？
做法（保守，寧可多算不少算）：
  1. 靜態：從每個對外服務的進入點腳本出發，用 ast 掃所有 import（含函式內的延遲 import），
     同資料夾／子資料夾的本地模組會一路追下去；第三方的頂層模組名收集起來。
  2. 執行中：對外服務的行程目前已載入的 site-packages 編譯檔（.pyd/.dll）也算進去（Windows）。
  3. 用該直譯器的 importlib.metadata 把模組名對應回套件（distribution）名。
結果：{套件名(小寫): [哪些服務用到]}。vuln_watch 用它判斷漏洞是不是「對外」。
  4. 自動盤點（1.2.0）：手寫的 exposed_services 會過期——之後新加的服務沒人記得回來登記，漏洞就被算成「不對外」。
     設定 gateway_files（你的反向代理／門牌伺服器的程式或設定檔）後，引擎會從裡面找出實際轉出去的本機埠與它會啟動的程式，
     對照現在是哪支程式在聽那個埠（執行檔、命令列、工作目錄），自動納入對外判定，並把沒登記的列出來。
  python exposure.py           # 印出分析結果
  python exposure.py discover  # 只印自動盤點到的對外服務
MIT License.
"""
import os, sys, ast, json, re, glob, time, subprocess

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from shield_common import CFG, data_file, load_json, save_json, now_s, log_action

VERSION = "1.2.0"
LAST = None      # 最近一次自動盤點的結果（vuln_watch 會讀）

CREATE_NO_WINDOW = 0x08000000 if os.name == "nt" else 0
STDLIB = set(getattr(sys, "stdlib_module_names", ()))


def _imports_of(path):
    try:
        src = open(path, encoding="utf-8", errors="replace").read()
        import warnings
        with warnings.catch_warnings():
            warnings.simplefilter("ignore")
            tree = ast.parse(src, path)
    except Exception:
        return set(), set()
    mods, rel = set(), set()
    for n in ast.walk(tree):
        if isinstance(n, ast.Import):
            for a in n.names:
                mods.add(a.name)
        elif isinstance(n, ast.ImportFrom):
            if n.level and n.level > 0:
                rel.add((n.module or "", n.level))
            elif n.module:
                mods.add(n.module)
        elif isinstance(n, ast.Call):   # importlib.import_module("x") / __import__("x")
            f = n.func
            name = getattr(f, "attr", None) or getattr(f, "id", None)
            if name in ("import_module", "__import__") and n.args and isinstance(n.args[0], ast.Constant) and isinstance(n.args[0].value, str):
                mods.add(n.args[0].value)
    return mods, rel


def _local_file(mod, dirs):
    parts = mod.split(".")
    for d in dirs:
        p = os.path.join(d, *parts)
        if os.path.isfile(p + ".py"):
            return p + ".py"
        if os.path.isfile(os.path.join(p, "__init__.py")):
            return os.path.join(p, "__init__.py")
    return None


def static_closure(entry, extra_dirs=()):
    """回傳第三方頂層模組名集合"""
    base = os.path.dirname(os.path.abspath(entry))
    dirs = [base] + [d for d in extra_dirs if os.path.isdir(d)]
    seen, todo, third = set(), [os.path.abspath(entry)], set()
    while todo:
        f = todo.pop()
        if f in seen:
            continue
        seen.add(f)
        mods, rel = _imports_of(f)
        for m in mods:
            top = m.split(".")[0]
            loc = _local_file(m, dirs + [os.path.dirname(f)]) or _local_file(top, dirs + [os.path.dirname(f)])
            if loc:
                todo.append(loc)
            elif top not in STDLIB and top not in ("__future__",):
                third.add(top)
        for m, lvl in rel:
            d = os.path.dirname(f)
            for _ in range(lvl - 1):
                d = os.path.dirname(d)
            loc = _local_file(m, [d]) if m else os.path.join(d, "__init__.py")
            if loc and os.path.isfile(loc):
                todo.append(loc)
    return third


def _pid_of_port(port):
    try:
        out = subprocess.run(["netstat", "-ano", "-p", "TCP"], capture_output=True, timeout=30, creationflags=CREATE_NO_WINDOW).stdout.decode("utf-8", "replace")
    except Exception:
        return None
    for line in out.splitlines():
        cols = line.split()
        if len(cols) >= 5 and cols[0] == "TCP" and cols[1].endswith(":%d" % port) and cols[3] in ("LISTENING", "接聽"):
            return int(cols[4])
    return None


def _module_paths(pid):
    """ctypes 讀行程已載入的 DLL/PYD 路徑（不開 PowerShell：排程的 pythonw 開 PS 會卡死）"""
    import ctypes
    from ctypes import wintypes
    k32, psapi = ctypes.windll.kernel32, ctypes.windll.psapi
    k32.OpenProcess.restype = wintypes.HANDLE
    k32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
    k32.CloseHandle.argtypes = [wintypes.HANDLE]
    psapi.EnumProcessModulesEx.argtypes = [wintypes.HANDLE, ctypes.POINTER(wintypes.HMODULE), wintypes.DWORD, ctypes.POINTER(wintypes.DWORD), wintypes.DWORD]
    psapi.GetModuleFileNameExW.argtypes = [wintypes.HANDLE, wintypes.HMODULE, wintypes.LPWSTR, wintypes.DWORD]
    h = k32.OpenProcess(0x0410, False, pid)          # QUERY_INFORMATION | VM_READ
    if not h:
        return []
    try:
        arr = (wintypes.HMODULE * 4096)()
        need = wintypes.DWORD()
        if not psapi.EnumProcessModulesEx(h, arr, ctypes.sizeof(arr), ctypes.byref(need), 3):
            return []
        n = min(need.value // ctypes.sizeof(wintypes.HMODULE), 4096)
        buf = ctypes.create_unicode_buffer(1024)
        out = []
        for i in range(n):
            if psapi.GetModuleFileNameExW(h, arr[i], buf, 1024):
                out.append(buf.value)
        return out
    finally:
        k32.CloseHandle(h)


def runtime_modules(ports):
    """Windows：對外服務行程已載入的 site-packages 編譯模組（頂層名）"""
    if os.name != "nt" or not ports:
        return {}
    out = {}
    for port in ports:
        pid = _pid_of_port(int(port))
        if not pid:
            continue
        names = set()
        for f in _module_paths(pid):
            if "site-packages" in f:
                top = f.split("site-packages\\", 1)[-1].split("\\")[0]
                if not top.startswith("_") and not re.match(r"^[0-9a-f]{10,}", top) and "." not in top:
                    names.add(top)
        out[str(port)] = names
    return out


def dist_map(py, modules):
    """用目標直譯器把頂層模組名對應到套件名，並展開「依賴的依賴」（requires，略過 extra 選配）"""
    code = r"""
import json,sys,re,importlib.metadata as m
pd=m.packages_distributions()
mods=json.loads(sys.argv[1])
def norm(n): return re.sub(r'[-_.]+','-',n).lower()
def deps(name,seen):
    k=norm(name)
    if k in seen: return
    seen.add(k)
    try: rq=m.requires(name) or []
    except Exception: return
    for r in rq:
        if 'extra ==' in r or 'extra==' in r: continue
        dn=re.split(r'[\s;<>=!~\[\(]',r.strip(),1)[0]
        if dn: deps(dn,seen)
out={}
for x in mods:
    s=set()
    for d in pd.get(x,[]): deps(d,s)
    out[x]=sorted(s)
print(json.dumps(out))
"""
    try:
        r = subprocess.run([py, "-c", code, json.dumps(sorted(modules))], capture_output=True, timeout=180, creationflags=CREATE_NO_WINDOW)
        return json.loads((r.stdout or b"{}").decode("utf-8", "replace").strip().splitlines()[-1])
    except Exception:
        return {}


# ---------------- 1.2.0 對外服務自動盤點 ----------------
GW_PORT_RX = re.compile(r"(?:127\.0\.0\.1|localhost):(\d{2,5})\b")
GW_CONST_RX = re.compile(r"\b[A-Z][A-Z0-9_]*PORT\s*=\s*(\d{4,5})\b")
# 「"路徑": "http://127.0.0.1:8000/"」這種對照表是轉址：瀏覽器被導去它自己的本機位址，外面的人連不到，不算對外
GW_REDIRECT_RX = re.compile(r"""^\s*["'][^"']+["']\s*:\s*["']https?://(?:127\.0\.0\.1|localhost):\d+""")
GW_REDIRECT_KW = re.compile(r"(?i)\b(return\s+30[1278]|redirect|rewrite\s+\S+\s+https?://)")
GW_PATH_RX = re.compile(r"""[rR]?["']([A-Za-z]:[\\/][^"'\n]+?\.pyw?)["']""")
GW_DIR_RX = re.compile(r"""[rR]?["']([A-Za-z]:[\\/][^"'\n*?<>|]+)["']""")


def scan_gateway_text(text, own_ports=()):
    """從門牌（反向代理）的程式或設定檔找出：轉出去的本機埠、它會啟動／載入的 Python 程式、提到的資料夾。
    註解和轉址不算。寧可多算不少算。"""
    ports, entries, dirs = set(), [], []
    for line in text.splitlines():
        code = line if re.search(r"""["'][^"'\n]*#""", line) else line.split("#", 1)[0]
        if not code.strip() or code.lstrip().startswith(("//", ";")):
            continue
        if not (GW_REDIRECT_RX.search(code) or GW_REDIRECT_KW.search(code)):
            ports |= {int(m.group(1)) for m in GW_PORT_RX.finditer(code)}
            ports |= {int(m.group(1)) for m in GW_CONST_RX.finditer(code)}
        for m in GW_PATH_RX.finditer(code):
            entries.append(m.group(1).replace("\\\\", "\\"))
        for m in GW_DIR_RX.finditer(code):
            d = m.group(1).replace("\\\\", "\\")
            if not re.search(r"\.\w{1,5}$", d):
                dirs.append(d)
    uniq = lambda xs: list(dict.fromkeys(xs))
    return sorted(p for p in ports if p >= 80 and p not in set(own_ports)), uniq(entries), uniq(dirs)


def listening():
    """目前在聽的 TCP 埠：{埠: {"addr": 綁定位址, "pid": 行程}}"""
    try:
        out = subprocess.run(["netstat", "-ano", "-p", "TCP"], capture_output=True, timeout=30, creationflags=CREATE_NO_WINDOW).stdout.decode("utf-8", "replace")
    except Exception:
        return {}
    res = {}
    for line in out.splitlines():
        c = line.split()
        if len(c) >= 5 and c[0] == "TCP" and c[3] in ("LISTENING", "接聽") and c[4].isdigit():
            addr, _, port = c[1].rpartition(":")
            if port.isdigit():
                res.setdefault(int(port), {"addr": addr, "pid": int(c[4])})
    return res


def proc_info(pid):
    """行程的執行檔、命令列、工作目錄。用 ctypes 讀行程環境區塊（不開 PowerShell）；只讀得到同一個使用者的 64 位元行程。"""
    if os.name != "nt":
        return {}
    import ctypes
    from ctypes import wintypes
    k32, ntdll = ctypes.windll.kernel32, ctypes.windll.ntdll
    k32.OpenProcess.restype = wintypes.HANDLE
    k32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
    k32.CloseHandle.argtypes = [wintypes.HANDLE]
    k32.QueryFullProcessImageNameW.argtypes = [wintypes.HANDLE, wintypes.DWORD, wintypes.LPWSTR, ctypes.POINTER(wintypes.DWORD)]
    k32.ReadProcessMemory.argtypes = [wintypes.HANDLE, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t, ctypes.POINTER(ctypes.c_size_t)]
    ntdll.NtQueryInformationProcess.argtypes = [wintypes.HANDLE, ctypes.c_ulong, ctypes.c_void_p, ctypes.c_ulong, ctypes.POINTER(ctypes.c_ulong)]
    h = k32.OpenProcess(0x0410, False, int(pid)) or k32.OpenProcess(0x1000, False, int(pid))
    if not h:
        return {}
    try:
        buf, n = ctypes.create_unicode_buffer(1024), wintypes.DWORD(1024)
        info = {"exe": buf.value if k32.QueryFullProcessImageNameW(h, 0, buf, ctypes.byref(n)) else ""}

        class PBI(ctypes.Structure):
            _fields_ = [("r1", ctypes.c_void_p), ("peb", ctypes.c_void_p), ("r2", ctypes.c_void_p * 2), ("pid", ctypes.c_void_p), ("r3", ctypes.c_void_p)]
        pbi = PBI()
        if ntdll.NtQueryInformationProcess(h, 0, ctypes.byref(pbi), ctypes.sizeof(pbi), None) != 0 or not pbi.peb:
            return info

        def rd(addr, size):
            b, got = (ctypes.c_char * size)(), ctypes.c_size_t()
            return bytes(b[:got.value]) if k32.ReadProcessMemory(h, ctypes.c_void_p(addr), b, size, ctypes.byref(got)) else b""
        d = rd(pbi.peb + 0x20, 8)
        pp = int.from_bytes(d, "little") if len(d) == 8 else 0
        if not pp:
            return info

        def ustr(off):
            d = rd(pp + off, 16)
            if len(d) < 16:
                return ""
            ln, ptr = int.from_bytes(d[0:2], "little"), int.from_bytes(d[8:16], "little")
            return rd(ptr, min(ln, 32766)).decode("utf-16-le", "replace") if ln and ptr else ""
        info["cwd"], info["cmdline"] = ustr(0x38).rstrip("\\"), ustr(0x70)
        return info
    finally:
        k32.CloseHandle(h)


def split_cmdline(cmd):
    if os.name == "nt":
        try:
            import ctypes
            from ctypes import wintypes
            f = ctypes.windll.shell32.CommandLineToArgvW
            f.restype = ctypes.POINTER(wintypes.LPWSTR)
            f.argtypes = [wintypes.LPCWSTR, ctypes.POINTER(ctypes.c_int)]
            n = ctypes.c_int()
            a = f(cmd, ctypes.byref(n))
            return [a[i] for i in range(n.value)]
        except Exception:
            pass
    return [x.strip('"') for x in re.findall(r'"[^"]*"|\S+', cmd or "")]


def classify(exe, args, cwd, isfile=os.path.isfile):
    """這支行程是什麼：Python 服務（哪個直譯器、哪支進入點）、Node 服務（哪個專案資料夾）、還是別的執行檔。"""
    name = re.split(r"[\\/]", exe or (args[0] if args else ""))[-1].lower()
    rest = args[1:] if args else []
    absp = lambda p: os.path.normpath(p if os.path.isabs(p) else os.path.join(cwd or "", p))
    if re.match(r"^python[\dw.]*\.exe$|^python[\d.]*$", name):
        r = {"kind": "python", "interpreter": exe, "entry": ""}
        i = 0
        while i < len(rest):
            a = rest[i]
            if a == "-m" and i + 1 < len(rest):
                r["module"] = rest[i + 1]
                tgt = next((x for x in rest[i + 2:] if re.match(r"^[\w.]+:\w+$", x)), "")      # uvicorn main:app 這種
                cand = absp((tgt.split(":")[0].replace(".", os.sep) if tgt else rest[i + 1].replace(".", os.sep)) + ".py")
                r["entry"] = cand if isfile(cand) else ""
                break
            if a in ("-X", "-W", "-c") :
                i += 2
                continue
            if a.startswith("-"):
                i += 1
                continue
            if a.lower().endswith((".py", ".pyw")):
                r["entry"] = absp(a)
            break
        return r
    nm = os.sep + "node_modules" + os.sep

    def _pkg(p):        # ...\node_modules\@scope\name\... → @scope/name
        seg = p.split(nm)[-1].split(os.sep)
        return "/".join(seg[:2]) if seg and seg[0].startswith("@") else (seg[0] if seg else "")
    if name in ("node.exe", "node", "bun.exe", "deno.exe"):
        script = next((a for a in rest if not a.startswith("-")), "")
        p = absp(script) if script else (cwd or "")
        proj = p.split(nm)[0] if nm in p else (cwd or os.path.dirname(p))
        return {"kind": "node", "interpreter": exe, "entry": p, "project": proj, "entry_pkg": _pkg(p) if nm in p else ""}
    if nm in (exe or ""):      # 裝在專案 node_modules 裡的執行檔（例如 wrangler 的 workerd.exe）：算這個 Node 專案
        return {"kind": "node", "interpreter": exe, "entry": exe, "project": exe.split(nm)[0], "entry_pkg": _pkg(exe)}
    return {"kind": "other", "interpreter": exe, "entry": ""}


def _real(p):
    try:
        return os.path.normcase(os.path.realpath(p))
    except Exception:
        return os.path.normcase(p or "")


def _lock_of(d):
    for _ in range(4):
        if d and os.path.isfile(os.path.join(d, "package-lock.json")):
            return os.path.join(d, "package-lock.json")
        d = os.path.dirname(d or "")
    return ""


def discover():
    """自動盤點對外服務。沒設定 gateway_files 回 None。"""
    gws = [g for g in (CFG.get("gateway_files") or []) if os.path.isfile(g)]
    if not gws:
        return None
    services = CFG.get("exposed_services") or []
    reg_port = {int(x["port"]): x["name"] for x in services if x.get("port")}
    reg_entry = {_real(x.get("entry", "")): x["name"] for x in services if x.get("entry")}
    ports, entries, dirs = set(), [], []
    for g in gws:
        try:
            p, e, d = scan_gateway_text(open(g, encoding="utf-8", errors="replace").read(), ())
        except OSError:
            continue
        ports |= set(p)
        entries += e
        dirs += d
    gw_real = {_real(g) for g in gws}
    gw_ports = {p for p, n in reg_port.items() if _real(next((x.get("entry", "") for x in services if x.get("port") == p), "")) in gw_real}
    ports -= gw_ports
    lis = listening() if os.name == "nt" else {}
    seen_p = data_file("exposure_seen.json")
    seen = load_json(seen_p, {})
    recs = []
    for port in sorted(ports):
        rec = {"port": port, "registered": reg_port.get(port, ""), "live": False, "kind": "unknown", "entry": "", "interpreter": ""}
        li = lis.get(port)
        if li:
            info = proc_info(li["pid"])
            rec.update(classify(info.get("exe", ""), split_cmdline(info.get("cmdline", "")), info.get("cwd", "")))
            rec.update(live=True, bind=li["addr"], seen=now_s())
            if rec["entry"] and _real(rec["entry"]) in reg_entry and reg_entry[_real(rec["entry"])] != rec["registered"]:
                rec["held_by"] = reg_entry[_real(rec["entry"])]     # 例如「要用才啟動」的守門程式先佔著埠，真正的服務啟動後才看得到
            if rec["kind"] == "node":
                rec["lock"] = _lock_of(rec.get("project", ""))
            if not rec.get("held_by"):
                seen[str(port)] = {k: rec.get(k) for k in ("kind", "entry", "interpreter", "project", "lock", "entry_pkg", "seen") if rec.get(k)}
        elif str(port) in seen:
            old = seen[str(port)]
            try:
                fresh = time.time() - time.mktime(time.strptime(old.get("seen", ""), "%Y-%m-%d %H:%M:%S")) < 45 * 86400
            except Exception:
                fresh = False
            if fresh:      # 現在沒在跑（要用才啟動的服務很常見）：沿用上次看到的樣子
                rec.update(old)
        recs.append(rec)
    files = []
    for e in dict.fromkeys(entries):
        for f in (glob.glob(e) if any(c in e for c in "*?") else [e]):
            if os.path.isfile(f) and _real(f) not in gw_real and f not in files:
                files.append(f)
    # 門牌檔裡提到的資料夾若是 Node 專案也算；但門牌自己所在的上層資料夾（整個工作區的根）不算
    locks = [os.path.join(d, "package-lock.json") for d in dict.fromkeys(dirs)
             if os.path.isfile(os.path.join(d, "package-lock.json")) and not any(g.startswith(_real(d).rstrip(os.sep) + os.sep) for g in gw_real)]
    locks += [r["lock"] for r in recs if r.get("lock")]
    lan = sorted(p for p, v in lis.items() if v["addr"] in ("0.0.0.0", "[::]") and p in (ports | set(reg_port)))
    try:
        save_json(seen_p, seen)
    except Exception:
        pass
    return {"ts": now_s(), "gateways": gws, "ports": recs, "entries": files, "npm_locks": list(dict.fromkeys(locks)), "lan_bound": lan}


def analyze():
    """設定 exposed_services: [{"name","entry","port","extra_dirs":[]}]。沒設定就回 None（全部視為對外，舊行為）"""
    global LAST
    services = list(CFG.get("exposed_services") or [])
    if not services:
        return None
    py = CFG.get("exposed_python", sys.executable)
    # 1.2.0：把自動盤點到、但沒登記的對外服務也算進來
    disc = None
    try:
        disc = discover()
    except Exception as ex:
        disc = {"ts": now_s(), "error": repr(ex)[:200], "ports": [], "entries": [], "npm_locks": [], "lan_bound": []}
    if disc is not None:
        have = {_real(x.get("entry", "")) for x in services if x.get("entry")}
        pydir = os.path.normcase(os.path.dirname(py))
        envs, auto = [], []
        for r in disc["ports"]:
            if r.get("kind") != "python" or r.get("held_by"):
                continue
            same = os.path.normcase(os.path.dirname(r.get("interpreter") or "")) == pydir
            if not same and r.get("interpreter"):
                exe = os.path.join(os.path.dirname(r["interpreter"]), "python.exe")
                envs.append(exe if os.path.isfile(exe) else r["interpreter"])      # 別的直譯器：整個環境視為對外
                r["how"] = "env"
            elif r.get("entry") and _real(r["entry"]) not in have and os.path.isfile(r["entry"]):
                have.add(_real(r["entry"]))
                nm = "自動發現 :%d %s" % (r["port"], os.path.basename(r["entry"]))
                services.append({"name": nm, "entry": r["entry"], "port": r["port"], "auto": True})
                auto.append(nm)
                r["how"] = "entry"
            elif r.get("registered"):
                r["how"] = "registered"
        for f in disc["entries"]:
            if _real(f) not in have:
                have.add(_real(f))
                nm = "門牌載入 " + os.path.basename(f)
                services.append({"name": nm, "entry": f, "auto": True})
                auto.append(nm)
        disc["envs"] = list(dict.fromkeys(envs))
        disc["auto_services"] = auto
        # 查不出來的：有程式在聽、但認不出是什麼（不是 Python／Node），沒辦法判定它的漏洞
        disc["unresolved"] = [r["port"] for r in disc["ports"] if r.get("live") and not r.get("registered") and not r.get("how") and not r.get("held_by")
                              and not (r.get("kind") == "node" and r.get("lock"))]
        disc["npm_entry_pkgs"] = {r["lock"]: r.get("entry_pkg", "") for r in disc["ports"] if r.get("lock")}
        # 第一次看到的自動納入項目，記一筆到自動處理紀錄
        ann_p = data_file("exposure_announced.json")
        ann = load_json(ann_p, [])
        fresh = [a for a in auto + ["另一個環境 " + e for e in disc["envs"]] + ["Node 專案 " + l for l in disc["npm_locks"]] if a not in ann]
        if fresh:
            log_action("vuln", "發現 %d 個沒登記的對外服務，已自動納入漏洞判定" % len(fresh), "、".join(os.path.basename(x) if os.sep in x else x for x in fresh)[:380])
            try:
                save_json(ann_p, (ann + fresh)[-300:])
            except Exception:
                pass
        LAST = disc
        try:
            save_json(data_file("exposure_discovered.json"), disc)
        except Exception:
            pass
    per = {}
    allmods = set()
    for s in services:
        mods = static_closure(s["entry"], s.get("extra_dirs", [])) if os.path.exists(s.get("entry", "")) else set()
        per[s["name"]] = set(mods)
        allmods |= mods
    rt = runtime_modules([s["port"] for s in services if s.get("port")])
    for s in services:
        if s.get("port") and str(s["port"]) in rt:
            per[s["name"]] |= rt[str(s["port"])]
            allmods |= rt[str(s["port"])]
    dm = dist_map(py, allmods)
    used = {}
    for name, mods in per.items():
        for m in mods:
            for dist in dm.get(m, []) or []:
                used.setdefault(re.sub(r"[-_.]+", "-", dist).lower(), set()).add(name)
    return {k: sorted(v) for k, v in sorted(used.items())}


if __name__ == "__main__":
    if sys.argv[1:2] == ["discover"]:
        print(json.dumps(discover(), ensure_ascii=False, indent=1))
        sys.exit(0)
    r = analyze()
    print(json.dumps(r, ensure_ascii=False, indent=1) if r is not None else "未設定 exposed_services")
