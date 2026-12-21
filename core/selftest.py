# -*- coding: utf-8 -*-
"""OhmShield 自我測試：不連網、不寫檔，只驗判定邏輯。用法：python core/selftest.py"""
import importlib.util, collections, os, sys
spec = importlib.util.spec_from_file_location("m", os.path.join(os.path.dirname(os.path.abspath(__file__)), "ip_intel.py"))
m = importlib.util.module_from_spec(spec); spec.loader.exec_module(m)


def S(ua, paths, cty="US", admin=0, selfua=0):
    return {"n": len(paths), "ua": collections.Counter({ua: len(paths)}), "paths": collections.Counter(paths),
            "scan": collections.Counter([p for p in paths if m.SCAN_P.search(p)]), "mins": collections.Counter({1: len(paths)}),
            "first": "a", "last": "b", "cty": cty, "admin": admin, "self_ua": selfua}

MAC = "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36"
IPH = "Mozilla/5.0 (iPhone; CPU iPhone OS 18_7 like Mac OS X) AppleWebKit/605.1.15 Line/14.1"
CASES = [
    ("自家健康檢查", S("Mozilla/5.0 ohm-health", ["/"], "TW", selfua=1), {"org": "Chunghwa Telecom"}, "self", ""),
    (".env 掃描（DO）", S(MAC, ["/.env", "/wp-login.php"]), {"org": "DigitalOcean, LLC"}, "malicious", "block"),
    ("zgrab 掃描器", S("Mozilla/5.0 zgrab/0.x", ["/"]), {"org": "Censys"}, "malicious", "block"),
    ("冒充 Googlebot", S("Mozilla/5.0 (compatible; Googlebot/2.1)", ["/"]), {"org": "OVH SAS", "ptr": "vps.ovh.net"}, "hosting", ""),
    ("真 Googlebot", S("Mozilla/5.0 (compatible; Googlebot/2.1)", ["/"]), {"org": "Google LLC", "ptr": "crawl-66-249-66-1.googlebot.com"}, "searchbot", ""),
    ("LINE 預覽", S("facebookexternalhit/1.1;line-poker/1.0", ["/racing/"], "JP"), {"org": "LINE", "ptr": "poker-108.line-apps.com"}, "platform", ""),
    ("站長 iPhone", S(IPH, ["/admin", "/00_公司管理/x", "/figure/"], "TW", admin=2), {"org": "Taiwan Mobile Co., Ltd."}, "boss", ""),
    ("台灣真人（LINE 內開）", S(IPH, ["/figure/", "/menu3d/"], "TW"), {"org": "Taiwan Mobile Co., Ltd."}, "human", ""),
    ("微軟連結檢查", S(MAC, ["/"]), {"org": "Microsoft"}, "platform", ""),
    ("Palo Alto 盤點", S("Mozilla/5.0 (Windows NT 10.0)", ["/"]), {"org": "Palo Alto Networks, Inc"}, "hosting", ""),
    ("Palo Alto 打攻擊路徑", S("x", ["/.env"]), {"org": "Palo Alto Networks, Inc"}, "malicious", "block"),
    ("curl on AWS", S("curl/8.4", ["/"]), {"org": "Amazon.com, Inc."}, "hosting", ""),
    ("/admin 不算掃描", S(MAC, ["/admin"], "US"), {"org": "Comcast"}, "human", ""),
]
fail = 0
for name, s, net, kind, act in CASES:
    r = m.classify("1.2.3.4", s, net, set())
    ok = r["kind"] == kind and r["action"] == act
    fail += not ok
    print(("PASS" if ok else "FAIL"), name, "->", r["kind"], r["label"], r["action"])
# vuln_watch：修補版本挑選
spec2 = importlib.util.spec_from_file_location("v", os.path.join(os.path.dirname(os.path.abspath(__file__)), "vuln_watch.py"))
v = importlib.util.module_from_spec(spec2); spec2.loader.exec_module(v)
VC = [("挑高於目前的最小修補版", v.pick_fixed("2.6.3", ["2.5.0", "2.7.0", "2.8.0"]), "2.7.0"),
      ("0.x 次版號算大版本", v._major("0.14.0") != v._major("0.16.0"), True),
      ("同大版本", v._major("6.14.2") == v._major("6.21.1"), True),
      ("跨大版本", v._major("9.5.0") == v._major("12.3.0"), False)]
for name, got, want in VC:
    ok = got == want
    fail += not ok
    print(("PASS" if ok else "FAIL"), name, "->", got)
# ai_advisor：去識別化＋輸出驗證（離線，不呼叫 API）
spec3 = importlib.util.spec_from_file_location("a", os.path.join(os.path.dirname(os.path.abspath(__file__)), "ai_advisor.py"))
ai = importlib.util.module_from_spec(spec3); spec3.loader.exec_module(ai)
_comps, _cves = {"pillow", "general"}, {"CVE-2026-0001"}
def _ok_act(**kw):
    a = {"component": "pillow", "what": "升級", "why": "嚴重漏洞", "how": "升級到 13.0.0", "risk": "low"}; a.update(kw); return a
def _val(acts):
    try:
        return len(ai.validate({"headline": "h", "summary": "s", "actions": acts}, _comps, _cves)["actions"])
    except ValueError:
        return -1
_inp = {"score": 80, "level": "yellow", "lines": {"exposed_findings": 3}, "kev": [],
        "exposed_top_findings": [{"component": "pillow", "severity": "CRITICAL", "summary": "x", "fixed": "13.0.0"}],
        "auto_patch": {"held_for_manual_review": [], "rolled_back": []}}
AC = [("去識別化：路徑／IP／使用者名稱", ai.scrub(r"C:\\Users\\alice\\x\\py.exe 203.0.113.9") == "<path> <ip>", True),
      ("驗證：合格建議保留", _val([_ok_act()]), 1),
      ("驗證：輸入裡沒有的元件被擋", _val([_ok_act(component="nginx"), _ok_act()]), 1),
      ("驗證：憑空出現的 CVE 被擋", _val([_ok_act(why="CVE-2099-9999 很危險"), _ok_act(why="CVE-2026-0001")]), 1),
      ("驗證：危險指令被擋", _val([_ok_act(how="rm -rf /")]), -1),
      ("驗證：全部不合格 → 退回規則版", _val([_ok_act(component="nginx")]), -1),
      ("驗證：本來就沒事要做（空清單）→ 合格，不退回規則版", _val([]), 0),
      ("規則版建議可用", len(ai.rule_advice(_inp)["actions"]), 1),
      ("回覆含 ```json 圍欄也能解析", ai._extract_json('```json\n{"a":1}\n```'), {"a": 1})]
for name, got, want in AC:
    ok = got == want
    fail += not ok
    print(("PASS" if ok else "FAIL"), name, "->", got)
# 1.6.0：KEV 精準判定、優先序、降版元兇說明、燈號持續時間（都是純邏輯，不連網、不寫檔）
_chrome = [["cpe:2.3:a:google:chrome:*:*:*:*:*:*:*:*", "", "123.0.6312.122", ""]]
_win = [["cpe:2.3:o:microsoft:windows_11_24h2:*:*:*:*:*:*:x64:*", "", "10.0.26100.7171", ""]]
_cul = {"when": "2026-10-24 07:37:39", "with": [{"name": "mmh3", "version": "5.3.1", "req": ""}],
        "suspect": [{"name": "fastembed", "version": "0.9.0", "req": 'pillow (>=10.3.0,<13.0) ; python_version >= "3.10"'}]}
spec4 = importlib.util.spec_from_file_location("st", os.path.join(os.path.dirname(os.path.abspath(__file__)), "shield_status.py"))
ss = importlib.util.module_from_spec(spec4); spec4.loader.exec_module(ss)
_hist_rows = [{"ts": "2026-01-01 00:00:00", "score": 95, "level": "green"}, {"ts": "2026-01-02 00:00:00", "score": 80, "level": "yellow"},
              {"ts": "2026-01-05 00:00:00", "score": 50, "level": "red"}]
_orig_rows = ss._rows
ss._rows = lambda p: list(_hist_rows)
_h = ss._history({"ts": "2026-01-06 00:00:00", "score": 50, "level": "red", "lines": {}, "todo": []}, write=False)
ss._rows = _orig_rows
EV = [("KEV：瀏覽器早就更新過 → 已含修補", v.kev_decide("Chrome", "159.0.8154.60", _chrome), ("fixed", "123.0.6312.122")),
      ("KEV：版本還在受影響範圍 → 未修", v.kev_decide("Chrome", "120.0.6099.1", _chrome)[0], "affected"),
      ("KEV：同一個 Windows 分支比修補層級", v.kev_decide("Windows", "10.0.26100.5000", _win)[0], "affected"),
      ("KEV：Windows 分支不在公告清單 → 無法判定（不亂報）", v.kev_decide("Windows", "10.0.26300.10253", _win)[0], "unknown"),
      ("KEV：公告沒給版本範圍 → 無法判定", v.kev_decide("Git", "2.55.0", [["cpe:2.3:a:git-scm:git:*:*:*:*:*:*:*:*", "", "", ""]])[0], "unknown"),
      ("優先序：已有人在利用 → 現在修", v.priority({"kev": True, "severity": "LOW"}), "now"),
      ("優先序：被利用機率高且嚴重 → 現在修", v.priority({"epss": 0.2, "severity": "HIGH"}), "now"),
      ("優先序：機率高但不嚴重 → 排後面", v.priority({"epss": 0.2, "severity": "LOW"}), "later"),
      ("優先序：嚴重但沒人在利用 → 盡快", v.priority({"epss": 0.001, "severity": "CRITICAL"}), "soon"),
      ("降版元兇：指出一起裝進來、且有版本上限要求的那個", v.culprit_text(_cul), "2026-10-24 07:37 安裝 fastembed 0.9.0 時被一起換掉（它要求 pillow (>=10.3.0,<13.0)）"),
      ("降版元兇：查不到就不亂講", v.culprit_text(None), ""),
      ("燈號：紅燈從哪天開始", _h["since"], "2026-01-05 00:00:00"),
      ("燈號：從哪天開始不是綠燈（黃、紅都算）", _h["not_green_since"], "2026-01-02 00:00:00")]
for name, got, want in EV:
    ok = got == want
    fail += not ok
    print(("PASS" if ok else "FAIL"), name, "->", got)
# 1.7.0：對外服務自動盤點（純邏輯：解析門牌檔、判斷行程是什麼、Node 專案哪些套件算執行期）
spec5 = importlib.util.spec_from_file_location("ex", os.path.join(os.path.dirname(os.path.abspath(__file__)), "exposure.py"))
ex = importlib.util.module_from_spec(spec5); spec5.loader.exec_module(ex)
_gw = '''
API = "http://127.0.0.1:5000"            # 後端
SHOP_PORT = 8766
REDIRECTS = {
    "/erase": "http://127.0.0.1:8000/",
}
# old = "http://127.0.0.1:9999"
SVC = r"D:\\site\\api\\app.py"
location /x { proxy_pass http://localhost:3010; }
location /y { return 302 http://localhost:7000/; }
'''
_ports, _ents, _dirs = ex.scan_gateway_text(_gw, ())
_sep = os.sep
_c1 = ex.classify("C:\\Py\\pythonw.exe", ["pythonw.exe", "-X", "utf8", "server.py", "--port", "1"], "D:\\site", isfile=lambda p: True)
_c2 = ex.classify("C:\\Py\\python.exe", ["python", "-m", "uvicorn", "main:app", "--port", "8000"], "D:\\api", isfile=lambda p: True)
_c3 = ex.classify("D:\\proj" + _sep + "node_modules" + _sep + "@cloudflare" + _sep + "workerd-windows-64" + _sep + "bin" + _sep + "workerd.exe", ["workerd.exe", "serve"], "D:\\proj")
_c4 = ex.classify("C:\\Program Files\\nginx\\nginx.exe", ["nginx.exe"], "C:\\")
import json as _json, tempfile as _tf
_lk = os.path.join(_tf.gettempdir(), "ohmshield_selftest_lock.json")
with open(_lk, "w", encoding="utf-8") as _f:
    _json.dump({"packages": {"": {"name": "app"}, "node_modules/react": {"version": "1"}, "node_modules/vitest": {"version": "1", "dev": True},
                             "node_modules/wrangler": {"version": "1", "dev": True, "dependencies": {"miniflare": "1"}},
                             "node_modules/miniflare": {"version": "1", "dev": True}}}, _f)
_rt = v.npm_runtime_names(_lk, ["wrangler"])
os.remove(_lk)
XC = [("門牌檔：代理出去的埠抓得到（含常數、nginx proxy_pass）", _ports, [3010, 5000, 8766]),
      ("門牌檔：轉址表、return 302、註解裡的埠不算對外", any(p in _ports for p in (8000, 7000, 9999)), False),
      ("門牌檔：會啟動的程式抓得到", _ents, ["D:\\site\\api\\app.py"]),
      ("行程：python 相對路徑的進入點用工作目錄補成完整路徑", (_c1["kind"], _c1["entry"]), ("python", os.path.normpath("D:\\site" + _sep + "server.py"))),
      ("行程：python -m uvicorn main:app → main.py", os.path.basename(_c2["entry"]), "main.py"),
      ("行程：裝在專案 node_modules 裡的執行檔算那個 Node 專案", (_c3["kind"], _c3["project"], _c3["entry_pkg"]), ("node", "D:\\proj", "@cloudflare/workerd-windows-64")),
      ("行程：認不出來的執行檔標成 other（不亂猜）", _c4["kind"], "other"),
      ("Node 專案：執行期套件算對外、純開發工具不算", ("react" in _rt, "vitest" in _rt), (True, False)),
      ("Node 專案：實際在跑的那支（wrangler）往下的相依也算", ("wrangler" in _rt, "miniflare" in _rt), (True, True))]
for name, got, want in XC:
    ok = got == want
    fail += not ok
    print(("PASS" if ok else "FAIL"), name, "->", got)
total = len(CASES) + len(VC) + len(AC) + len(EV) + len(XC)
print("%d/%d 通過" % (total - fail, total))
sys.exit(1 if fail else 0)
