# -*- coding: utf-8 -*-
"""
OhmShield AI 風險顧問：把「一堆漏洞編號和分數」轉成「先做哪三件事、為什麼、怎麼做」的白話建議。

設計重點（負責任 AI）
  1. 事實層與說人話層分離：漏洞比對、分數、自動修補全是規則程式（vuln_watch / shield_status）；
     AI 只負責「排序、解釋、寫處置建議」，從不執行任何動作。
  2. 去識別化再上送：只送元件名稱、版本、公開的 CVE／KEV 資料、分數與計數；
     檔案路徑、使用者名稱、IP 位址、訪客紀錄一律不上送（scrub()）。
  3. 輸出要過驗證：JSON 格式、元件必須是輸入裡真的有的、CVE 編號不可憑空出現、
     危險指令字樣直接丟掉；整份驗證不過就退回規則版建議（provider=rules）。
  4. 失敗不斷線：沒金鑰、額度用完、網路掛掉、回覆壞掉，都自動退回規則版，介面照常顯示。
  5. 省額度：同樣的輸入 N 小時內直接回快取；每日呼叫上限；手動重新解讀至少間隔 60 秒。

只用 Python 標準函式庫（urllib），維持 OhmShield 零依賴。金鑰不進專案：
  環境變數 ANTHROPIC_API_KEY，或 config.json 的 ai.key_file 指向的檔案。
用法：python core/ai_advisor.py [--refresh] [--dry]     --dry 只印出「會送出去的內容」，不呼叫 API
MIT License.
"""
import os, sys, re, json, time, hashlib, datetime, urllib.request, urllib.error
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from shield_common import CFG, load_json, save_json, now_s

VERSION = "1.1.0"
AI = CFG.get("ai") or {}
MODEL = AI.get("model") or "claude-haiku-5-5"
API_URL = AI.get("api_url") or "https://api.anthropic.com/v1/messages"
DAILY_LIMIT = int(AI.get("daily_limit") or 400)
CACHE_HOURS = float(AI.get("cache_hours") or 6)
MIN_REFRESH_SEC = int(AI.get("min_refresh_sec") or 60)
DATA_DIR = os.path.dirname(CFG["status_file"])
ADVICE_FILE = os.path.join(DATA_DIR, "ai_advice.json")
USAGE_FILE = os.path.join(DATA_DIR, "ai_usage.json")

SEV_RANK = {"CRITICAL": 0, "HIGH": 1, "MODERATE": 2, "MEDIUM": 2, "LOW": 3, "UNKNOWN": 4}
DANGEROUS = re.compile(r"rm\s+-rf|del\s+/[sfq]|format\s+[a-z]:|Remove-Item\s+.*-Recurse|drop\s+table|curl[^|]*\|\s*(sh|bash)|iex\s*\(", re.I)
CVE_RE = re.compile(r"CVE-\d{4}-\d{4,7}", re.I)

SYSTEM = (
    "你是 OhmShield 的資安顧問，對象是沒有資安背景的一人公司負責人。"
    "你只能根據使用者提供的 JSON 資料回答，資料裡沒有的元件、版本、CVE 編號一律不可以編造。"
    "請用繁體中文、白話、不嚇人。修補建議只可使用資料裡的 fixed 版本；標示為 held 的項目代表需要人工評估，不可叫人硬升級。"
    "你只給建議，不執行任何動作；不要建議刪除檔案、格式化或下載執行不明腳本。"
    "只輸出一個 JSON 物件，不要有其他文字，格式："
    '{"headline":"一句話結論(25字內)","summary":"整體狀況白話說明(100字內)",'
    '"actions":[{"priority":1,"component":"必須是輸入裡出現的元件名稱","what":"要做什麼(30字內)",'
    '"why":"為什麼要做(50字內)","how":"怎麼做(60字內)","risk":"low|mid|high"}],'
    '"can_wait":["可以先不管的事，每條 30 字內，最多 3 條"]}。'
    "actions 最多 5 項，依急迫度由高到低；優先順序：已被利用(KEV)、對外服務且嚴重、有現成修補版本者。"
    "每筆漏洞的 fix_priority（now 現在修／soon 盡快／later 排後面）已綜合「是否已遭利用、被利用機率、嚴重度」，請照它排，later 的放 can_wait。"
    "already_handled_no_action_needed 裡的事系統已經處理好（例如版本比對確認已含修補、被降版後已自動修回），只可在 summary 提一句，不可列進 actions。"
    "todo 裡屬於電腦線（line=pc）的事，component 一律填「電腦」；門牌線（line=web）填「門牌」。"
    "如果沒有需要動手的事，actions 給空陣列，headline 直說目前不用做什麼。"
)


# ───────────────────────── 去識別化 ─────────────────────────
_PATH = re.compile(r"[A-Za-z]:\\[^\s\"',;]*|/(?:home|Users|root|mnt)/[^\s\"',;]*")
_IP4 = re.compile(r"\b\d{1,3}(?:\.\d{1,3}){3}\b")
_USER = re.compile(r"\\Users\\[^\\\s]+", re.I)


def scrub(s, limit=200):
    """去掉路徑、IPv4、使用者名稱；截長。非字串轉成字串。"""
    s = "" if s is None else str(s)
    s = _PATH.sub("<path>", s)
    s = _IP4.sub("<ip>", s)
    s = _USER.sub(lambda m: "\\Users\\<user>", s)
    return s[:limit]


# ───────────────────────── 組輸入 ─────────────────────────
def build_input():
    """讀現有報告，組成要給 AI 的精簡、已去識別化的輸入。回傳 (input_dict, allowed_components, allowed_cves)。"""
    st = load_json(CFG["status_file"], {}) or {}
    vr = load_json(CFG.get("vuln_report") or "", {}) or {}
    lines = st.get("lines") or {}
    web, vuln, pc = lines.get("web") or {}, lines.get("vuln") or {}, lines.get("pc") or {}

    best = {}                      # component -> 最嚴重的一筆（只看對外服務使用的）
    for f in vr.get("findings") or []:
        if not f.get("exposed"):
            continue
        k = f.get("component")
        r = SEV_RANK.get(str(f.get("severity")).upper(), 4)
        if k not in best or r < best[k][0]:
            best[k] = (r, f)
    cnt = {}
    for f in vr.get("findings") or []:
        if f.get("exposed"):
            cnt[f.get("component")] = cnt.get(f.get("component"), 0) + 1
    top = sorted(best.values(), key=lambda x: (x[0], str(x[1].get("component"))))[:12]
    findings = [{
        "component": scrub(f.get("component"), 60), "type": f.get("type"), "version": scrub(f.get("version"), 40),
        "severity": f.get("severity"), "cve": [scrub(c, 24) for c in (f.get("cve") or [])[:2]],
        "summary": scrub(f.get("summary"), 140), "fixed": scrub(f.get("fixed"), 40),
        "fix_priority": f.get("prio"), "exploit_probability_epss": f.get("epss"), "known_exploited": bool(f.get("kev")),
        "used_by": [scrub(u, 40) for u in (f.get("used_by") or [])[:4]],
        "more_findings_same_component": max(0, cnt.get(f.get("component"), 1) - 1),
    } for _, f in top]

    kev = [{"component": scrub(k.get("component"), 40), "version": scrub(k.get("version"), 30), "cve": scrub(k.get("cve"), 24),
            "name": scrub(k.get("name"), 100), "added": k.get("added"), "due": k.get("due"),
            "action": scrub(k.get("action"), 160), "status": k.get("status") or "unknown"}
           for k in (vr.get("kev") or []) if k.get("status") != "fixed"][:5]     # 版本比對確認已含修補的不送：不該再叫人去更新
    kev_done = sum(1 for k in (vr.get("kev") or []) if k.get("status") == "fixed")
    healed = [{"pkg": scrub(h.get("pkg"), 40), "from": scrub(h.get("from"), 30), "to": scrub(h.get("to"), 30)} for h in (vr.get("healed") or [])[-3:]]
    patch = vr.get("patch") or {}
    held = [{"pkg": scrub(h.get("pkg"), 40), "cur": scrub(h.get("cur"), 30), "fix": scrub(h.get("fix"), 30), "why": scrub(h.get("why"), 100)}
            for h in (patch.get("held") or [])[:8]]
    rolled = [{"pkg": scrub(h.get("pkg"), 40), "why": scrub(h.get("why"), 100)} for h in (patch.get("rolled_back") or [])[:5]]

    inp = {
        "score": st.get("score"), "level": st.get("level"),
        "lines": {"web_score": web.get("score"), "web_blocked": web.get("blocked"), "web_malicious_unblocked": web.get("malicious"),
                  "vuln_score": vuln.get("score"), "exposed_findings": vuln.get("exposed"), "critical_pkgs": vuln.get("critical_pkgs"),
                  "high_pkgs": vuln.get("high_pkgs"), "kev": vuln.get("kev"),
                  "pc_score": pc.get("score"), "pc_alerts": pc.get("alerts"), "pc_warns": pc.get("warns")},
        "todo": [{"line": t.get("line"), "level": t.get("level"), "text": scrub(t.get("text"), 120)} for t in (st.get("todo") or [])[:8]],
        "exposed_top_findings": findings, "kev": kev,
        "auto_patch": {"held_for_manual_review": held, "rolled_back": rolled},
        "already_handled_no_action_needed": {"known_exploited_but_installed_version_already_patched": kev_done, "auto_restored_after_downgrade": healed},
        "note": "visitor IPs and file paths are intentionally not included",
    }
    comps = {x["component"] for x in findings} | {x["component"] for x in kev} | {x["pkg"] for x in held} | {x["pkg"] for x in rolled}
    comps |= {"general", "整體", "Defender", "電腦", "門牌", "漏洞", "pc", "web", "vuln", "排程工作", "開機自動啟動"}   # 對應電腦／門牌兩條線的待處理項目
    cves = {c.upper() for x in findings for c in x["cve"]} | {x["cve"].upper() for x in kev if x["cve"]}
    return inp, comps, cves


# ───────────────────────── 驗證 AI 輸出 ─────────────────────────
def _extract_json(text):
    t = (text or "").strip()
    t = re.sub(r"^```(?:json)?\s*|\s*```$", "", t, flags=re.I | re.M).strip()
    a, b = t.find("{"), t.rfind("}")
    if a < 0 or b <= a:
        raise ValueError("回覆裡找不到 JSON")
    return json.loads(t[a:b + 1])


def validate(obj, comps, cves):
    """回傳乾淨版建議；任何關鍵欄位不合格就 raise ValueError（外層會退回規則版）。"""
    if not isinstance(obj, dict) or not isinstance(obj.get("headline"), str) or not isinstance(obj.get("summary"), str):
        raise ValueError("缺少 headline／summary")
    acts, dropped = [], 0
    for a in (obj.get("actions") or [])[:8]:
        if not isinstance(a, dict):
            dropped += 1; continue
        comp = str(a.get("component", "")).strip()
        blob = " ".join(str(a.get(k, "")) for k in ("what", "why", "how"))
        bad_cve = any(c.upper() not in cves for c in CVE_RE.findall(blob))
        if comp not in comps or bad_cve or DANGEROUS.search(blob) or not a.get("what"):
            dropped += 1; continue
        acts.append({"priority": len(acts) + 1, "component": scrub(comp, 60), "what": scrub(a.get("what"), 80),
                     "why": scrub(a.get("why"), 140), "how": scrub(a.get("how"), 160),
                     "risk": a.get("risk") if a.get("risk") in ("low", "mid", "high") else "mid"})
        if len(acts) >= 5:
            break
    if not acts and dropped:       # 有給建議但全被擋下 → 退回規則版；本來就沒有要做的事（空清單）則是合格的答案
        raise ValueError("沒有通過驗證的建議項目")
    wait = [scrub(x, 80) for x in (obj.get("can_wait") or []) if isinstance(x, str) and not DANGEROUS.search(x)
            and all(c.upper() in cves for c in CVE_RE.findall(x))][:3]
    return {"headline": scrub(obj["headline"], 60), "summary": scrub(obj["summary"], 260), "actions": acts, "can_wait": wait,
            "dropped_by_validation": dropped}


# ───────────────────────── 規則版（降級用，也是「沒有 AI」的對照組）─────────────────────────
def rule_advice(inp):
    f, kev, held = inp["exposed_top_findings"], inp["kev"], {h["pkg"]: h for h in inp["auto_patch"]["held_for_manual_review"]}
    acts = []
    for k in kev[:2]:
        acts.append({"priority": 0, "component": k["component"], "what": "安裝 %s 的安全更新" % k["component"],
                     "why": "%s 已被實際利用（%s）" % (k["cve"], k["name"][:30]), "how": "執行系統更新，並確認已裝 %s 之後的更新" % (k["added"] or "公告日"), "risk": "high"})
    for x in f:
        if len(acts) >= 5:
            break
        h = held.get(x["component"])
        how = ("修補跨大版本（%s→%s），先在測試環境確認相容再升級" % (h["cur"], h["fix"])) if h else \
              ("升級到 %s" % x["fixed"] if x["fixed"] else "目前沒有修補版，持續追蹤")
        acts.append({"priority": 0, "component": x["component"], "what": "處理 %s 的 %s 漏洞" % (x["component"], x["severity"]),
                     "why": x["summary"][:60] or "已知漏洞", "how": how, "risk": "mid" if h else "low"})
    for i, a in enumerate(acts[:5], 1):
        a["priority"] = i
    lvl = {"green": "整體安全", "yellow": "有幾件事要處理", "red": "需要立刻處理"}.get(inp.get("level"), "請看待處理清單")
    return {"headline": lvl, "summary": "總分 %s。對外服務有 %s 筆已知漏洞待處理（規則版排序，未經 AI 解讀）。" % (inp.get("score"), inp["lines"].get("exposed_findings")),
            "actions": acts[:5], "can_wait": [], "dropped_by_validation": 0}


# ───────────────────────── 呼叫 Claude ─────────────────────────
def _read_key():
    k = os.environ.get("ANTHROPIC_API_KEY", "").strip()
    if k:
        return k
    p = AI.get("key_file")
    if p:
        try:
            with open(p, encoding="utf-8") as f:
                return f.read().strip()
        except OSError:
            return ""
    return ""


def _usage_today():
    u = load_json(USAGE_FILE, {})
    d = datetime.date.today().isoformat()
    return u if u.get("date") == d else {"date": d, "n": 0, "in": 0, "out": 0}


def _bump(usage, tin, tout):
    usage["n"] += 1; usage["in"] += int(tin or 0); usage["out"] += int(tout or 0)
    try:
        save_json(USAGE_FILE, usage)
    except OSError:
        pass


def call_claude(user_text, key):
    # 注意：Haiku 5.5 不接受 temperature；max_tokens 只是上限（中文輸出很吃 token，太小會被截斷成壞 JSON）
    body = {"model": MODEL, "max_tokens": 4096, "system": SYSTEM, "messages": [{"role": "user", "content": user_text}]}
    req = urllib.request.Request(API_URL, data=json.dumps(body).encode("utf-8"), method="POST",
                                 headers={"x-api-key": key, "anthropic-version": "2023-06-01", "content-type": "application/json",
                                          "user-agent": "OhmShield-ai-advisor/" + VERSION})
    with urllib.request.urlopen(req, timeout=60) as r:
        j = json.load(r)
    text = "".join(b.get("text", "") for b in j.get("content", []) if b.get("type") == "text")
    return text, j.get("usage") or {}


# ───────────────────────── 對外入口 ─────────────────────────
def cached():
    """上次的建議。狀態已經跟當時不一樣（輸入內容變了）就標 stale，介面會提示「這是舊狀況的建議」。"""
    r = load_json(ADVICE_FILE, None)
    if r and r.get("input_hash"):
        try:
            payload = json.dumps(build_input()[0], ensure_ascii=False, sort_keys=True)
            r["stale"] = hashlib.sha1(payload.encode("utf-8")).hexdigest()[:16] != r["input_hash"]
        except Exception:
            pass
    return r


def advise(refresh=False):
    inp, comps, cves = build_input()
    payload = json.dumps(inp, ensure_ascii=False, sort_keys=True)
    h = hashlib.sha1(payload.encode("utf-8")).hexdigest()[:16]
    old = cached()
    now = time.time()
    if old and old.get("input_hash") == h and now - old.get("epoch", 0) < CACHE_HOURS * 3600 and old.get("provider") != "rules":
        old["cached"] = True
        return old
    if refresh and old and now - old.get("epoch", 0) < MIN_REFRESH_SEC:
        old["cached"] = True; old["note"] = "距離上次解讀不到 %d 秒，先顯示上次結果" % MIN_REFRESH_SEC
        return old

    usage = _usage_today()
    res = {"ok": True, "version": VERSION, "ts": now_s(), "epoch": now, "input_hash": h, "cached": False,
           "provider": "rules", "model": None, "calls_today": usage["n"], "daily_limit": DAILY_LIMIT, "fallback_reason": None}
    key = _read_key()
    try:
        if not key:
            raise RuntimeError("未設定 API 金鑰")
        if usage["n"] >= DAILY_LIMIT:
            raise RuntimeError("今日 AI 呼叫已達上限 %d" % DAILY_LIMIT)
        text, u = call_claude("以下是 OhmShield 目前的資安狀態（已去識別化）：\n" + payload, key)
        _bump(usage, u.get("input_tokens"), u.get("output_tokens"))
        res["advice"] = validate(_extract_json(text), comps, cves)
        res.update(provider="anthropic", model=MODEL, calls_today=usage["n"], tokens={"in": u.get("input_tokens"), "out": u.get("output_tokens")})
    except urllib.error.HTTPError as e:
        res["fallback_reason"] = "API HTTP %s" % e.code
    except Exception as e:
        res["fallback_reason"] = scrub(e, 120)
    if res["provider"] == "rules":
        res["advice"] = rule_advice(inp)
    try:
        save_json(ADVICE_FILE, res)
    except OSError:
        pass
    return res


if __name__ == "__main__":
    if "--dry" in sys.argv:
        print(json.dumps(build_input()[0], ensure_ascii=False, indent=1))
    else:
        r = advise(refresh="--refresh" in sys.argv)
        print(json.dumps({k: v for k, v in r.items() if k != "epoch"}, ensure_ascii=False, indent=1))
