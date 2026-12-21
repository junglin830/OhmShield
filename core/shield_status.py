# -*- coding: utf-8 -*-
"""
OhmShield 總狀態：把「網頁門牌（IP 情報）」「漏洞情報」「電腦（SecGuard 報告，選填）」合成一個分數、
紅黃綠燈與待處理清單，寫到 shield_status.json。視窗程式的常駐圖示、OSCLAW、LINE 查詢都讀這一份。
  python shield_status.py          # 重算並印出
MIT License.
"""
import os, sys, json, time, datetime, subprocess
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from shield_common import CFG, load_json, save_json, now_s, Lock, log_action, read_actions, data_file

VERSION = "1.5.1"   # 1.5.1：已決定保留的項目不列待辦。 1.5.0：觀察中項目與高權限排程建議進待辦、對外高風險漏洞講明套件與來源。 1.4.0：對外服務自動盤點的結果進待辦。 1.3.0：燈號持續多久、分數走勢、自動處理紀錄、修補回歸與 KEV 精準判定進待辦、電腦線過期自檢、久未轉綠提醒
LAMP = {"green": "綠燈", "yellow": "黃燈", "red": "紅燈"}
ESCALATE_AFTER_DAYS = 3     # 連續幾天不是綠燈、而且有警報級待辦，才提醒一次
ESCALATE_EVERY_DAYS = 7     # 之後每隔幾天再提醒（不洗版）


def _age_h(ts):
    try:
        return (time.time() - datetime.datetime.strptime(ts, "%Y-%m-%d %H:%M:%S").timestamp()) / 3600
    except Exception:
        return None


def build(write=True):
    notes = load_json(CFG["ip_notes"], {})
    vw = load_json(CFG["vuln_report"], {})
    bl = load_json(CFG["blocklist"], {})
    sg = load_json(CFG.get("secguard_report", ""), None) if CFG.get("secguard_report") else None
    todo, lines = [], {}

    # ── 網頁門牌 ──
    nm = notes.get("_meta", {})
    ips = notes.get("ips", {})
    web = 100
    age = _age_h(nm.get("last_run", ""))
    open_mal = [ip for ip, v in ips.items() if v.get("kind") == "malicious" and not v.get("blocked") and ip not in bl]
    if age is None:
        web -= 30
        todo.append({"line": "web", "level": "warn", "text": "IP 情報引擎尚未執行過"})
    elif age > 3:
        web -= 20
        todo.append({"line": "web", "level": "warn", "text": "IP 情報引擎 %.0f 小時沒有巡檢（排程可能停了）" % age})
    if open_mal:
        web -= min(40, 15 * len(open_mal))
        todo.append({"line": "web", "level": "alert", "text": "%d 個惡意 IP 尚未封鎖：%s" % (len(open_mal), "、".join(open_mal[:3]))})
    counts = nm.get("counts", {})
    lines["web"] = {"score": max(0, web), "ips": nm.get("total", 0), "blocked": len(bl), "malicious": counts.get("malicious", 0),
                    "humans": counts.get("human", 0), "last_run": nm.get("last_run", ""),
                    "auto_blocked_last_run": len(nm.get("auto_blocked_last_run", []) or [])}

    # ── 漏洞情報 ──
    vm = vw.get("_meta", {})
    vuln = 100
    F = vw.get("findings", []) or []
    exp = [f for f in F if f.get("exposed")]
    crit = sorted({f["component"] for f in exp if f.get("severity") == "CRITICAL"})
    high = sorted({f["component"] for f in exp if f.get("severity") == "HIGH"})
    vuln -= min(45, 15 * len(crit)) + min(25, 3 * len(high))
    vage = _age_h(vm.get("last_run", ""))
    if vage is None:
        vuln = min(vuln, 70)
        todo.append({"line": "vuln", "level": "warn", "text": "漏洞情報尚未執行過"})
    elif vage > 30:
        vuln -= 15
        todo.append({"line": "vuln", "level": "warn", "text": "漏洞情報 %.0f 小時沒有巡檢" % vage})
    def _where(fs):      # 這些漏洞在哪個服務／哪個專案：待辦要講得出「去哪裡修」
        src = []
        for f in fs:
            if f.get("type") == "npm":
                src.append("Node 專案 " + os.path.basename(os.path.dirname(f.get("where", ""))))
            else:
                src += [u for u in (f.get("used_by") or [])] or [os.path.basename(os.path.dirname(os.path.dirname(f.get("where", ""))) or "")]
        src = [x for x in dict.fromkeys(src) if x]
        return "（%s）" % "、".join(src[:3]) if src else ""
    if crit:
        todo.append({"line": "vuln", "level": "alert", "text": "對外服務有嚴重漏洞未修：%s%s" % ("、".join(crit[:5]), _where([f for f in exp if f.get("severity") == "CRITICAL"]))})
    if high:        # 扣了分就要講得出為什麼
        todo.append({"line": "vuln", "level": "warn", "text": "對外服務還有 %d 個套件有高風險漏洞：%s%s" % (
            len(high), "、".join(high[:6]), _where([f for f in exp if f.get("severity") == "HIGH"]))})
    now_pk = sorted({f["component"] for f in exp if f.get("prio") == "now"})
    if now_pk:
        vuln -= 10
        todo.append({"line": "vuln", "level": "alert", "text": "對外服務的漏洞已有人在利用或被利用機率高，優先修：%s%s" % ("、".join(now_pk[:5]), _where([f for f in exp if f.get("prio") == "now"]))})
    for r in vw.get("regressions") or []:      # 修好的被別的安裝降回去：講清楚是誰、什麼時候，並說會自己修回
        todo.append({"line": "vuln", "level": "warn", "text": "修好的 %s %s 被降回 %s（%s），下一次巡檢會自動修回" % (
            r["pkg"], r["floor"], r["cur"], r.get("why") or "被其他安裝換掉")})
    for h in (vw.get("healed") or [])[-3:]:
        a = _age_h(h.get("ts", ""))
        if a is not None and a <= 24 and h.get("services"):
            todo.append({"line": "vuln", "level": "info", "text": "已把 %s %s %s；%s 重啟後生效" % (h["pkg"], "升級到" if h.get("kind") == "patch" else "修回", h["to"], "、".join(h["services"]))})
    ex = vw.get("exposure") or {}
    if ex.get("unresolved"):
        vuln -= 5
        todo.append({"line": "vuln", "level": "warn", "text": "門牌有轉出去、但認不出是哪種程式的埠：%s（沒辦法判定它的漏洞，請加進 exposed_services）" % "、".join(str(p) for p in ex["unresolved"][:6])})
    if ex.get("lan_bound"):
        todo.append({"line": "vuln", "level": "info", "text": "有對外服務綁在所有網路介面，同一個區網的裝置可以不經門牌直接連：%s" % "、".join(str(p) for p in ex["lan_bound"][:8])})
    kev_aff = [k for k in vw.get("kev") or [] if k.get("status") == "affected"]
    kev_unk = [k for k in vw.get("kev") or [] if k.get("status", "unknown") == "unknown"]
    if kev_aff:
        vuln -= min(16, 8 * len(kev_aff))
        for k in kev_aff[:3]:
            todo.append({"line": "vuln", "level": "warn", "text": "%s %s 有已遭攻擊利用的漏洞還沒更新（%s）%s" % (
                k["component"], k.get("version", ""), k["cve"], "，更新到 %s 以上" % k["fixed_in"] if k.get("fixed_in") else "")})
    if kev_unk:
        todo.append({"line": "vuln", "level": "info", "text": "%s 有近期已遭利用的漏洞，無法自動判定是否已修：確認系統更新是最新的" % "、".join(sorted({k["component"] for k in kev_unk}))})
    local_n = len([f for f in F if not f.get("exposed")])
    if local_n:
        todo.append({"line": "vuln", "level": "info", "text": "本機工具環境（不對外）還有 %d 筆已知漏洞，不影響對外安全，有空再整理" % local_n})
    held = (vw.get("patch") or {}).get("held") or []
    if held:
        todo.append({"line": "vuln", "level": "info", "text": "%d 個套件需人工評估（跨大版本／核心套件）：%s" % (len(held), "、".join(h["pkg"] for h in held[:5]))})
    for n in vw.get("notes", []) or []:
        if n.startswith("⚠"):
            vuln -= 10
            todo.append({"line": "vuln", "level": "alert", "text": n.lstrip("⚠ ")})
    lines["vuln"] = {"score": max(0, vuln), "packages": vm.get("packages_checked", 0), "exposed": vm.get("exposed_findings", 0), "local": local_n,
                     "exposed_packages": vm.get("exposed_packages"), "exposure_mode": vm.get("exposure_mode"),
                     "critical_pkgs": crit, "high_pkgs": len(high), "kev": len(kev_aff) + len(kev_unk), "kev_affected": len(kev_aff),
                     "kev_fixed": sum(1 for k in vw.get("kev") or [] if k.get("status") == "fixed"), "prio_now": len(now_pk),
                     "regressions": len(vw.get("regressions") or []), "healed": len(vw.get("healed") or []),
                     "auto_services": vm.get("auto_services", 0), "exposure_unresolved": len(ex.get("unresolved") or []), "last_run": vm.get("last_run", ""),
                     "patched_last": len((vw.get("patch") or {}).get("patched") or [])}

    # ── 電腦（SecGuard 報告，選填）──
    if sg:
        pc = sg.get("score")
        page = _age_h(sg.get("ts", ""))
        if isinstance(pc, (int, float)) and page is not None and page > 24 * 35:   # 完整巡檢是每月一次；超過 35 天＝排程停了
            pc = max(0, pc - 15)
            todo.append({"line": "pc", "level": "warn", "text": "電腦完整巡檢 %.0f 天沒跑（排程可能停了）" % (page / 24)})
        lines["pc"] = {"score": pc if isinstance(pc, (int, float)) else None, "last_run": sg.get("ts", ""), "quick_run": sg.get("quick_ts", ""),
                       "alerts": (sg.get("counts") or {}).get("alert", 0), "warns": (sg.get("counts") or {}).get("warn", 0),
                       "auto_triaged": sum(1 for f in sg.get("findings", []) or [] if f.get("auto")),
                       "watching": sum(1 for f in sg.get("findings", []) or [] if f.get("watch") and not f.get("kept")),
                       "kept": sum(1 for f in sg.get("findings", []) or [] if f.get("kept"))}
        for f in sg.get("findings", []) or []:
            if f.get("level") in ("alert", "warn") and not f.get("noscore"):  # 防火牆等不計分項不進待辦
                first = (f.get("detail") or "").split("\n")[0].strip()
                # 「跟基準線不一樣」這種標題太籠統：把第一筆實際內容帶上，待辦一眼看得懂是什麼
                todo.append({"line": "pc", "level": f["level"], "text": f.get("title", "") + (("：" + first[:110]) if str(f.get("id", "")).startswith("changed_") and first else "")})
        for f in sg.get("findings", []) or []:      # 觀察名單：沒變化也列一行，讓人知道它還在被看著
            if f.get("kept") and f.get("level") == "info":
                continue                            # 已決定保留、沒有變化：不是待辦
            if f.get("watch") and f.get("level") == "info":
                todo.append({"line": "pc", "level": "info", "text": f.get("title", "") + "（沒有變化）"})
            elif f.get("id") == "priv_user_tasks":
                todo.append({"line": "pc", "level": "info", "text": f.get("title", "")})
        # 電腦線自己查過並判定「不用人處理」的事（例如 Defender 誤判自家 AI 工具的指令）：記進自動處理紀錄，一件只記一次
        if write:
            seen_p = data_file("pc_auto_seen.json")
            seen = load_json(seen_p, [])
            fresh = [f for f in sg.get("findings", []) or [] if f.get("auto") and f.get("fp") and f["fp"] not in seen]
            for f in fresh:
                log_action("pc", f.get("title", "")[:120], f.get("auto_note") or (f.get("detail") or "").split("\n")[0])
                seen.append(f["fp"])
            if fresh:
                try:
                    save_json(seen_p, seen[-300:])
                except Exception:
                    pass

    scores = [v["score"] for v in lines.values() if isinstance(v.get("score"), (int, float))]
    total = round(0.4 * min(scores) + 0.6 * (sum(scores) / len(scores))) if scores else 0
    level = "green" if total >= 85 and not any(t["level"] == "alert" for t in todo) else "yellow" if total >= 60 else "red"
    order = {"alert": 0, "warn": 1, "info": 2}
    todo.sort(key=lambda t: order.get(t["level"], 3))
    st = {"version": VERSION, "ts": now_s(), "score": total, "level": level, "lines": lines, "todo": todo[:20]}
    st.update(_history(st, write))
    st["actions"] = read_actions(12)
    st["summary"] = summary_text(total, level, lines, todo, st)
    if write:
        try:
            with Lock("status", timeout=5, stale=60):
                save_json(CFG["status_file"], st)
        except Exception:
            pass
        _escalate(st, todo)
    return st


def _rows(p):
    try:
        with open(p, encoding="utf-8") as f:
            return [json.loads(l) for l in f.read().splitlines() if l.strip()]
    except Exception:
        return []


def _history(st, write=True):
    """分數走勢與「這個燈號持續多久」。分數或燈號有變、或隔了一天，才寫一筆（不會每次重新整理都長）。"""
    p = data_file("score_history.jsonl")
    rows = _rows(p)
    cur = {"ts": st["ts"], "score": st["score"], "level": st["level"],
           "web": (st["lines"].get("web") or {}).get("score"), "vuln": (st["lines"].get("vuln") or {}).get("score"),
           "pc": (st["lines"].get("pc") or {}).get("score")}
    last = rows[-1] if rows else None
    changed = (not last) or last.get("level") != cur["level"] or last.get("score") != cur["score"] or (_age_h(last.get("ts", "")) or 99) >= 24
    if changed:
        if write:
            try:
                with Lock("history", timeout=5, stale=60):
                    rows = (_rows(p) + [cur])[-2000:]
                    tmp = p + ".tmp"
                    with open(tmp, "w", encoding="utf-8") as f:
                        f.write("\n".join(json.dumps(r, ensure_ascii=False) for r in rows) + "\n")
                    os.replace(tmp, p)
                if last and last.get("level") != cur["level"]:
                    log_action("shield", "燈號 %s → %s（%s 分）" % (LAMP.get(last.get("level"), "？"), LAMP[cur["level"]], cur["score"]),
                               "；".join(t["text"] for t in st["todo"] if t["level"] == "alert")[:300],
                               level="info" if cur["level"] == "green" else "warn")
            except Exception:
                pass
        else:
            rows = rows + [cur]
    since = ng_since = cur["ts"]
    for r in reversed(rows):                 # 這個燈號從什麼時候開始
        if r.get("level") != cur["level"]:
            break
        since = r.get("ts") or since
    if cur["level"] != "green":
        for r in reversed(rows):             # 從什麼時候開始不是綠燈（黃、紅都算）
            if r.get("level") == "green":
                break
            ng_since = r.get("ts") or ng_since
    days = lambda ts: round((_age_h(ts) or 0) / 24, 1)
    return {"since": since, "level_days": days(since),
            "not_green_since": ng_since if cur["level"] != "green" else "", "days_not_green": days(ng_since) if cur["level"] != "green" else 0,
            "history": [[r.get("ts", "")[:16], r.get("score"), r.get("level")] for r in rows[-90:]]}


def _escalate(st, todo):
    """久未轉綠提醒：連續 3 天以上不是綠燈、而且有警報級待辦，才提醒一次，之後每 7 天一次。
    紅燈掛了很久沒人看到，比多一則通知嚴重；但也不洗版。"""
    hook = CFG.get("notify_command")
    alerts = [t["text"] for t in todo if t["level"] == "alert"]
    if not hook or st["level"] == "green" or not alerts or st.get("days_not_green", 0) < ESCALATE_AFTER_DAYS:
        return False
    p = data_file("escalation.json")
    last = load_json(p, {}).get("last", "")
    if last and (_age_h(last) or 0) < 24 * ESCALATE_EVERY_DAYS:
        return False
    msg = "資安中心已 %d 天不是綠燈（目前%s %d 分）：%s" % (st["days_not_green"], LAMP[st["level"]], st["score"], alerts[0][:80])
    try:
        save_json(p, {"last": now_s(), "msg": msg})
        subprocess.Popen((hook if isinstance(hook, list) else [hook]) + [msg], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                         stderr=subprocess.DEVNULL, creationflags=0x08000000 if os.name == "nt" else 0)
        log_action("shield", "提醒：已 %d 天不是綠燈" % st["days_not_green"], alerts[0], level="warn")
        return True
    except Exception:
        return False


def summary_text(total, level, lines, todo, st=None):
    lamp = {"green": "🟢 正常", "yellow": "🟡 注意", "red": "🔴 警報"}[level]
    w, v = lines.get("web", {}), lines.get("vuln", {})
    parts = ["資安總分 %d（%s）" % (total, lamp),
             "門牌：%d 個 IP 已辨識、%d 個已封鎖" % (w.get("ips", 0), w.get("blocked", 0)),
             "漏洞：對外 %d 筆%s" % (v.get("exposed", 0), "，嚴重：" + "、".join(v["critical_pkgs"][:3]) if v.get("critical_pkgs") else "")]
    if "pc" in lines and lines["pc"].get("score") is not None:
        parts.append("電腦：%s 分" % lines["pc"]["score"])
    act = [t["text"] for t in todo if t["level"] == "alert"][:2]
    if act:
        parts.append("待處理：" + "；".join(act))
    if st and level != "green" and st.get("days_not_green", 0) >= 1:
        parts.append("已 %d 天不是綠燈（從 %s 起）" % (st["days_not_green"], st.get("not_green_since", "")[:10]))
    if st and st.get("actions"):
        a = st["actions"][0]
        parts.append("最近自動處理：%s（%s）" % (a["text"], a["ts"][5:16]))
    return "\n".join(parts)


if __name__ == "__main__":
    s = build()
    print(s["summary"])
