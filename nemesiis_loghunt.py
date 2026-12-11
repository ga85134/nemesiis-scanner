#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
nemesiis_loghunt.py  —  CVE-2026-142748 (NemesIIS) IIS log 獵捕工具
====================================================================

純『唯讀』掃 IIS W3C 格式的 log，找出是否已有人對這台 IIS 丟過
NemesIIS 攻擊/探測。不碰網路、不送任何請求、不測試任何東西，
只是把 log 裡符合攻擊特徵(IOC)的請求挑出來給你看。

比對的 IOC
----------
  1. 超長路徑：整段 URI >= 250 字元，或單一路徑段 >= 200 字元
  2. Unicode 引號：U+201C U+201D U+FF02（含 %E2%80%9C 等編碼形式）
  3. Unicode 行分隔：U+2028 U+2029（含 %E2%80%A8/%A9）
  4. NUL：%00
  5. 三個以上連續的點（... 或更多）
  6. cookieless session token：(X( 或 (S(
  7. 伴隨的 HTTP 500（弱訊號，與上述同時出現時加權）

命中不代表一定被攻破，代表「有人試過」。要確認是否得手，還要看
w3wp 子程序、webshell、異常對外連線——但這支先幫你快速判有沒有被盯上。

使用方式
--------
  掃預設 IIS log 目錄（C:\\inetpub\\logs\\LogFiles 底下全部）：
      python nemesiis_loghunt.py

  指定檔案或目錄：
      python nemesiis_loghunt.py --path "C:\\inetpub\\logs\\LogFiles\\W3SVC1"
      python nemesiis_loghunt.py --path D:\\logs\\ex261209.log

  只看最近 N 天（依檔案修改時間過濾）：
      python nemesiis_loghunt.py --days 3

  輸出 JSON：
      python nemesiis_loghunt.py --json hits.json

支援 .log 與 .gz。
"""

import sys
import os
import re
import gzip
import glob
import json
import argparse
import datetime
import subprocess
from urllib.parse import unquote

IS_WINDOWS = (os.name == "nt")
DEFAULT_LOG_DIR = r"C:\inetpub\logs\LogFiles"
DEFAULT_WEBROOTS = [r"C:\inetpub\wwwroot", r"C:\inetpub"]

# 活體檢查用：w3wp 底下不該出現的可疑子程序
SUSPICIOUS_CHILDREN = {
    "cmd.exe", "powershell.exe", "pwsh.exe", "cscript.exe", "wscript.exe",
    "net.exe", "net1.exe", "whoami.exe", "nltest.exe", "certutil.exe",
    "bitsadmin.exe", "rundll32.exe", "mshta.exe", "regsvr32.exe",
    "wmic.exe", "curl.exe", "bash.exe", "ftp.exe", "systeminfo.exe",
    "ipconfig.exe", "tasklist.exe", "schtasks.exe", "at.exe", "sc.exe",
}
# webshell 可疑特徵字
SHELL_MARKERS = [
    "process.start", "processstartinfo", "cmd.exe", "/c ", "wscript.shell",
    "frombase64string", "assembly.load", "eval(", "server.createobject",
    "system.diagnostics.process", "shellexecute", "xp_cmdshell",
]
WEBSHELL_EXTS = (".aspx", ".asmx", ".ashx", ".asax", ".ascx", ".cshtml", ".asp")

# 老蠕蟲/老掃描噪音（Code Red、Nimda 等，與 NemesIIS 無關）
LEGACY_PATTERNS = [
    ".ida", ".idq", ".printer", "/iissamples/", "/msadc/", "root.exe",
    "cmd.exe?", "/scripts/", "default.ida", "/_vti_", "/_mem_bin/",
    "nsiislog.dll", "/c/winnt", "/d/winnt", "%255c", "..%c1", "..%c0",
]


def is_legacy_noise(uri):
    low = uri.lower()
    return any(p in low for p in LEGACY_PATTERNS)

# ---------------------------------------------------------------------------
# 紅字輸出（用 Windows Console API，相容 Server 2012 R2 的舊 console）
# ---------------------------------------------------------------------------
_STD_OUTPUT_HANDLE = -11
_FG_RED = 0x0C      # FOREGROUND_RED | FOREGROUND_INTENSITY
_FG_YELLOW = 0x0E   # RED | GREEN | INTENSITY
_default_attr = None


def _console_default_attr():
    import ctypes
    from ctypes import wintypes

    class COORD(ctypes.Structure):
        _fields_ = [("X", ctypes.c_short), ("Y", ctypes.c_short)]

    class SMALL_RECT(ctypes.Structure):
        _fields_ = [("Left", ctypes.c_short), ("Top", ctypes.c_short),
                    ("Right", ctypes.c_short), ("Bottom", ctypes.c_short)]

    class CSBI(ctypes.Structure):
        _fields_ = [("dwSize", COORD), ("dwCursorPosition", COORD),
                    ("wAttributes", ctypes.c_ushort), ("srWindow", SMALL_RECT),
                    ("dwMaximumWindowSize", COORD)]

    h = ctypes.windll.kernel32.GetStdHandle(_STD_OUTPUT_HANDLE)
    csbi = CSBI()
    if ctypes.windll.kernel32.GetConsoleScreenBufferInfo(h, ctypes.byref(csbi)):
        return csbi.wAttributes
    return 0x07


def _set_color(attr):
    import ctypes
    h = ctypes.windll.kernel32.GetStdHandle(_STD_OUTPUT_HANDLE)
    ctypes.windll.kernel32.SetConsoleTextAttribute(h, attr)


def cprint(text, color=None):
    """color: 'red' / 'yellow' / None。非 console 或非 Windows 時印純文字。"""
    use = color and IS_WINDOWS
    try:
        if use and not sys.stdout.isatty():
            use = False
    except Exception:
        use = False
    if not use:
        print(text)
        return
    global _default_attr
    try:
        if _default_attr is None:
            _default_attr = _console_default_attr()
        _set_color(_FG_RED if color == "red" else _FG_YELLOW)
        print(text)
        _set_color(_default_attr)
    except Exception:
        print(text)

# IOC 門檻
LEN_URI = 250
LEN_SEGMENT = 200

UNICODE_CHARS = ["\u201c", "\u201d", "\uff02", "\u2028", "\u2029", "\x00"]
ENCODED_MARKERS = ["%e2%80%9c", "%e2%80%9d", "%ef%bc%82",
                   "%e2%80%a8", "%e2%80%a9", "%00"]
DOT_RUN = re.compile(r"\.{3,}")
COOKIELESS = ["(x(", "(s("]


def iter_log_files(path, days=None):
    """展開要掃的 log 檔清單。"""
    files = []
    if path and os.path.isfile(path):
        files = [path]
    else:
        base = path or DEFAULT_LOG_DIR
        if not os.path.isdir(base):
            return []
        for ext in ("*.log", "*.gz"):
            files += glob.glob(os.path.join(base, "**", ext), recursive=True)
    if days is not None:
        cutoff = datetime.datetime.now() - datetime.timedelta(days=days)
        files = [f for f in files
                 if datetime.datetime.fromtimestamp(os.path.getmtime(f)) >= cutoff]
    return sorted(set(files))


def open_log(path):
    if path.lower().endswith(".gz"):
        return gzip.open(path, "rt", encoding="utf-8", errors="replace")
    return open(path, "r", encoding="utf-8", errors="replace")


def check_iocs(raw_uri):
    """對一段 URI（stem?query）比對 IOC，回傳命中的標籤清單與嚴重度。"""
    hits = []
    decoded = unquote(raw_uri)
    low_raw = raw_uri.lower()

    # 1. 超長
    if len(decoded) >= LEN_URI or len(raw_uri) >= LEN_URI:
        hits.append("長路徑(%d字)" % max(len(decoded), len(raw_uri)))
    else:
        for seg in decoded.split("/"):
            if len(seg) >= LEN_SEGMENT:
                hits.append("長路徑段(%d字)" % len(seg))
                break

    # 2~4. Unicode 引號 / 行分隔 / NUL（解碼後字元 + 原始編碼形式）
    for ch in UNICODE_CHARS:
        if ch in decoded:
            hits.append("Unicode特殊字 U+%04X" % ord(ch))
    for m in ENCODED_MARKERS:
        if m in low_raw:
            hits.append("編碼特徵 %s" % m)

    # 5. 連續點
    if DOT_RUN.search(decoded):
        hits.append("連續點(...)")

    # 6. cookieless token
    for t in COOKIELESS:
        if t in decoded.lower():
            hits.append("cookieless token %s" % t)

    # 去重
    hits = list(dict.fromkeys(hits))
    # 嚴重度：有 Unicode/連續點/cookieless = HIGH；只有長路徑 = MEDIUM
    strong = any(("Unicode" in h or "編碼特徵" in h or "連續點" in h or "cookieless" in h)
                 for h in hits)
    sev = "HIGH" if strong else ("MEDIUM" if hits else None)
    return hits, sev


def parse_w3c(path):
    """逐行解析 W3C log，yield 每筆 (dt, c_ip, method, status, uri, iocs, sev)。"""
    fields = []
    idx = {}
    with open_log(path) as f:
        for line in f:
            if line.startswith("#"):
                if line.lower().startswith("#fields:"):
                    fields = line.strip().split()[1:]
                    idx = {name: i for i, name in enumerate(fields)}
                continue
            if not fields:
                continue
            parts = line.rstrip("\n").split(" ")
            if len(parts) < len(fields):
                continue

            def col(name, default=""):
                i = idx.get(name)
                return parts[i] if (i is not None and i < len(parts)) else default

            stem = col("cs-uri-stem")
            query = col("cs-uri-query")
            uri = stem + (("?" + query) if query and query != "-" else "")
            iocs, sev = check_iocs(uri)
            status = col("sc-status")
            if not iocs and status != "500":
                continue
            # 只回報有 IOC 的；純 500 另外計數不逐筆噴
            if not iocs:
                yield {"kind": "500only", "status": status}
                continue
            # 只有長路徑、又是老蠕蟲特徵 → 當噪音另計，不洗版
            if sev == "MEDIUM" and is_legacy_noise(uri):
                yield {"kind": "legacy"}
                continue
            dt = "%s %s" % (col("date"), col("time"))
            yield {
                "kind": "hit",
                "dt": dt.strip(),
                "c_ip": col("c-ip"),
                "method": col("cs-method"),
                "status": status,
                "uri": uri,
                "iocs": iocs,
                "sev": sev,
                "file": os.path.basename(path),
            }


# ---------------------------------------------------------------------------
# 活體檢查（在該台主機上執行，唯讀）
# ---------------------------------------------------------------------------
def _snapshot_processes():
    """用 Toolhelp 快照取得 [(pid, ppid, name)]；非 Windows 回空。"""
    if not IS_WINDOWS:
        return []
    import ctypes
    from ctypes import wintypes
    TH32CS_SNAPPROCESS = 0x00000002

    class PROCESSENTRY32W(ctypes.Structure):
        _fields_ = [("dwSize", wintypes.DWORD),
                    ("cntUsage", wintypes.DWORD),
                    ("th32ProcessID", wintypes.DWORD),
                    ("th32DefaultHeapID", ctypes.POINTER(ctypes.c_ulong)),
                    ("th32ModuleID", wintypes.DWORD),
                    ("cntThreads", wintypes.DWORD),
                    ("th32ParentProcessID", wintypes.DWORD),
                    ("pcPriClassBase", ctypes.c_long),
                    ("dwFlags", wintypes.DWORD),
                    ("szExeFile", ctypes.c_wchar * 260)]

    k = ctypes.windll.kernel32
    snap = k.CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0)
    if snap == -1:
        return []
    out = []
    entry = PROCESSENTRY32W()
    entry.dwSize = ctypes.sizeof(PROCESSENTRY32W)
    try:
        ok = k.Process32FirstW(snap, ctypes.byref(entry))
        while ok:
            out.append((entry.th32ProcessID, entry.th32ParentProcessID, entry.szExeFile))
            ok = k.Process32NextW(snap, ctypes.byref(entry))
    finally:
        k.CloseHandle(snap)
    return out


def check_w3wp_children():
    """找父程序是 w3wp.exe 的程序；可疑名稱特別標記。"""
    procs = _snapshot_processes()
    if not procs:
        return [], []
    name_by_pid = {pid: name for pid, _, name in procs}
    w3wp_pids = {pid for pid, _, name in procs if name.lower() == "w3wp.exe"}
    children = []
    for pid, ppid, name in procs:
        if ppid in w3wp_pids:
            suspicious = name.lower() in SUSPICIOUS_CHILDREN
            children.append({"pid": pid, "ppid": ppid, "name": name,
                             "parent": name_by_pid.get(ppid, "w3wp.exe"),
                             "suspicious": suspicious})
    return children, sorted(w3wp_pids)


def check_webshells(webroots, since):
    """掃 web 根目錄，找 since 之後新增/修改、且含可疑特徵的網頁檔。"""
    hits = []
    seen = set()
    cutoff = since.timestamp()
    for root in webroots:
        if not root or not os.path.isdir(root) or root in seen:
            continue
        seen.add(root)
        for dirpath, _, files in os.walk(root):
            for fn in files:
                if not fn.lower().endswith(WEBSHELL_EXTS):
                    continue
                fp = os.path.join(dirpath, fn)
                try:
                    mtime = os.path.getmtime(fp)
                except OSError:
                    continue
                if mtime < cutoff:
                    continue
                markers = []
                try:
                    with open(fp, "r", encoding="utf-8", errors="replace") as f:
                        text = f.read(65536).lower()
                    markers = [m.strip() for m in SHELL_MARKERS if m in text]
                except OSError:
                    pass
                hits.append({
                    "file": fp,
                    "mtime": datetime.datetime.fromtimestamp(mtime).isoformat(timespec="seconds"),
                    "markers": markers,
                })
    return hits


def check_w3wp_connections():
    """netstat 找 w3wp 的對外連線。"""
    if not IS_WINDOWS:
        return []
    procs = _snapshot_processes()
    w3wp_pids = {str(pid) for pid, _, name in procs if name.lower() == "w3wp.exe"}
    if not w3wp_pids:
        return []
    try:
        out = subprocess.run(["netstat", "-ano"], capture_output=True,
                             text=True, timeout=20).stdout
    except Exception:
        return []
    conns = []
    for line in out.splitlines():
        p = line.split()
        if len(p) >= 5 and p[0] in ("TCP", "UDP"):
            pid = p[-1]
            if pid in w3wp_pids:
                state = p[3] if p[0] == "TCP" and len(p) >= 5 else ""
                conns.append({"proto": p[0], "local": p[1], "remote": p[2],
                              "state": state, "pid": pid})
    return conns


def _is_external(remote):
    """粗略判斷遠端是否為對外位址（排除本機/私網常見回環）。"""
    ip = remote.rsplit(":", 1)[0].strip("[]")
    if ip in ("0.0.0.0", "127.0.0.1", "::1", "*", "::"):
        return False
    return True


def run_live_checks(webroots, since, want_conn=True):
    print("\n" + "#" * 76)
    print("# 活體檢查（本機 w3wp 子程序 / webshell / 對外連線）")
    print("#" * 76)
    result = {"children": [], "webshells": [], "connections": []}

    if not IS_WINDOWS:
        print("（非 Windows，略過活體檢查）")
        return result

    # 1. w3wp 子程序
    children, w3wp_pids = check_w3wp_children()
    result["children"] = children
    print("\n[1] w3wp 子程序偵測　（w3wp PID：%s）" % (", ".join(map(str, w3wp_pids)) or "無 w3wp 在跑"))
    sus = [c for c in children if c["suspicious"]]
    if sus:
        cprint("  >>> 發現可疑子程序（高度疑似被攻破）<<<", "red")
        for c in sus:
            cprint("      [!] %s (PID %s) ← 父 w3wp PID %s" % (c["name"], c["pid"], c["ppid"]), "red")
    other = [c for c in children if not c["suspicious"]]
    if other:
        print("  其他 w3wp 子程序（通常正常，供參考）：")
        for c in other:
            print("      - %s (PID %s)" % (c["name"], c["pid"]))
    if not children:
        print("  未發現 w3wp 子程序。")

    # 2. webshell
    shells = check_webshells(webroots, since)
    result["webshells"] = shells
    print("\n[2] 近期網頁檔（%s 之後新增/修改，可能是 webshell）" % since.date())
    if shells:
        for s in shells:
            danger = bool(s["markers"])
            cprint("      %s  (改:%s)" % (s["file"], s["mtime"]), "red" if danger else "yellow")
            if danger:
                cprint("    [!] 含可疑特徵：%s" % "、".join(s["markers"]), "red")
            else:
                print("    （無明顯特徵，仍建議人工看）")
    else:
        print("  未發現近期新增/修改的網頁檔。")

    # 3. 對外連線
    if want_conn:
        conns = check_w3wp_connections()
        result["connections"] = conns
        ext = [c for c in conns if c["state"] in ("ESTABLISHED", "") and _is_external(c["remote"])]
        print("\n[3] w3wp 對外連線")
        if ext:
            for c in ext:
                cprint("      %s %s -> %s %s (PID %s)" % (
                    c["proto"], c["local"], c["remote"], c["state"], c["pid"]), "yellow")
        else:
            print("  未發現 w3wp 的可疑對外連線。")

    # 活體檢查總評
    danger = bool(sus) or any(s["markers"] for s in shells)
    print("-" * 76)
    if danger:
        cprint(">>> 活體檢查：高度疑似已被攻破，立即啟動事件處理！<<<", "red")
        cprint("    隔離主機 → 保全跡證 → 輪替 machineKey/密碼/連線字串 → 評估重建", "red")
    else:
        print(">>> 活體檢查：未見明確攻破跡象（仍須配合 log 結果與人工研判）")
    print("#" * 76)
    return result


def _rec_date(rec):
    """從 hit 的 dt('YYYY-MM-DD HH:MM:SS') 取 date；失敗回 None。"""
    dt = (rec.get("dt") or "").strip()
    if len(dt) >= 10:
        try:
            return datetime.datetime.strptime(dt[:10], "%Y-%m-%d").date()
        except ValueError:
            return None
    return None


def main():
    ap = argparse.ArgumentParser(
        description="CVE-2026-142748 (NemesIIS) IIS log 獵捕（唯讀，不送任何請求）")
    ap.add_argument("--path", help="log 檔或目錄（預設 %s）" % DEFAULT_LOG_DIR)
    ap.add_argument("--days", type=int, help="只掃最近 N 天修改過的 log")
    ap.add_argument("--json", help="輸出 JSON 檔")
    ap.add_argument("--max-uri", type=int, default=160, help="畫面上 URI 顯示截斷長度")
    ap.add_argument("--no-live", action="store_true", help="不做活體檢查（只掃 log）")
    ap.add_argument("--no-log", action="store_true", help="不掃 log（只做活體檢查）")
    ap.add_argument("--webroot", action="append",
                    help="webshell 掃描目錄，可多次指定（預設 C:\\inetpub）")
    ap.add_argument("--since", default="2026-12-08",
                    help="webshell 判定起始日 YYYY-MM-DD（預設 2026-12-08）")
    ap.add_argument("--log-since",
                    help="只看此日期(含)之後的 log 命中 YYYY-MM-DD；預設看全部。"
                         "建議帶 --log-since 2026-12-08 聚焦攻擊視窗")
    ap.add_argument("--show-medium", action="store_true",
                    help="連 MEDIUM(多為掃描噪音)也逐筆列出；預設只列 HIGH、MEDIUM 只計數")
    args = ap.parse_args()

    try:
        since = datetime.datetime.strptime(args.since, "%Y-%m-%d")
    except ValueError:
        since = datetime.datetime(2026, 12, 8)
    webroots = args.webroot or DEFAULT_WEBROOTS

    # ===== (1) 先掃 log =====
    all_hits, n500, legacy, scanned, nfiles = [], 0, 0, 0, 0
    log_high = 0
    if not args.no_log:
        files = iter_log_files(args.path, args.days)
        nfiles = len(files)
        if not files:
            print("找不到 log 檔。請用 --path 指定 IIS log 目錄或檔案。")
            print("（IIS 預設路徑通常是 %s\\W3SVC<站台編號>\\）" % DEFAULT_LOG_DIR)
        else:
            print("掃描 %d 個 log 檔..." % nfiles)
            for path in files:
                try:
                    for rec in parse_w3c(path):
                        scanned += 1
                        if rec["kind"] == "500only":
                            n500 += 1
                        elif rec["kind"] == "legacy":
                            legacy += 1
                        else:
                            all_hits.append(rec)
                except Exception as e:
                    print("  （略過 %s：%s）" % (os.path.basename(path), e))

            # 日期過濾（只看攻擊視窗）
            dropped_by_date = 0
            if args.log_since:
                try:
                    cut = datetime.datetime.strptime(args.log_since, "%Y-%m-%d").date()
                    kept = []
                    for r in all_hits:
                        d = _rec_date(r)
                        if d is not None and d < cut:
                            dropped_by_date += 1
                        else:
                            kept.append(r)
                    all_hits = kept
                except ValueError:
                    pass

            order = {"HIGH": 0, "MEDIUM": 1}
            all_hits.sort(key=lambda r: (order.get(r["sev"], 9), r["dt"]))
            highs = [r for r in all_hits if r["sev"] == "HIGH"]
            meds = [r for r in all_hits if r["sev"] != "HIGH"]
            log_high = len(highs)

            # 預設只列 HIGH；MEDIUM 只計數（--show-medium 才全列）
            to_list = all_hits if args.show_medium else highs

            print("=" * 76)
            if not all_hits:
                print(">>> log：沒有符合 NemesIIS 攻擊特徵的請求 <<<")
            elif not highs and not args.show_medium:
                cprint(">>> log：沒有 HIGH(NemesIIS 專屬特徵)命中；MEDIUM %d 筆多為掃描噪音 <<<"
                       % len(meds), "yellow")
                print("    （要看 MEDIUM 明細請加 --show-medium）")
            else:
                msg = ">>> log：HIGH %d 筆（NemesIIS 攻擊特徵）；MEDIUM %d 筆(噪音，未列) <<<" % (
                    log_high, len(meds))
                cprint(msg, "red" if log_high else "yellow")
                print("-" * 76)
                for r in to_list:
                    uri = r["uri"]
                    if len(uri) > args.max_uri:
                        uri = uri[:args.max_uri] + "…"
                    head = "[%s] %s  來源:%-15s %s %s" % (
                        r["sev"], r["dt"], r["c_ip"], r["method"], r["status"])
                    cprint(head, "red" if r["sev"] == "HIGH" else None)
                    print("    IOC: %s" % "、".join(r["iocs"]))
                    print("    URI: %s" % uri)
                    print("    檔案: %s" % r["file"])
                    print("-" * 76)
                # 只統計 HIGH 來源 IP（噪音 IP 沒意義）
                if highs:
                    ips = {}
                    for r in highs:
                        ips[r["c_ip"]] = ips.get(r["c_ip"], 0) + 1
                    print("HIGH 命中來源 IP（次數）：")
                    for ip, c in sorted(ips.items(), key=lambda x: -x[1]):
                        print("    %-18s %d" % (ip, c))
            extra = ""
            if args.log_since:
                extra = "；%s 前的命中已略過 %d 筆" % (args.log_since, dropped_by_date)
            print("（HTTP 500 另計 %d 筆；老蠕蟲噪音已略過 %d 筆%s）" % (n500, legacy, extra))
            print("掃描請求數：%d" % scanned)
            print("=" * 76)

    # ===== (2) 再做活體檢查（結果留在最下面）=====
    live_result = None
    live_danger = False
    if not args.no_live:
        live_result = run_live_checks(webroots, since)
        live_danger = (any(c["suspicious"] for c in live_result["children"])
                       or any(s["markers"] for s in live_result["webshells"]))

    # ===== (3) 最終總評（畫面最底，不怕被洗掉）=====
    print("\n" + "=" * 76)
    print("最終總評：")
    if live_danger:
        cprint("  [已攻破跡象] 活體檢查發現可疑子程序/webshell → 立即隔離並啟動事件處理！", "red")
    elif log_high:
        cprint("  [有人攻擊] log 有 HIGH 命中，但活體檢查暫未見攻破跡象 → 盡速隔離、補救、續查。", "red")
    elif all_hits:
        cprint("  [被探測] 只有 MEDIUM 命中（多為掃描噪音），暫無明確攻擊成功跡象。", "yellow")
    else:
        print("  [暫無跡象] log 與活體檢查都未見 NemesIIS 攻擊/攻破跡象。")
    if not args.no_live and not IS_WINDOWS:
        print("  （註：此環境非 Windows，活體檢查被略過）")
    print("=" * 76)

    # ===== (4) 自動存報告檔（不用捲畫面）=====
    report_path = args.json
    if not report_path:
        host = os.environ.get("COMPUTERNAME", "host")
        stamp = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
        report_path = os.path.join(os.getcwd(), "nemesiis_report_%s_%s.json" % (host, stamp))
    try:
        with open(report_path, "w", encoding="utf-8") as f:
            json.dump({"hits": all_hits, "http_500": n500, "legacy_noise": legacy,
                       "scanned": scanned, "files": nfiles, "live": live_result,
                       "verdict": ("compromised" if live_danger else
                                   "attacked" if log_high else
                                   "probed" if all_hits else "clean")},
                      f, ensure_ascii=False, indent=2)
        print("完整報告已存：%s" % report_path)
    except OSError as e:
        print("（報告存檔失敗：%s）" % e)


def _pause_if_interactive():
    frozen = getattr(sys, "frozen", False)
    try:
        tty = bool(sys.stdin) and sys.stdin.isatty()
    except Exception:
        tty = False
    if frozen or tty:
        try:
            input("\n完成。按 Enter 關閉視窗...")
        except (EOFError, KeyboardInterrupt):
            pass


if __name__ == "__main__":
    try:
        main()
    finally:
        _pause_if_interactive()
