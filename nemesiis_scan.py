#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
nemesiis_scan.py  —  CVE-2026-142748 (NemesIIS) 偵測型弱掃工具
================================================================

針對 ASP.NET on .NET Framework (IIS) 的 pre-auth RCE 漏洞 CVE-2026-142748，
判斷「這台主機有沒有這個洞、補了沒」。

【重要】本工具只做『偵測』：讀 registry、讀檔案版本、查服務/功能狀態。
         它『不會』送出任何觸發漏洞的 HTTP 請求，不含任何 exploit / PoC。
         判斷依據以載入的 System.Web.dll 版本為準（微軟與多方偵測指引一致）。

判斷邏輯
--------
每台主機逐一檢查下列 runtime，並與已修補版本比對：
  .NET 4.x (v4.0.30319)      : 依 NDP\\v4\\Full 的 Release 值挑分支的 fixed build
      - 4.8.1  (Release>=533320) -> System.Web.dll 需 >= 4.8.9366.0
      - 4.8    (Release>=528040) -> System.Web.dll 需 >= 4.8.4813.0
      - 4.6.2~4.7.2 (其餘)       -> System.Web.dll 需 >= 4.7.4152.0
  ASP.NET 3.5 (v2.0.50727)   : 依 OS build 挑 fixed build
      - Server 2022 (20348)      -> 2.0.50727.9192
      - Server 2019 (17763)      -> 2.0.50727.9077
      - Server 2016 (14393)      -> 2.0.50727.8990
低於對應 fixed build 即判為 VULNERABLE。
IIS(W3SVC)有裝且在跑 -> 標記 CRITICAL（網路可直接觸及）。
Server 2012 / 2012 R2 -> 官方無修補，一律視為 VULNERABLE，請限制曝險。

使用方式
--------
  本機掃描（預設，最準，可透過你現有 agent 派送到各台跑）：
      python nemesiis_scan.py
      python nemesiis_scan.py --json result.json

  遠端掃描（走 C$ 系統管理共用讀 DLL；需對方可用 admin 權限存取）：
      python nemesiis_scan.py remote --hosts hosts.txt --json sweep.json

  曝險面探測（唯讀 HTTP HEAD，找哪些主機對外是 IIS/ASP.NET，用來縮小盤點範圍）：
      python nemesiis_scan.py discover --hosts hosts.txt
      （hosts.txt 一行一個 IP 或主機名）

輸出：終端機表格 + 可選 --json（方便併進你的 server.py / Flask 盤點後台）。
"""

import sys
import os
import json
import argparse
import socket
import datetime

IS_WINDOWS = (os.name == "nt")

# ---------------------------------------------------------------------------
# 已修補版本基準
# ---------------------------------------------------------------------------
# .NET 4.x：依分支
FIXED_V4 = {
    "4.8.1": (4, 8, 9366, 0),
    "4.8":   (4, 8, 4813, 0),
    "4.6.2-4.7.2": (4, 7, 4152, 0),
}
# .NET 3.5：依 OS build
FIXED_V35_BY_OSBUILD = {
    26100: (2, 0, 50727, 9192),   # Server 2025 / Win11 24H2,25H2 / Win10 IoT LTSC 2024 (KB5137282)
    20348: (2, 0, 50727, 9192),   # Server 2022 (KB5137284)
    17763: (2, 0, 50727, 9077),   # Server 2019
    14393: (2, 0, 50727, 8990),   # Server 2016
}
# 12 月修補 KB（輔助參考，不作主要判斷依據）
KB_REFERENCE = {
    "Server 2025 / 4.8.1": "KB5137282",
    "Server 2022 / 4.8.1": "KB5137284",
    "Server 2022 / 4.8":   "KB5137287",
    "Server 2019 / 4.8":   "KB5137289",
    "Server 2019 / 4.6.2-4.7.2": "KB5137290",
    "Server 2016 / 4.8":   "KB5137295",
    "Server 2016 / 4.6.2-4.7.2": "KB5134786",
}

NET_ROOTS = [
    r"Microsoft.NET\Framework64",
    r"Microsoft.NET\Framework",
]


# ---------------------------------------------------------------------------
# 檔案版本讀取（純 ctypes，不需 pywin32，鎖很緊的主機也能跑）
# ---------------------------------------------------------------------------
def get_file_productversion(path):
    """讀取檔案的 ProductVersion（回傳 tuple，如 (4,8,9366,0)）；失敗回 None。"""
    if not IS_WINDOWS:
        return None
    import ctypes
    from ctypes import wintypes

    ver = ctypes.windll.version
    size = ver.GetFileVersionInfoSizeW(ctypes.c_wchar_p(path), None)
    if not size:
        return None
    buf = ctypes.create_string_buffer(size)
    if not ver.GetFileVersionInfoW(ctypes.c_wchar_p(path), 0, size, buf):
        return None

    value = ctypes.c_void_p()
    length = wintypes.UINT()

    # 先取 translation（語言/codepage）以讀字串表
    if ver.VerQueryValueW(buf, ctypes.c_wchar_p(r"\VarFileInfo\Translation"),
                          ctypes.byref(value), ctypes.byref(length)) and length.value >= 4:
        data = ctypes.cast(value, ctypes.POINTER(ctypes.c_uint16 * 2)).contents
        lang, codepage = data[0], data[1]
        for key in ("ProductVersion", "FileVersion"):
            sub = r"\StringFileInfo\%04x%04x\%s" % (lang, codepage, key)
            v2 = ctypes.c_void_p()
            l2 = wintypes.UINT()
            if ver.VerQueryValueW(buf, ctypes.c_wchar_p(sub),
                                  ctypes.byref(v2), ctypes.byref(l2)) and l2.value:
                s = ctypes.wstring_at(v2, l2.value).strip("\x00").strip()
                parsed = _parse_version(s)
                if parsed:
                    return parsed

    # 退而求其次：VS_FIXEDFILEINFO 的數值版本
    class VSFFI(ctypes.Structure):
        _fields_ = [("dwSignature", ctypes.c_uint32),
                    ("dwStrucVersion", ctypes.c_uint32),
                    ("dwFileVersionMS", ctypes.c_uint32),
                    ("dwFileVersionLS", ctypes.c_uint32),
                    ("dwProductVersionMS", ctypes.c_uint32),
                    ("dwProductVersionLS", ctypes.c_uint32),
                    ("dwFileFlagsMask", ctypes.c_uint32),
                    ("dwFileFlags", ctypes.c_uint32),
                    ("dwFileOS", ctypes.c_uint32),
                    ("dwFileType", ctypes.c_uint32),
                    ("dwFileSubtype", ctypes.c_uint32),
                    ("dwFileDateMS", ctypes.c_uint32),
                    ("dwFileDateLS", ctypes.c_uint32)]
    v3 = ctypes.c_void_p()
    l3 = wintypes.UINT()
    if ver.VerQueryValueW(buf, ctypes.c_wchar_p("\\"),
                          ctypes.byref(v3), ctypes.byref(l3)) and l3.value:
        ffi = ctypes.cast(v3, ctypes.POINTER(VSFFI)).contents
        ms, ls = ffi.dwProductVersionMS, ffi.dwProductVersionLS
        return (ms >> 16 & 0xFFFF, ms & 0xFFFF, ls >> 16 & 0xFFFF, ls & 0xFFFF)
    return None


def _parse_version(s):
    """從字串取出開頭的 x.y.z.w。"""
    nums = []
    cur = ""
    for ch in s:
        if ch.isdigit():
            cur += ch
        elif ch == "." and cur != "":
            nums.append(int(cur)); cur = ""
            if len(nums) == 4:
                break
        else:
            if cur != "":
                nums.append(int(cur)); cur = ""
            if len(nums) >= 2:
                break
    if cur != "" and len(nums) < 4:
        nums.append(int(cur))
    while len(nums) < 4:
        nums.append(0)
    return tuple(nums[:4]) if nums and any(nums) else None


def vtext(t):
    return ".".join(str(x) for x in t) if t else "-"


# ---------------------------------------------------------------------------
# 本機資訊收集
# ---------------------------------------------------------------------------
def read_local_registry():
    """回傳 (net_release:int|None, os_build:int|None, os_name:str, w3svc_installed:bool)。"""
    net_release = None
    os_build = None
    os_name = ""
    w3svc = False
    if not IS_WINDOWS:
        return net_release, os_build, os_name, w3svc
    import winreg
    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE,
                            r"SOFTWARE\Microsoft\NET Framework Setup\NDP\v4\Full") as k:
            net_release = winreg.QueryValueEx(k, "Release")[0]
    except OSError:
        pass
    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE,
                            r"SOFTWARE\Microsoft\Windows NT\CurrentVersion") as k:
            try:
                os_name = winreg.QueryValueEx(k, "ProductName")[0]
            except OSError:
                pass
            try:
                os_build = int(winreg.QueryValueEx(k, "CurrentBuildNumber")[0])
            except OSError:
                pass
    except OSError:
        pass
    try:
        winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE,
                       r"SYSTEM\CurrentControlSet\Services\W3SVC").Close()
        w3svc = True
    except OSError:
        pass
    return net_release, os_build, os_name, w3svc


def service_query(name):
    """以 sc query 判斷服務是否『真的安裝』與是否『執行中』。
    回傳 (installed:bool, running:bool)。比只看 registry key 可靠——
    IIS 移除後 Services\\W3SVC 這個 key 常會殘留，造成誤判為已安裝。"""
    if not IS_WINDOWS:
        return False, False
    import subprocess
    try:
        out = subprocess.run(["sc", "query", name], capture_output=True,
                             text=True, timeout=10)
        # 服務不存在：returncode != 0（常見 1060），或輸出含 FAILED 1060
        installed = (out.returncode == 0) and ("1060" not in out.stdout)
        running = installed and ("RUNNING" in out.stdout.upper())
        return installed, running
    except Exception:
        return False, False


def branch_from_release(release):
    if release is None:
        return None
    if release >= 533320:
        return "4.8.1"
    if release >= 528040:
        return "4.8"
    return "4.6.2-4.7.2"


# ---------------------------------------------------------------------------
# 核心：對一個 windir 做判斷（本機或遠端 UNC 皆可）
# ---------------------------------------------------------------------------
def assess(windir, net_release, os_build, os_name, w3svc_installed,
           w3svc_running, host="(local)"):
    findings = []           # 每個 runtime 一筆
    vulnerable = False
    unknown = False

    branch = branch_from_release(net_release)

    # --- .NET 4.x ---
    for root in NET_ROOTS:
        dll = os.path.join(windir, root, "v4.0.30319", "System.Web.dll")
        if os.path.exists(dll):
            cur = get_file_productversion(dll)
            if branch:
                fixed = FIXED_V4[branch]
                if cur is None:
                    status = "UNKNOWN"; unknown = True
                elif cur < fixed:
                    status = "VULNERABLE"; vulnerable = True
                else:
                    status = "PATCHED"
                findings.append({
                    "runtime": ".NET %s (%s)" % (branch, root.split("\\")[-1]),
                    "dll": dll, "current": vtext(cur),
                    "fixed": vtext(fixed), "status": status,
                })
            else:
                findings.append({
                    "runtime": ".NET 4.x (%s)" % root.split("\\")[-1],
                    "dll": dll, "current": vtext(cur),
                    "fixed": "?(缺 NDP Release 無法判分支)", "status": "UNKNOWN",
                })
                unknown = True

    # --- ASP.NET 3.5 (v2.0.50727) ---
    for root in NET_ROOTS:
        dll = os.path.join(windir, root, "v2.0.50727", "System.Web.dll")
        if os.path.exists(dll):
            cur = get_file_productversion(dll)
            fixed = FIXED_V35_BY_OSBUILD.get(os_build)
            if fixed is None:
                # OS build 不在已知表（如 Server 2025/非 Server），無法精確判 3.5
                findings.append({
                    "runtime": "ASP.NET 3.5 (%s)" % root.split("\\")[-1],
                    "dll": dll, "current": vtext(cur),
                    "fixed": "?(OS build %s 未列，需手動對照)" % os_build,
                    "status": "UNKNOWN",
                })
                unknown = True
            elif cur is None:
                findings.append({"runtime": "ASP.NET 3.5", "dll": dll,
                                 "current": "-", "fixed": vtext(fixed),
                                 "status": "UNKNOWN"})
                unknown = True
            else:
                status = "VULNERABLE" if cur < fixed else "PATCHED"
                if status == "VULNERABLE":
                    vulnerable = True
                findings.append({
                    "runtime": "ASP.NET 3.5 (%s)" % root.split("\\")[-1],
                    "dll": dll, "current": vtext(cur),
                    "fixed": vtext(fixed), "status": status,
                })

    # --- Server 2012 / 2012 R2：官方無修補 ---
    name_l = (os_name or "").lower()
    if "2012" in name_l or os_build in (9200, 9600):
        vulnerable = True
        findings.append({
            "runtime": "OS = Windows Server 2012/2012 R2",
            "dll": "-", "current": "-", "fixed": "官方無修補",
            "status": "VULNERABLE(無官方修補，請限制曝險)",
        })

    # --- 總評 ---
    if vulnerable:
        overall = "CRITICAL" if (w3svc_installed and w3svc_running) else "VULNERABLE"
    elif unknown:
        overall = "UNKNOWN"
    elif findings:
        overall = "PATCHED"
    else:
        overall = "NOT-APPLICABLE(未發現相關 .NET runtime)"

    return {
        "host": host,
        "os": os_name,
        "os_build": os_build,
        "net_release": net_release,
        "net_branch": branch,
        "iis_installed": w3svc_installed,
        "iis_running": w3svc_running,
        "overall": overall,
        "findings": findings,
        "scanned_at": datetime.datetime.now().isoformat(timespec="seconds"),
    }


# ---------------------------------------------------------------------------
# 模式一：本機掃描
# ---------------------------------------------------------------------------
def scan_local():
    if not IS_WINDOWS:
        print("！本機掃描只能在 Windows 上執行。此處非 Windows，僅示範輸出格式。")
    windir = os.environ.get("WINDIR", r"C:\Windows")
    net_release, os_build, os_name, _ = read_local_registry()
    # 以 SCM 實際狀態判斷 IIS，避免 registry 殘留 key 誤判為已安裝
    w3svc, running = service_query("W3SVC")
    return assess(windir, net_release, os_build, os_name, w3svc, running,
                  host=socket.gethostname())


# ---------------------------------------------------------------------------
# 模式二：遠端掃描（走 C$ 讀 DLL + 遠端登錄讀 Release/OS，best-effort）
# ---------------------------------------------------------------------------
def scan_remote(host):
    if not IS_WINDOWS:
        return {"host": host, "overall": "ERROR",
                "error": "遠端掃描需在 Windows 上執行", "findings": []}
    import winreg
    net_release = os_build = None
    os_name = ""
    w3svc = False
    # 遠端登錄（需對方 RemoteRegistry 服務開著；失敗則略過）
    try:
        reg = winreg.ConnectRegistry(r"\\%s" % host, winreg.HKEY_LOCAL_MACHINE)
        try:
            with winreg.OpenKey(reg, r"SOFTWARE\Microsoft\NET Framework Setup\NDP\v4\Full") as k:
                net_release = winreg.QueryValueEx(k, "Release")[0]
        except OSError:
            pass
        try:
            with winreg.OpenKey(reg, r"SOFTWARE\Microsoft\Windows NT\CurrentVersion") as k:
                try:
                    os_name = winreg.QueryValueEx(k, "ProductName")[0]
                except OSError:
                    pass
                try:
                    os_build = int(winreg.QueryValueEx(k, "CurrentBuildNumber")[0])
                except OSError:
                    pass
        except OSError:
            pass
        try:
            winreg.OpenKey(reg, r"SYSTEM\CurrentControlSet\Services\W3SVC").Close()
            w3svc = True
        except OSError:
            pass
    except OSError as e:
        # 遠端登錄連不上：仍可試著只讀 DLL（但缺 Release 會讓 4.x 判為 UNKNOWN）
        pass

    windir = r"\\%s\C$\Windows" % host
    if not os.path.exists(windir):
        return {"host": host, "overall": "ERROR",
                "error": "無法存取 \\\\%s\\C$（權限/網路/共用）" % host, "findings": []}
    res = assess(windir, net_release, os_build, os_name, w3svc, w3svc, host=host)
    if net_release is None:
        res.setdefault("notes", []).append(
            "遠端登錄無法讀取（RemoteRegistry 可能關閉）；4.x 判斷不完整，建議本機跑或開 RemoteRegistry。")
    return res


# ---------------------------------------------------------------------------
# 模式三：曝險面探測（唯讀 HTTP HEAD，找對外的 IIS/ASP.NET）
# ---------------------------------------------------------------------------
DEFAULT_PORTS = [80, 443]


def _scheme_for_port(port):
    """443 / 8443 / 任何以 443 結尾的 port 走 https，其餘走 http。"""
    s = str(port)
    return "https" if (port in (443, 8443) or s.endswith("443")) else "http"


def discover_host(host, ports=None, timeout=4):
    """對指定 port 送標準 HEAD，看 Server / X-AspNet-Version / X-Powered-By。無 payload。"""
    import http.client
    import ssl
    ports = ports or DEFAULT_PORTS
    result = {"host": host, "iis": False, "aspnet": False, "detail": []}
    for port in ports:
        scheme = _scheme_for_port(port)
        try:
            if scheme == "https":
                ctx = ssl.create_default_context()
                ctx.check_hostname = False
                ctx.verify_mode = ssl.CERT_NONE
                conn = http.client.HTTPSConnection(host, port, timeout=timeout, context=ctx)
            else:
                conn = http.client.HTTPConnection(host, port, timeout=timeout)
            conn.request("HEAD", "/")
            resp = conn.getresponse()
            server = resp.getheader("Server", "") or ""
            aspnet = resp.getheader("X-AspNet-Version", "") or ""
            powered = resp.getheader("X-Powered-By", "") or ""
            # 判斷是否為 IIS / ASP.NET（含廠商自帶 .NET web 元件）
            if "microsoft-iis" in server.lower() or "asp.net" in powered.lower():
                result["iis"] = True
            if aspnet or "asp.net" in powered.lower():
                result["aspnet"] = True
            result["detail"].append(
                "%s:%d Server=%r AspNet=%r Powered=%r"
                % (scheme, port, server, aspnet, powered))
            conn.close()
        except Exception as e:
            result["detail"].append("%s:%d 無回應 (%s)" % (scheme, port, type(e).__name__))
    return result


def _parse_ports(spec):
    """'80,443,8080,8443' -> [80,443,8080,8443]；None/空 -> 預設。"""
    if not spec:
        return list(DEFAULT_PORTS)
    out = []
    for part in spec.replace(" ", "").split(","):
        if part.isdigit():
            out.append(int(part))
    return out or list(DEFAULT_PORTS)


# ---------------------------------------------------------------------------
# 輸出
# ---------------------------------------------------------------------------
def print_host_report(r):
    bar = "=" * 72
    print(bar)
    print("主機：%s    OS：%s (build %s)" % (r.get("host"), r.get("os") or "?", r.get("os_build")))
    print("IIS：%s%s    .NET 分支：%s" % (
        "已安裝" if r.get("iis_installed") else "未安裝",
        "/執行中" if r.get("iis_running") else "",
        r.get("net_branch") or "?"))
    print("總評：>>> %s <<<" % r.get("overall"))
    for n in r.get("notes", []):
        print("  註：%s" % n)
    if r.get("error"):
        print("  錯誤：%s" % r["error"])
    if r.get("findings"):
        print("-" * 72)
        print("  %-26s %-15s %-15s %s" % ("runtime", "目前版本", "修補基準", "狀態"))
        for f in r["findings"]:
            print("  %-26s %-15s %-15s %s" % (
                f["runtime"][:26], f["current"], f["fixed"], f["status"]))
    print(bar)


def main():
    ap = argparse.ArgumentParser(
        description="CVE-2026-142748 (NemesIIS) 偵測型弱掃（唯讀，不含 exploit）")
    sub = ap.add_subparsers(dest="mode")

    p_local = sub.add_parser("scan", help="本機掃描（預設）")
    p_local.add_argument("--json", help="輸出 JSON 檔")

    p_remote = sub.add_parser("remote", help="遠端掃描（走 C$）")
    p_remote.add_argument("--hosts", required=True, help="主機清單檔（一行一台）")
    p_remote.add_argument("--json", help="輸出 JSON 檔")

    p_disc = sub.add_parser("discover", help="曝險面探測（HTTP HEAD）")
    p_disc.add_argument("--hosts", required=True, help="主機清單檔（一行一台）")
    p_disc.add_argument("--ports", help="自訂 port，逗號分隔，如 80,443,8080,8443（預設 80,443）")
    p_disc.add_argument("--json", help="輸出 JSON 檔")

    # 無子命令 = 本機掃描
    ap.add_argument("--json", dest="json_top", help=argparse.SUPPRESS)
    args = ap.parse_args()

    mode = args.mode or "scan"
    results = []

    if mode == "scan":
        r = scan_local()
        print_host_report(r)
        results = [r]
        jpath = getattr(args, "json", None) or args.json_top

    elif mode == "remote":
        hosts = _read_hosts(args.hosts)
        for h in hosts:
            print("掃描 %s ..." % h)
            r = scan_remote(h)
            print_host_report(r)
            results.append(r)
        jpath = args.json
        _summary(results)

    elif mode == "discover":
        hosts = _read_hosts(args.hosts)
        ports = _parse_ports(getattr(args, "ports", None))
        print("探測 port：%s" % ",".join(str(p) for p in ports))
        for h in hosts:
            d = discover_host(h, ports=ports)
            flag = []
            if d["iis"]:
                flag.append("IIS")
            if d["aspnet"]:
                flag.append("ASP.NET")
            tag = ("<<曝險: %s>>" % "+".join(flag)) if flag else "(非 IIS/無回應)"
            print("%-20s %s" % (h, tag))
            for line in d["detail"]:
                print("    %s" % line)
            results.append(d)
        jpath = args.json

    else:
        ap.print_help(); return

    if jpath:
        with open(jpath, "w", encoding="utf-8") as f:
            json.dump(results, f, ensure_ascii=False, indent=2)
        print("\n已輸出 JSON：%s" % jpath)


def _read_hosts(path):
    with open(path, "r", encoding="utf-8") as f:
        return [ln.strip() for ln in f if ln.strip() and not ln.strip().startswith("#")]


def _summary(results):
    from collections import Counter
    c = Counter(r.get("overall", "?").split("(")[0] for r in results)
    print("\n===== 彙總 =====")
    for k, v in c.most_common():
        print("  %-12s %d 台" % (k, v))


def _pause_if_interactive():
    """打包成 exe 雙擊執行時，跑完暫停一下，避免視窗閃退看不到結果。"""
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
