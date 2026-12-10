# NemesIIS Scanner (CVE-2026-142748)

> **Detection-only. No exploit code.** This toolkit only reads version info and
> logs to tell you *whether a host is vulnerable / already probed*. It never
> sends the malicious request and contains no proof-of-concept.

A pair of lightweight, dependency-free Python tools to check Windows / IIS
servers against **NemesIIS (CVE-2026-142748)** — the critical (CVSS 9.8)
pre-auth RCE in ASP.NET on .NET Framework, actively exploited since Dec 2026.

純偵測、不含任何攻擊程式的輕量工具，用來檢查 Windows / IIS 主機有沒有中
**NemesIIS (CVE-2026-142748)**，並可從 IIS log 與主機狀態判斷是否已被攻擊。

---

## Why / 為什麼

- CVE-2026-142748 lets a single unauthenticated HTTP request run code on any
  IIS host with ASP.NET enabled. It is being mass-exploited.
- These tools help you **find unpatched hosts** and **check whether you were
  already hit** — using only read-only version/log checks, so they are safe to
  run on production (including healthcare/closed networks).
- Pure Python 3 **standard library** (no `pip install`), so they run on locked
  down hosts; can be packaged to a single `.exe`.

---

## Why this instead of other tools / 跟現成工具的差別

Most existing checkers do **one** thing (a patch checker, or a nuclei template,
or a log query). The detection logic (comparing `System.Web.dll` builds) is the
same everywhere — the difference here is **packaging and scope**:

- **All-in-one** — vulnerability scan **+** IIS log hunt **+** live-host check
  (w3wp children / webshells / outbound) **+** a single verdict.
- **Zero dependencies, air-gap friendly** — pure Python 3 stdlib, no `pip`, no
  agent, no internet, no platform. Packs to a single `.exe`. Ideal for closed /
  healthcare / OT networks and **locked-down or EOL hosts (even Server 2012 R2)**.
- **Traditional Chinese** output and docs.
- **Auditable** — single readable file you can vet before running in a sensitive
  environment.

Honest limits: it is **not** a large-scale remote network scanner (use Nuclei /
Qualys / Tenable for fleet-wide remote probing), and its live-compromise checks
are heuristic — your **EDR (Defender / CrowdStrike) is the authoritative source**
for breach detection. Think of this as the self-contained first responder for
environments where you can't deploy those.

一句話：**不用 agent、不用連外、單檔、中文、一次做完三種檢查，連 EOL 老機都能跑**；
但大規模遠端掃描請用商業工具，被攻破偵測請以 EDR 為準。

---

## Tools / 工具

### 1. `nemesiis_scan.py` — 版本弱掃 / vulnerability scanner
Checks whether a host is patched by comparing `System.Web.dll` build against
the fixed versions.

```bash
python nemesiis_scan.py                 # 本機掃描 local scan
python nemesiis_scan.py --json out.json # 輸出 JSON
python nemesiis_scan.py remote --hosts hosts.txt    # 遠端(走 C$)
python nemesiis_scan.py discover --hosts hosts.txt --ports 80,443,8080,8443
```

Status: `CRITICAL` (vulnerable + IIS running) / `VULNERABLE` / `PATCHED` /
`UNKNOWN` / `NOT-APPLICABLE`.

### 2. `nemesiis_loghunt.py` — log 獵捕 + 活體檢查 / log hunt + live check
Reads IIS logs for attack indicators, then checks the live host.

```bash
python nemesiis_loghunt.py                        # 掃預設 log + 活體檢查
python nemesiis_loghunt.py --path "D:\logs" --days 3
python nemesiis_loghunt.py --no-live              # 只掃 log
```

Checks:
- IIS log for NemesIIS IOCs (Unicode quotes, line separators, 3+ dot runs,
  cookieless tokens, over-long paths); legacy worm noise (`.ida`/`.idq`) is
  filtered out.
- Live host: suspicious **w3wp child processes** (cmd/powershell/…),
  recently-dropped **webshells**, w3wp **outbound connections**.
- Final verdict: `compromised` / `attacked` / `probed` / `clean`,
  plus a saved JSON report.

---

## Fixed builds / 修補基準

| .NET Framework | Fixed `System.Web.dll` |
|---|---|
| 4.8.1 | 4.8.9366.0 |
| 4.8 | 4.8.4813.0 |
| 4.6.2 – 4.7.2 | 4.7.4152.0 |
| 3.5 (Server 2025/2022) | 2.0.50727.9192 |
| 3.5 (Server 2019) | 2.0.50727.9077 |
| 3.5 (Server 2016) | 2.0.50727.8990 |

> **Windows Server 2012 / 2012 R2 have no vendor patch** (ESU ended Oct 2026).
> Isolate, shield, and migrate.

---

## Build to .exe / 打包

On any Windows box with Python:

```bat
pip install pyinstaller
pyinstaller --onefile --console nemesiis_scan.py
pyinstaller --onefile --console nemesiis_loghunt.py
```

Copy the `dist\*.exe` to each server. No Python needed on the target.

---

## Screenshots / 截圖

<!-- 放截圖前務必打碼：主機名、內網 IP 都要遮掉 -->
<!-- Redact hostnames and internal IPs before adding screenshots -->

---

## Disclaimer / 免責聲明

For **defensive** use on systems you own or are authorized to assess. These
tools perform read-only detection only. Verdicts are heuristic — a `clean`
result is not a guarantee; confirm with your EDR and incident-response process.
Provided as-is, no warranty.

僅供在**自己擁有或獲授權**的系統上做防禦性檢查。工具僅做唯讀偵測，判定為
啟發式；`clean` 不代表絕對安全，請搭配 EDR 與事件處理流程確認。

## License

[MIT](LICENSE)
