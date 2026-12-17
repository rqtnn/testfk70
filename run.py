#!/usr/bin/env python3
"""
NemesIIS-CVE-2026-142748 Multi-Target Scanner (check only)
==========================================================

Detection-only recreation of the `check` function for
CVE-2026-142748 ("NemesIIS") — unauthenticated RCE in classic ASP.NET
(targetFramework < 4.6.2) on IIS.

This tool only verifies vulnerability conditions. It does NOT execute
code and is intended strictly for authorized security testing.

Usage:
    python nemesiis_scan.py --targets targets.json --output vuln.json
    python nemesiis_scan.py --targets targets.json --output vuln.json \
        --threads 50 --timeout 8 --only-vulnerable
"""

import argparse
import concurrent.futures
import datetime
import json
import sys

import requests
import urllib3

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

USER_AGENT = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
    "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0 Safari/537.36"
)

# Gadget B (cookieless session dangling pointer) probes targeting the
# WinSxS aspnet_webadmin landing page. If the traversal reaches this
# page, the legacy `...`-as-`..` path handling is active (targetFramework
# < 4.6.2) and the target is very likely vulnerable.
TRAVERSAL_PROBES = [
    "/(S(A))/../../../../../../../../Windows/Microsoft.NET/Framework/v4.0.30319/aspnet_webadmin/default.aspx",
    "/(S(A))/../../../../../../../../../Windows/Microsoft.NET/Framework/v4.0.30319/aspnet_webadmin/default.aspx",
    "/(S(A))/../../../../../../../../../../Windows/Microsoft.NET/Framework/v4.0.30319/aspnet_webadmin/default.aspx",
]


def build_base(entry):
    """Normalize a target entry into (base_url, ip, name)."""
    if isinstance(entry, dict):
        ip = entry.get("ip") or entry.get("target") or entry.get("host")
        port = entry.get("port")
        name = entry.get("name") or entry.get("hostname") or ip
    else:
        ip, port, name = entry, None, entry

    if not ip:
        raise ValueError("Target entry missing 'ip' / 'target' / 'host'")

    if "://" in ip:
        base = ip.rstrip("/")
    elif port:
        base = f"http://{ip}:{port}"
    else:
        base = f"http://{ip}"

    return base, ip, name


def check_target(entry, timeout):
    """
    Check a single target. Returns a structured result dict:

    {
      "ip": "...", "name": "...",
      "vulnerable": bool,
      "confidence": "high" | "low" | "none",
      "reason": "human readable",
      "details": { ... }
    }
    """
    base, ip, name = build_base(entry)

    result = {
        "ip": ip,
        "name": name,
        "vulnerable": False,
        "confidence": "none",
        "reason": "",
        "details": {},
    }

    # ---- Step 1: Fingerprint (must be IIS + classic ASP.NET) --------------
    try:
        r = requests.get(
            base + "/",
            timeout=timeout,
            verify=False,
            headers={"User-Agent": USER_AGENT},
            allow_redirects=True,
        )
    except requests.RequestException as e:
        result["reason"] = f"connect failed: {type(e).__name__}: {str(e)[:120]}"
        return result

    server     = r.headers.get("Server", "")
    aspnet_ver = r.headers.get("X-AspNet-Version", "")
    powered_by = r.headers.get("X-Powered-By", "")

    result["details"].update(
        server=server,
        x_aspnet_version=aspnet_ver,
        x_powered_by=powered_by,
        root_status=r.status_code,
    )

    if "IIS" not in server and "Microsoft" not in server:
        result["reason"] = f"not IIS (Server={server!r})"
        return result

    if not aspnet_ver and "ASP.NET" not in powered_by:
        result["reason"] = (
            "classic ASP.NET not detected "
            "(may be ASP.NET Core or non-ASP.NET)"
        )
        return result

    result["details"]["iis_detected"] = True
    result["details"]["aspnet_detected"] = True

    # ---- Step 2: Traversal probe via cookieless session (Gadget B) --------
    probes = result["details"].setdefault("probes", [])

    for probe in TRAVERSAL_PROBES:
        try:
            tr = requests.get(
                base + probe,
                timeout=timeout,
                verify=False,
                headers={"User-Agent": USER_AGENT},
                allow_redirects=False,
            )
        except requests.RequestException:
            probes.append({"path": probe, "status": None})
            continue

        probes.append({"path": probe, "status": tr.status_code})

        if tr.status_code == 200:
            body = tr.text.lower()
            if (
                "aspnet" in body
                or "default.aspx" in body
                or "<%@" in tr.text
                or "server" in body
            ):
                result["vulnerable"] = True
                result["confidence"] = "high"
                result["reason"] = (
                    "traversal via cookieless-session gadget succeeded "
                    f"(HTTP {tr.status_code}); targetFramework likely < 4.6.2"
                )
                return result

    # ---- Step 3: Inconclusive ---------------------------------------------
    result["confidence"] = "low"
    result["reason"] = (
        "IIS + classic ASP.NET detected, but traversal probe was not "
        "confirmed. Target may be patched, may run targetFramework >= 4.6.2, "
        "or have an unusual webroot layout. Manual verification recommended."
    )
    return result


def load_targets(path):
    """Load targets from JSON. Supports list / dict / wrapped list."""
    with open(path, "r", encoding="utf-8") as f:
        data = json.load(f)

    if isinstance(data, dict):
        if "targets" in data:
            data = data["targets"]
        elif any(k in data for k in ("ip", "target", "host")):
            data = [data]
        else:
            raise ValueError(
                "Unsupported JSON object: expected a 'targets' list or a "
                "single object with 'ip'/'target'/'host'"
            )

    if not isinstance(data, list):
        raise ValueError("Targets JSON must be a list or {'targets': [...]}")

    if not data:
        raise ValueError("Targets list is empty")

    return data


def main():
    parser = argparse.ArgumentParser(
        description="Multi-target check scanner for CVE-2026-142748 (NemesIIS). "
                    "Detection only — for authorized testing.",
    )
    parser.add_argument(
        "--targets", "-t", required=True,
        help="Path to JSON file containing target IPs / objects",
    )
    parser.add_argument(
        "--output", "-o", required=True,
        help="Path to output JSON file (vulnerable devices)",
    )
    parser.add_argument(
        "--threads", "-T", type=int, default=20,
        help="Concurrent worker threads (default: 20)",
    )
    parser.add_argument(
        "--timeout", type=int, default=10,
        help="Per-request timeout in seconds (default: 10)",
    )
    parser.add_argument(
        "--only-vulnerable", "-v", action="store_true",
        help="Write only vulnerable devices to the output file",
    )

    args = parser.parse_args()

    targets = load_targets(args.targets)
    print(f"[*] Loaded {len(targets)} target(s) from {args.targets}")

    results = []
    vulnerable = []

    def work(entry):
        return check_target(entry, args.timeout)

    with concurrent.futures.ThreadPoolExecutor(max_workers=args.threads) as pool:
        futures = [pool.submit(work, t) for t in targets]
        for fut in concurrent.futures.as_completed(futures):
            res = fut.result()
            results.append(res)
            if res["vulnerable"]:
                vulnerable.append(res)
            tag = "VULN" if res["vulnerable"] else "    "
            print(f"[{tag}] {res['name']:<30} {res['ip']:<25} {res['reason']}")

    vulnerable.sort(key=lambda r: (r["name"] or "", r["ip"]))

    output = {
        "scan_summary": {
            "scanned_at": datetime.datetime.utcnow().isoformat() + "Z",
            "total_targets": len(targets),
            "vulnerable_count": len(vulnerable),
        },
        "vulnerable_devices": vulnerable,
    }
    if not args.only_vulnerable:
        output["all_results"] = sorted(
            results, key=lambda r: (r["name"] or "", r["ip"])
        )

    with open(args.output, "w", encoding="utf-8") as f:
        json.dump(output, f, indent=2)

    print(f"\n[*] Scan complete: {len(vulnerable)}/{len(targets)} vulnerable")
    print(f"[*] Wrote {args.output}")
    return 0


if __name__ == "__main__":
    sys.exit(main())