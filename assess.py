"""
Vulnerability Assessment Helper
Author: Salman Ahmed
Description: Parses Nessus (.nessus XML) and OpenVAS (XML) scan reports,
             normalises findings into a unified format, and prints a
             prioritised remediation summary.
"""

import xml.etree.ElementTree as ET
import json
import sys
import os
from collections import defaultdict
from datetime import datetime

RED    = "\033[91m"; YELLOW = "\033[93m"
GREEN  = "\033[92m"; CYAN   = "\033[96m"
BOLD   = "\033[1m";  RESET  = "\033[0m"

SEVERITY_MAP = {
    "4": "CRITICAL", "3": "HIGH", "2": "MEDIUM", "1": "LOW", "0": "INFO",
    "critical": "CRITICAL", "high": "HIGH", "medium": "MEDIUM",
    "low": "LOW", "log": "INFO", "info": "INFO",
}
COLOUR = {
    "CRITICAL": RED, "HIGH": RED, "MEDIUM": YELLOW, "LOW": GREEN, "INFO": CYAN
}

findings = []


# ── Nessus Parser ─────────────────────────────────────────────────────────────

def parse_nessus(path: str):
    """Parse a .nessus XML file exported from Tenable Nessus."""
    print(f"{CYAN}Parsing Nessus report: {path}{RESET}")
    tree = ET.parse(path)
    root = tree.getroot()

    for report_host in root.iter("ReportHost"):
        host = report_host.get("name", "unknown")
        for item in report_host.iter("ReportItem"):
            sev_raw  = item.get("severity", "0")
            sev      = SEVERITY_MAP.get(sev_raw, "INFO")
            plugin   = item.get("pluginID", "")
            name     = item.get("pluginName", "Unknown Finding")
            port     = item.get("port", "0")
            protocol = item.get("protocol", "tcp")
            synopsis = (item.findtext("synopsis") or "").strip()
            solution = (item.findtext("solution") or "Check vendor advisory").strip()
            cvss     = item.findtext("cvss3_base_score") or item.findtext("cvss_base_score") or "N/A"
            cves     = [c.text for c in item.findall("cve") if c.text]

            findings.append({
                "source":   "nessus",
                "host":     host,
                "port":     f"{port}/{protocol}",
                "severity": sev,
                "plugin_id": plugin,
                "name":     name,
                "synopsis": synopsis,
                "solution": solution,
                "cvss":     cvss,
                "cves":     cves,
            })


# ── OpenVAS Parser ────────────────────────────────────────────────────────────

def parse_openvas(path: str):
    """Parse an OpenVAS XML report."""
    print(f"{CYAN}Parsing OpenVAS report: {path}{RESET}")
    tree = ET.parse(path)
    root = tree.getroot()

    for result in root.iter("result"):
        host_el  = result.find("host")
        host     = host_el.text.strip() if host_el is not None and host_el.text else "unknown"
        port_el  = result.find("port")
        port     = port_el.text.strip() if port_el is not None and port_el.text else "general/tcp"
        name_el  = result.find("name")
        name     = name_el.text.strip() if name_el is not None and name_el.text else "Unknown"
        threat   = (result.findtext("threat") or "info").strip().lower()
        sev      = SEVERITY_MAP.get(threat, "INFO")
        desc_el  = result.find("description")
        synopsis = desc_el.text.strip()[:200] if desc_el is not None and desc_el.text else ""
        solution_el = result.find(".//solution")
        solution = solution_el.text.strip() if solution_el is not None and solution_el.text else "Refer to vendor advisory"
        cvss_el  = result.find(".//cvss_base")
        cvss     = cvss_el.text.strip() if cvss_el is not None and cvss_el.text else "N/A"
        cves     = [c.text for c in result.findall(".//cve") if c.text]

        findings.append({
            "source":   "openvas",
            "host":     host,
            "port":     port,
            "severity": sev,
            "name":     name,
            "synopsis": synopsis,
            "solution": solution,
            "cvss":     cvss,
            "cves":     cves,
        })


# ── Demo Data ─────────────────────────────────────────────────────────────────

def load_demo():
    """Load synthetic findings simulating a vulnerable lab VM scan."""
    print(f"{YELLOW}[DEMO MODE] Loading simulated scan results...{RESET}\n")
    demo = [
        {
            "source": "nessus", "host": "192.168.56.101", "port": "21/tcp",
            "severity": "CRITICAL", "name": "vsftpd 2.3.4 Backdoor",
            "synopsis": "Remote code execution via backdoor introduced in vsftpd 2.3.4.",
            "solution": "Upgrade vsftpd to version 2.3.5 or later.",
            "cvss": "10.0", "cves": ["CVE-2011-2523"],
        },
        {
            "source": "nessus", "host": "192.168.56.101", "port": "445/tcp",
            "severity": "CRITICAL", "name": "MS17-010 EternalBlue SMB RCE",
            "synopsis": "Remote code execution vulnerability in Windows SMBv1.",
            "solution": "Apply Microsoft patch MS17-010 and disable SMBv1.",
            "cvss": "9.3", "cves": ["CVE-2017-0144"],
        },
        {
            "source": "openvas", "host": "192.168.56.101", "port": "22/tcp",
            "severity": "HIGH", "name": "OpenSSH < 7.4 Multiple Vulnerabilities",
            "synopsis": "Multiple vulnerabilities in OpenSSH prior to 7.4.",
            "solution": "Upgrade OpenSSH to version 7.4 or later.",
            "cvss": "7.5", "cves": ["CVE-2016-10009"],
        },
        {
            "source": "nessus", "host": "192.168.56.101", "port": "80/tcp",
            "severity": "MEDIUM", "name": "Apache 2.4.7 Multiple XSS Issues",
            "synopsis": "Cross-site scripting vulnerabilities in Apache httpd.",
            "solution": "Upgrade Apache to 2.4.18 or later.",
            "cvss": "4.3", "cves": ["CVE-2016-0736"],
        },
        {
            "source": "nessus", "host": "192.168.56.101", "port": "general",
            "severity": "LOW", "name": "ICMP Timestamp Request Remote Date Disclosure",
            "synopsis": "Attackers can determine system date via ICMP timestamps.",
            "solution": "Filter ICMP timestamp requests at the firewall.",
            "cvss": "2.6", "cves": [],
        },
    ]
    findings.extend(demo)


# ── Report ─────────────────────────────────────────────────────────────────────

def print_report():
    order = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]
    by_sev = defaultdict(list)
    for f in findings:
        by_sev[f["severity"]].append(f)

    print(f"\n{BOLD}{'='*60}{RESET}")
    print(f"{BOLD}VULNERABILITY ASSESSMENT REPORT{RESET}")
    print(f"Generated: {datetime.utcnow().isoformat()} UTC")
    print(f"{'='*60}{RESET}")

    for sev in order:
        items = by_sev[sev]
        if not items:
            continue
        colour = COLOUR[sev]
        print(f"\n{colour}{BOLD}── {sev} ({len(items)}) ─────────────────────────────{RESET}")
        for f in items:
            cve_str = ", ".join(f["cves"][:3]) if f["cves"] else "N/A"
            print(f"  Host     : {f['host']} ({f['port']})")
            print(f"  Finding  : {f['name']}")
            print(f"  CVSS     : {f['cvss']}  |  CVE: {cve_str}")
            print(f"  Fix      : {f['solution'][:100]}")
            print()

    print(f"{BOLD}SUMMARY{RESET}")
    total = len(findings)
    for sev in order:
        n = len(by_sev[sev])
        if n:
            colour = COLOUR[sev]
            print(f"  {colour}{sev:<10}{RESET}: {n}")
    print(f"  {'TOTAL':<10}: {total}")

    # Save JSON
    ts = datetime.utcnow().strftime("%Y%m%d_%H%M%S")
    out = f"vuln_report_{ts}.json"
    with open(out, "w") as f:
        json.dump({"generated": datetime.utcnow().isoformat(), "findings": findings}, f, indent=2)
    print(f"\nReport saved: {out}")


# ── Entry Point ────────────────────────────────────────────────────────────────

def main():
    print(f"{BOLD}{CYAN}")
    print("╔══════════════════════════════════════════════════════╗")
    print("║   Vulnerability Assessment Helper                    ║")
    print("║   Author: Salman Ahmed                               ║")
    print("╚══════════════════════════════════════════════════════╝")
    print(RESET)

    if len(sys.argv) < 2:
        print("Usage: python assess.py <scan.nessus> [scan2.xml ...]")
        print("       (no args = demo mode)\n")
        load_demo()
    else:
        for path in sys.argv[1:]:
            if not os.path.isfile(path):
                print(f"{RED}File not found: {path}{RESET}")
                continue
            ext = os.path.splitext(path)[1].lower()
            if ext == ".nessus":
                parse_nessus(path)
            elif ext == ".xml":
                parse_openvas(path)
            else:
                print(f"{YELLOW}Unknown format for {path}, trying Nessus parser...{RESET}")
                parse_nessus(path)

    print_report()


if __name__ == "__main__":
    main()
