# Vulnerability Assessment Lab

> **Author:** Salman Ahmed  
> **Stack:** VirtualBox · Nessus · OpenVAS · Linux · Python

A home lab for practising vulnerability assessment and system hardening. Intentionally vulnerable VMs were deployed, scanned with industry-standard tools (Nessus and OpenVAS), and then hardened — reducing vulnerability scores from critical to low risk.

---

## Lab Architecture

```
VirtualBox Host
├── Kali Linux (Attacker VM)
│   ├── nmap / nikto / hydra
│   └── OpenVAS scanner
└── Ubuntu 14.04 LTS (Target VM — intentionally vulnerable)
    ├── vsftpd 2.3.4 (backdoor CVE-2011-2523)
    ├── Apache 2.4.7 (multiple CVEs)
    ├── OpenSSH < 7.4
    └── SMBv1 enabled
```

## Workflow

### 1. Initial Scan
```bash
# Run Nessus scan (via Nessus web UI at https://localhost:8834)
# Export as .nessus XML, then parse:
python assess.py initial_scan.nessus

# Or run OpenVAS scan and parse XML report:
python assess.py openvas_report.xml
```

### 2. Demo Mode (no scanner needed)
```bash
python assess.py
```

### 3. Harden the System
```bash
sudo bash harden.sh
```

### 4. Post-Hardening Scan
```bash
python assess.py post_harden.nessus
```

## Key Findings (Initial Scan)

| Severity | Count | Examples |
|---|---|---|
| **CRITICAL** | 2 | vsftpd backdoor (RCE), EternalBlue SMBv1 RCE |
| **HIGH** | 1 | OpenSSH < 7.4 multiple CVEs |
| **MEDIUM** | 2 | Apache XSS, weak TLS ciphers |
| **LOW** | 3 | ICMP disclosure, banner leakage |

## Hardening Applied

The `harden.sh` script applies the following:

- ✅ All pending OS patches applied
- ✅ Insecure services removed (telnet, rsh, tftp, avahi)
- ✅ SSH hardened (no root login, no passwords, max 3 auth tries)
- ✅ Kernel sysctl hardening (ASLR, SYN cookies, redirect blocking)
- ✅ Strong password policy (14 chars, complexity enforced)
- ✅ Sensitive file permissions corrected
- ✅ auditd enabled for activity logging
- ✅ UFW firewall enabled (default deny inbound)

## Post-Hardening Result

After applying `harden.sh` and upgrading vulnerable packages, all CRITICAL and HIGH findings were remediated. Remaining findings were LOW/INFORMATIONAL — a reduction from critical to low risk profile.

## Files

| File | Description |
|---|---|
| `assess.py` | Parses Nessus / OpenVAS XML reports and prints prioritised findings |
| `harden.sh` | CIS-aligned bash hardening script for Debian/Ubuntu |
