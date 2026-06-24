# 🐛 Bug-Hunter Pro v2.4

[![Python](https://img.shields.io/badge/Python-3.8+-blue)](https://python.org)
[![License](https://img.shields.io/badge/License-MIT-green)](LICENSE)

> **Universal Bug Bounty Automation Framework**  
> Recon + 12 scanning modules. Tested and working.

---

## 🚀 Features

| Module | Description |
|--------|-------------|
| 🔍 Subdomain Enum | subfinder + crt.sh |
| 🔴 Live Filter | httpx + quick probe |
| 🌐 URL Gathering | waybackurls, gau |
| 🎯 Fuzzing | ffuf with wordlist support |
| ☢️ Vuln Scan | nuclei (exposures + misconfig) |
| 💉 XSS | dalfox |
| 🆔 IDOR | parameter detection |
| 🌊 SSRF | parameter detection |
| 🗄️ SQLi | parameter detection + sqlmap |
| 📡 API | curl-based discovery |
| ☁️ Cloud | S3 bucket scanner |
| 🔓 Git/Env | .git, .env, backup detection |
| 🔀 CORS | misconfig check |
| 🤖 AI | platform detection |
| 📊 Report | summary TXT |

---

## 📦 Install

```bash
git clone https://github.com/Syamson/bug-hunter-pro.git
cd bug-hunter-pro
pip3 install requests
```

Requirements

· Python 3.8+
· Go tools: subfinder, httpx, nuclei, waybackurls, gau, ffuf, dalfox
· sqlmap (optional, for SQLi)

---

🎯 Usage

```bash
# Basic recon
bug-hunter https://target.com

# Recon + all scans
bug-hunter https://target.com --all-scan

# Skip recon, scan with existing data
bug-hunter https://target.com --skip-recon --all-scan

# Specific modules only
bug-hunter https://target.com --skip-recon --idor --ssrf --sqli --api --git --cors

# Fuzzing with wordlist
bug-hunter https://target.com --fuzz --wordlist ~/wordlists/api-endpoints.txt
```

---

📊 Sample Output

```
╔══════════════════════════════════════╗
║  BUG-HUNTER PRO v2.4 — target.com    ║
╚══════════════════════════════════════╝

  RECON
  [+] Subdomains: 71
  [+] Live: 3
  [+] URLs: 2654
  [+] Params: 51

  SCANNING
  [+] IDOR: 19 URLs
  [+] SSRF: 18 URLs
  [+] SQLi: 8 candidates
  [+] API: 12 endpoints
  [!] EXPOSED: https://api.target.com/.env
  [+] Git/Env: 6 exposed
  [+] CORS: 3 misconfig

  REPORT
  Sub:71 | Live:3 | URLs:2654 | Params:51
  Nuclei:17 | IDOR:19 | SSRF:18 | SQLi:8
  API:12 | Git:6 | CORS:3
```

---

⚙️ Options

Flag Description
--skip-recon Use existing data
--all-scan Enable all modules
--fuzz ffuf fuzzing
--wordlist PATH Custom wordlist
--vuln Nuclei scan
--xss XSS scan
--idor IDOR detection
--ssrf SSRF detection
--sqli SQLi detection
--api API discovery
--cloud S3 scanner
--git Git/Env scanner
--cors CORS check
--ai AI detection
-o DIR Output directory (default: reports)

---

⚠️ Disclaimer

For authorized security testing only. Always obtain permission before scanning.

📄 License

MIT — Copyright (c) 2026 Ch03
