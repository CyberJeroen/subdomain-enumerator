# subdomain_enum.py

A Python-based subdomain enumerator for passive DNS reconnaissance during penetration tests.

---

## What it does

Subdomain enumeration is typically one of the first steps in a pentest engagement. Before you can attack a target, you need to map its attack surface — and subdomains are often where the most interesting targets hide (dev environments, admin panels, internal APIs, staging servers).

This tool takes a domain name and a wordlist, resolves each candidate subdomain via DNS, and reports the ones that exist — fast, using multithreading.

```
  Target  : example.com
  Wordlist: wordlists/subdomains.txt
  Threads : 30

[+] FOUND  api.example.com                           →  93.184.216.34
[+] FOUND  mail.example.com                          →  93.184.216.35
[+] FOUND  dev.example.com                           →  10.0.0.42

──────────────────────────────────────────────────────────────
  Scan complete — 3 subdomain(s) found
──────────────────────────────────────────────────────────────
```

---

## Features

- **DNS-based resolution** — no packets sent directly to target, only standard DNS queries
- **Multithreaded** — configurable thread count for faster scanning (default: 30)
- **Save results** — optional CSV output (`hostname,ip`) for further processing
- **Verbose mode** — see every attempt, not just hits
- **No external dependencies** — uses Python's built-in `socket` and `threading` modules only

---

## Requirements

- Python 3.6+
- No pip installs needed

---

## Installation

```bash
git clone https://github.com/CyberJeroen/subdomain-enumerator.git
cd subdomain-enumerator
```

---

## Usage

```bash
# Basic scan
python subdomain_enum.py -d example.com -w wordlists/subdomains.txt

# Faster scan with more threads
python subdomain_enum.py -d example.com -w wordlists/subdomains.txt -t 100

# Save results to a file
python subdomain_enum.py -d example.com -w wordlists/subdomains.txt -o results.txt

# Verbose (show every attempt)
python subdomain_enum.py -d example.com -w wordlists/subdomains.txt -v
```

### Options

| Flag | Description | Default |
|------|-------------|---------|
| `-d`, `--domain` | Target domain | *(required)* |
| `-w`, `--wordlist` | Path to wordlist file | *(required)* |
| `-t`, `--threads` | Number of concurrent threads | `30` |
| `-o`, `--output` | Save results to CSV file | *(disabled)* |
| `-v`, `--verbose` | Print every attempt | `False` |

---

## How it works

1. Load the wordlist into a thread-safe `Queue`
2. Spin up N worker threads, each pulling subdomain words from the queue
3. For each word, construct `<word>.<domain>` and call `socket.gethostbyname()`
4. If DNS resolves → record it as found; if not → skip
5. Print results in real time; summarise at the end

The use of `threading.Lock` ensures no two threads corrupt shared state (the results list or output file) simultaneously.

---

## Wordlist

A starter wordlist is included at `wordlists/subdomains.txt` (~150 common names). For larger engagements, consider using:

- [SecLists dns-Subdomains](https://github.com/danielmiessler/SecLists/tree/master/Discovery/DNS) — industry-standard wordlists
- [Amass](https://github.com/owasp-amass/amass) — for more advanced enumeration

---

## Example output file (CSV)

```
hostname,ip
api.example.com,93.184.216.34
mail.example.com,93.184.216.35
dev.example.com,10.0.0.42
```

---

## Legal disclaimer

> **This tool is for authorized penetration testing and educational use only.**
> Only run this against domains you own or have explicit written permission to test.
> Unauthorized use may violate the Computer Fraud and Abuse Act (CFAA), the Computer Misuse Act, or equivalent laws in your jurisdiction.

---

## Author

**Jeroen D'Hondt**  
Cybersecurity graduate | CompTIA Security+  
[github.com/CyberJeroen](https://github.com/CyberJeroen) · [LinkedIn](https://www.linkedin.com/in/jeroen-dhondt-599b2b164/)
