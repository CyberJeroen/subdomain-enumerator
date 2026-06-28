#!/usr/bin/env python3
"""
subdomain_enum.py — Subdomain Enumerator
Author: Jeroen D'Hondt (CyberJeroen)

Usage:
    python subdomain_enum.py -d example.com -w wordlists/subdomains.txt
    python subdomain_enum.py -d example.com -w wordlists/subdomains.txt -t 50 -o results.txt

Description:
    Enumerates subdomains of a target domain by resolving each candidate
    (e.g. admin.example.com) via DNS. Found subdomains are printed in real
    time and optionally saved to a file.

    This is a passive reconnaissance technique — no packets are sent to the
    target directly; only DNS queries go to your configured resolver.

Legal notice:
    Only use against domains you own or have explicit written permission to test.
"""

import argparse
import socket
import sys
import threading
from datetime import datetime
from queue import Queue

# ── Colour helpers (no external libraries needed) ──────────────────────────────
# ANSI escape codes let us colour terminal output.
GREEN  = "\033[92m"   # found subdomain
RED    = "\033[91m"   # error / not found (only shown in verbose mode)
YELLOW = "\033[93m"   # informational
CYAN   = "\033[96m"   # banner / headers
RESET  = "\033[0m"    # back to default colour

def green(text):  return f"{GREEN}{text}{RESET}"
def yellow(text): return f"{YELLOW}{text}{RESET}"
def cyan(text):   return f"{CYAN}{text}{RESET}"


# ── Result storage ─────────────────────────────────────────────────────────────
# A thread-safe list for storing discovered subdomains.
found_lock   = threading.Lock()   # prevents two threads writing at the same time
found_domains = []                 # shared list populated by worker threads

# A lock just for printing, so output lines don't get jumbled.
print_lock = threading.Lock()


# ── DNS resolution ─────────────────────────────────────────────────────────────
def resolve(subdomain, domain, verbose=False):
    """
    Try to resolve <subdomain>.<domain> to an IP address.

    Returns the IP string on success, or None if the hostname doesn't exist.
    socket.gethostbyname() raises socket.gaierror when DNS resolution fails —
    that's the normal "not found" case, so we silently ignore it.
    """
    hostname = f"{subdomain}.{domain}"
    try:
        ip = socket.gethostbyname(hostname)
        return ip
    except socket.gaierror:
        # Most subdomains won't exist — this is expected, not an error.
        return None


# ── Worker thread function ─────────────────────────────────────────────────────
def worker(domain, queue, output_file, verbose):
    """
    Each thread runs this function.

    It pulls subdomain words from the shared Queue, tries to resolve them,
    and records hits. The Queue is thread-safe by design, so multiple workers
    can pull from it simultaneously without conflicts.
    """
    while True:
        # get() blocks until an item is available, then returns it.
        subdomain = queue.get()

        ip = resolve(subdomain, domain, verbose)

        if ip:
            hostname = f"{subdomain}.{domain}"
            result_line = f"[+] FOUND  {hostname:<40}  →  {ip}"

            with print_lock:
                print(green(result_line))

            # Save the result; use a lock so threads don't corrupt the list.
            with found_lock:
                found_domains.append((hostname, ip))

            # Write to file immediately if one was specified.
            if output_file:
                with found_lock:
                    with open(output_file, "a") as f:
                        f.write(f"{hostname},{ip}\n")

        elif verbose:
            with print_lock:
                print(f"[-] miss   {subdomain}.{domain}")

        # Signal the queue that this task is done (required for queue.join()).
        queue.task_done()


# ── Main ───────────────────────────────────────────────────────────────────────
def main():
    # ── Argument parsing ───────────────────────────────────────────────────────
    parser = argparse.ArgumentParser(
        description="Subdomain Enumerator — DNS-based recon tool",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python subdomain_enum.py -d example.com -w wordlists/subdomains.txt
  python subdomain_enum.py -d example.com -w wordlists/subdomains.txt -t 100 -o out.txt
  python subdomain_enum.py -d example.com -w wordlists/subdomains.txt -v
        """
    )
    parser.add_argument("-d", "--domain",  required=True,  help="Target domain (e.g. example.com)")
    parser.add_argument("-w", "--wordlist", required=True, help="Path to subdomain wordlist")
    parser.add_argument("-t", "--threads",  type=int, default=30,
                        help="Number of concurrent threads (default: 30)")
    parser.add_argument("-o", "--output",   default=None,
                        help="Save results to this file (CSV: hostname,ip)")
    parser.add_argument("-v", "--verbose",  action="store_true",
                        help="Print every attempt, not just hits")
    args = parser.parse_args()

    # ── Banner ─────────────────────────────────────────────────────────────────
    print(cyan("""
  ███████╗██╗   ██╗██████╗ ███████╗███╗   ██╗██╗   ██╗███╗   ███╗
  ██╔════╝██║   ██║██╔══██╗██╔════╝████╗  ██║██║   ██║████╗ ████║
  ███████╗██║   ██║██████╔╝█████╗  ██╔██╗ ██║██║   ██║██╔████╔██║
  ╚════██║██║   ██║██╔══██╗██╔══╝  ██║╚██╗██║██║   ██║██║╚██╔╝██║
  ███████║╚██████╔╝██████╔╝███████╗██║ ╚████║╚██████╔╝██║ ╚═╝ ██║
  ╚══════╝ ╚═════╝ ╚═════╝ ╚══════╝╚═╝  ╚═══╝ ╚═════╝ ╚═╝     ╚═╝
    Subdomain Enumerator  |  github.com/CyberJeroen
    """))

    print(yellow(f"  Target  : {args.domain}"))
    print(yellow(f"  Wordlist: {args.wordlist}"))
    print(yellow(f"  Threads : {args.threads}"))
    if args.output:
        print(yellow(f"  Output  : {args.output}"))
    print(yellow(f"  Started : {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}"))
    print()

    # ── Load wordlist ──────────────────────────────────────────────────────────
    try:
        with open(args.wordlist, "r") as f:
            # Strip whitespace and skip blank lines or comments.
            words = [line.strip() for line in f if line.strip() and not line.startswith("#")]
    except FileNotFoundError:
        print(f"[!] Wordlist not found: {args.wordlist}")
        sys.exit(1)

    print(yellow(f"  Loaded {len(words):,} words\n"))

    # Prepare output file (write header if new).
    if args.output:
        with open(args.output, "w") as f:
            f.write("hostname,ip\n")

    # ── Set up the queue and thread pool ──────────────────────────────────────
    # Queue holds all the subdomain words. Workers pull from it concurrently.
    q = Queue()
    for word in words:
        q.put(word)

    # daemon=True means threads die automatically when the main program exits.
    for _ in range(args.threads):
        t = threading.Thread(target=worker, args=(args.domain, q, args.output, args.verbose), daemon=True)
        t.start()

    # Block here until every item in the queue has been processed.
    q.join()

    # ── Summary ────────────────────────────────────────────────────────────────
    print()
    print(cyan("─" * 60))
    print(cyan(f"  Scan complete — {len(found_domains)} subdomain(s) found"))
    print(cyan("─" * 60))

    if found_domains:
        print()
        for hostname, ip in sorted(found_domains):
            print(f"  {green(hostname):<50}  {ip}")

    if args.output:
        print()
        print(yellow(f"  Results saved to: {args.output}"))

    print()


if __name__ == "__main__":
    main()
