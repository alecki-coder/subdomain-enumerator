#!/usr/bin/env python3
"""
subdomain-enumerator
Finds subdomains of a domain using certificate transparency logs (crt.sh)
and DNS brute-forcing. Uses only the Python standard library.

Use only on domains you own or are explicitly authorized to test.
"""

import argparse
import json
import random
import socket
import string
import sys
import time
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor, as_completed

DEFAULT_WORDS = [
    "www", "mail", "ftp", "smtp", "pop", "imap", "webmail", "admin", "portal",
    "api", "dev", "test", "staging", "stage", "beta", "demo", "app", "apps",
    "blog", "shop", "store", "cdn", "static", "assets", "img", "images",
    "media", "vpn", "remote", "ns1", "ns2", "dns", "mx", "git", "gitlab",
    "jenkins", "ci", "jira", "wiki", "docs", "support", "help", "status",
    "dashboard", "login", "auth", "sso", "secure", "intranet", "internal",
    "db", "sql", "mysql", "backup", "old", "new", "m", "mobile", "web",
    "cloud", "monitor", "grafana", "kibana", "search", "files", "download",
]


def crtsh_subdomains(domain, timeout=60, retries=3):
    """Query crt.sh certificate transparency logs for subdomains.

    Returns a set of names, or None if every attempt failed.
    """
    query = urllib.parse.quote("%." + domain)
    url = f"https://crt.sh/?q={query}&output=json"
    request = urllib.request.Request(
        url, headers={"User-Agent": "subdomain-enumerator/0.2"}
    )

    data = None
    for attempt in range(1, retries + 1):
        try:
            with urllib.request.urlopen(request, timeout=timeout) as response:
                data = json.loads(response.read().decode("utf-8"))
            break
        except Exception as exc:
            print(f"[!] crt.sh attempt {attempt}/{retries} failed: {exc}",
                  file=sys.stderr)
            if attempt < retries:
                time.sleep(3)

    if data is None:
        return None

    found = set()
    for entry in data:
        for name in entry.get("name_value", "").splitlines():
            name = name.strip().lower().lstrip("*.")
            if name == domain or name.endswith("." + domain):
                found.add(name)
    return found


def resolve(host):
    """Resolve a hostname. Returns (host, list_of_ips); list is empty on failure."""
    try:
        infos = socket.getaddrinfo(host, None)
        return host, sorted({info[4][0] for info in infos})
    except (socket.gaierror, UnicodeError):
        return host, []


def load_words(path):
    if not path:
        return DEFAULT_WORDS
    with open(path, "r", encoding="utf-8", errors="ignore") as handle:
        return [line.strip() for line in handle if line.strip()]


def detect_wildcard(domain):
    """Return the IPs a random nonexistent subdomain resolves to (wildcard DNS)."""
    label = "".join(random.choices(string.ascii_lowercase + string.digits, k=16))
    _, ips = resolve(f"{label}.{domain}")
    return set(ips)


def main():
    parser = argparse.ArgumentParser(
        description="Subdomain enumerator: crt.sh + DNS brute force."
    )
    parser.add_argument("domain", help="Target domain, e.g. example.com")
    parser.add_argument("-w", "--wordlist", help="Path to a wordlist file")
    parser.add_argument("-t", "--threads", type=int, default=50,
                        help="Number of threads (default: 50)")
    parser.add_argument("-o", "--output", help="Save results to a file")
    parser.add_argument("--no-crt", action="store_true",
                        help="Skip crt.sh lookup")
    parser.add_argument("--no-brute", action="store_true",
                        help="Skip DNS brute force")
    args = parser.parse_args()

    domain = args.domain.strip().lower()
    crt_hosts = set()
    brute_hosts = set()

    if not args.no_crt:
        print(f"[*] Querying crt.sh for {domain} ...")
        result = crtsh_subdomains(domain)
        if result is None:
            print("[!] crt.sh unavailable, continuing with DNS brute force only")
        else:
            crt_hosts = result
            print(f"[+] crt.sh returned {len(crt_hosts)} names")

    wildcard_ips = set()
    if not args.no_brute:
        wildcard_ips = detect_wildcard(domain)
        if wildcard_ips:
            print(f"[!] Wildcard DNS detected ({', '.join(sorted(wildcard_ips))}); "
                  "brute-force hits on those IPs will be filtered")
        words = load_words(args.wordlist)
        print(f"[*] Brute-forcing {len(words)} words ...")
        brute_hosts = {f"{word}.{domain}" for word in words}

    candidates = crt_hosts | brute_hosts
    if not candidates:
        print("[!] Nothing to resolve.")
        return

    print(f"[*] Resolving {len(candidates)} candidates with {args.threads} threads ...")
    results = {}
    with ThreadPoolExecutor(max_workers=args.threads) as pool:
        futures = [pool.submit(resolve, host) for host in sorted(candidates)]
        for future in as_completed(futures):
            host, ips = future.result()
            if not ips:
                continue
            # Names seen in certificates are real; only filter brute-force guesses.
            if (host not in crt_hosts and wildcard_ips
                    and set(ips) <= wildcard_ips):
                continue
            results[host] = ips
            print(f"[+] {host:<40} {', '.join(ips)}")

    print(f"\n[*] Done. {len(results)} live subdomains found.")

    if args.output:
        with open(args.output, "w", encoding="utf-8") as handle:
            for host in sorted(results):
                handle.write(f"{host},{' '.join(results[host])}\n")
        print(f"[*] Results saved to {args.output}")


if __name__ == "__main__":
    main()