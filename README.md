# subdomain-enumerator
# subdomain-enumerator

A fast, dependency-free subdomain enumerator written in Python. It combines **certificate transparency logs (crt.sh)** with **multithreaded DNS brute-forcing**, and it detects wildcard DNS so your results aren't flooded with false positives.

> **Legal disclaimer:** This tool is for educational use and authorized security testing only. Only run it against domains you own or have explicit written permission to test. The author is not responsible for misuse.

## Features

- Certificate transparency lookup via crt.sh, with automatic retries
- Multithreaded DNS brute force (default 50 threads)
- Wildcard DNS detection and filtering
- Built-in wordlist, or bring your own
- Save results to a file
- Standard library only, with nothing to install

## Requirements

- Python 3.8 or newer

## Installation

```bash
git clone https://github.com/alecki-coder/subdomain-enumerator.git
cd subdomain-enumerator
```

## Usage

```bash
python enumerator.py example.com
```

### Options

| Option | Description |
|--------|-------------|
| `-w`, `--wordlist` | Path to a custom wordlist file |
| `-t`, `--threads` | Number of threads (default: 50) |
| `-o`, `--output` | Save results to a file (`host,ip` per line) |
| `--no-crt` | Skip the crt.sh lookup |
| `--no-brute` | Skip DNS brute force |

### Examples

```bash
# Default scan
python enumerator.py nmap.org

# Custom wordlist, 100 threads, save results
python enumerator.py nmap.org -w wordlist.txt -t 100 -o results.csv

# Certificate transparency only
python enumerator.py nmap.org --no-brute
```

## Sample output

```
[*] Querying crt.sh for nmap.org ...
[+] crt.sh returned 5 names
[!] Wildcard DNS detected (50.116.1.184); brute-force hits on those IPs will be filtered
[*] Brute-forcing 66 words ...
[*] Resolving 70 candidates with 50 threads ...
[+] www.nmap.org                             50.116.1.184
[+] issues.nmap.org                          50.116.1.184
[+] svn.nmap.org                             50.116.1.184

[*] Done. 4 live subdomains found.
```

## How it works

1. **crt.sh lookup:** queries public certificate transparency logs for every certificate issued for the domain, which often reveals subdomains.
2. **Wildcard check:** resolves a random nonexistent name. If it resolves, brute-force guesses pointing to the same IPs are discarded.
3. **DNS brute force:** tries each word from the wordlist as a subdomain.
4. **Parallel resolution:** resolves all candidates with a thread pool and prints the live ones.

## Roadmap

- [ ] JSON output
- [ ] Recursive enumeration
- [ ] Custom DNS resolvers
- [ ] Rate limiting

## License

MIT