#!/usr/bin/env python3
"""
JWT Analyzer
Decodes, inspects and attacks JSON Web Tokens:
  - alg:none bypass
  - Weak secret brute-force (HS256/HS384/HS512)
  - Key confusion attack hint (RS256 → HS256)
  - Expiration and sensitive payload checks
"""

import argparse
import json
import os
import sys
from datetime import datetime, timezone

from colorama import Fore, Style, init

from core.attacks import (brute_force_secret, check_alg_none, check_expiry,
                          check_sensitive_payload, check_weak_algorithm)
from core.decoder import decode

init(autoreset=True)

BANNER = f"""{Fore.CYAN}
╔══════════════════════════════════════════════════╗
║   JWT Analyzer                                   ║
║   Decode  ·  Inspect  ·  Attack                  ║
║   github.com/XDibox/jwt-analyzer                 ║
╚══════════════════════════════════════════════════╝
{Style.RESET_ALL}"""

_DEFAULT_WORDLIST = os.path.join(os.path.dirname(__file__), 'wordlists', 'secrets.txt')

_SEV_COLOR = {
    'CRITICAL': Fore.MAGENTA,
    'HIGH':     Fore.RED,
    'MEDIUM':   Fore.YELLOW,
    'LOW':      Fore.CYAN,
}


def _parse_args():
    p = argparse.ArgumentParser(description='JWT Analyzer — Decode, Inspect & Attack')
    p.add_argument('token', nargs='?', help='JWT token (or pass via stdin)')
    p.add_argument('-w', '--wordlist', default=_DEFAULT_WORDLIST,
                   help='Wordlist for secret brute-force')
    p.add_argument('--no-bruteforce', action='store_true',
                   help='Skip brute-force (decode + checks only)')
    p.add_argument('-o', '--output', default=None, help='Export report to JSON')
    return p.parse_args()


def _fmt_ts(ts) -> str:
    try:
        return datetime.fromtimestamp(int(ts), tz=timezone.utc).strftime('%Y-%m-%d %H:%M:%S UTC')
    except Exception:
        return str(ts)


def _print_section(title: str):
    print(f"\n{Fore.CYAN}{'─' * 56}\n  {title}\n{'─' * 56}{Style.RESET_ALL}")


def main():
    args = _parse_args()
    print(BANNER)

    # Read token from arg or stdin
    token = args.token
    if not token:
        if not sys.stdin.isatty():
            token = sys.stdin.read().strip()
        else:
            print(f"{Fore.RED}[!] Provide a JWT token as argument or via stdin.{Style.RESET_ALL}")
            print('    Example: python3 jwt_analyzer.py <token>')
            sys.exit(1)

    jwt = decode(token)

    if not jwt.valid_structure:
        print(f"{Fore.RED}[!] Invalid JWT structure: {jwt.error}{Style.RESET_ALL}")
        sys.exit(1)

    # ── Decoded contents ────────────────────────────────────────────────
    _print_section('DECODED TOKEN')

    print(f"\n  {Fore.CYAN}HEADER{Style.RESET_ALL}")
    for k, v in jwt.header.items():
        print(f"    {k:<12} : {v}")

    print(f"\n  {Fore.CYAN}PAYLOAD{Style.RESET_ALL}")
    for k, v in jwt.payload.items():
        if k in ('exp', 'iat', 'nbf') and isinstance(v, (int, float)):
            print(f"    {k:<12} : {v}  ({_fmt_ts(v)})")
        else:
            print(f"    {k:<12} : {v}")

    sig_display = jwt.signature.hex()[:32] + '…' if jwt.signature else '(empty)'
    print(f"\n  {Fore.CYAN}SIGNATURE{Style.RESET_ALL}")
    print(f"    {sig_display}")

    # ── Security checks ─────────────────────────────────────────────────
    _print_section('SECURITY ANALYSIS')

    findings = []

    f = check_alg_none(jwt)
    if f:
        findings.append(f)

    f = check_weak_algorithm(jwt)
    if f:
        findings.append(f)

    f = check_expiry(jwt)
    if f:
        findings.append(f)

    findings += check_sensitive_payload(jwt)

    if not findings:
        print(f"\n  {Fore.GREEN}No issues detected in static analysis.{Style.RESET_ALL}")
    else:
        for f in findings:
            color = _SEV_COLOR.get(f.severity, Fore.WHITE)
            print(f"\n  {color}[{f.severity}] {f.name}{Style.RESET_ALL}")
            print(f"  {f.description}")
            if f.exploit:
                print(f"\n  {Fore.YELLOW}Exploit:{Style.RESET_ALL}")
                for line in f.exploit.splitlines():
                    print(f"    {line}")

    # ── Brute-force ─────────────────────────────────────────────────────
    bf_finding = None
    cracked_secret = None

    if not args.no_bruteforce and jwt.header.get('alg', '').startswith('HS'):
        _print_section(f"BRUTE-FORCE ({jwt.header.get('alg')}) SECRET")
        print(f"  Wordlist: {args.wordlist}\n")

        def progress(i, total, current):
            print(f"  Trying [{i}/{total}]: {current:<30}", end='\r')

        cracked_secret, bf_findings = brute_force_secret(jwt, args.wordlist, progress)
        print()   # clear progress line

        if cracked_secret:
            bf_finding = bf_findings[0]
            print(f"\n  {Fore.MAGENTA}[CRITICAL] {bf_finding.name}{Style.RESET_ALL}")
            print(f"  {bf_finding.description}")
            print(f"\n  {Fore.YELLOW}{bf_finding.exploit}{Style.RESET_ALL}")
            findings += bf_findings
        else:
            print(f"  {Fore.GREEN}Secret not found in wordlist.{Style.RESET_ALL}")
            print(f"  Try a larger wordlist: python3 jwt_analyzer.py <token> -w /path/to/wordlist.txt")

    # ── Summary ─────────────────────────────────────────────────────────
    print(f"\n{Fore.CYAN}{'═' * 56}")
    print(f"  SUMMARY  |  alg={jwt.header.get('alg', '?')}  |  {len(findings)} finding(s)")
    print(f"{'═' * 56}{Style.RESET_ALL}\n")

    if args.output:
        report = {
            'token':    token,
            'header':   jwt.header,
            'payload':  jwt.payload,
            'cracked_secret': cracked_secret,
            'findings': [
                {'name': f.name, 'severity': f.severity,
                 'description': f.description, 'exploit': f.exploit}
                for f in findings
            ],
        }
        with open(args.output, 'w') as fp:
            json.dump(report, fp, indent=2)
        print(f"{Fore.GREEN}[+] Report saved to: {args.output}{Style.RESET_ALL}\n")


if __name__ == '__main__':
    main()
