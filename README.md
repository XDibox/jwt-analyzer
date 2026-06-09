# JWT Analyzer

A JWT security tool that decodes tokens, detects common vulnerabilities, and attempts to crack weak HS256/HS384/HS512 signing secrets. Implemented from scratch using only the standard library — no `pyjwt` or similar dependencies.

Built as a cybersecurity portfolio project demonstrating in-depth knowledge of JWT internals, authentication vulnerabilities, and AppSec tooling.

---

## Vulnerabilities Detected

| Check | Severity | Description |
|-------|----------|-------------|
| `alg: none` | CRITICAL | Token already unsigned, or forge unsigned bypass token |
| Weak HS256/HS384/HS512 secret | CRITICAL | Brute-forces the signing secret with a wordlist |
| Key confusion (RS256→HS256) | HIGH | Detects asymmetric alg, suggests key confusion attack |
| No `exp` claim | MEDIUM | Token never expires — captured tokens are valid forever |
| Expired token | LOW | Token is expired; tests if server still accepts it |
| Sensitive payload data | HIGH | Detects passwords/secrets stored unencrypted in the payload |

---

## Architecture

```
jwt-analyzer/
├── jwt_analyzer.py     # Entry point — decode, analyze, brute-force
├── core/
│   ├── decoder.py      # base64url decode + JSON parse (no external libs)
│   └── attacks.py      # alg:none forge, HMAC brute-force, payload checks
└── wordlists/
    └── secrets.txt     # Common JWT secrets
```

---

## Installation

```bash
git clone https://github.com/XDibox/jwt-analyzer.git
cd jwt-analyzer

python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
```

---

## Usage

```bash
# Decode and analyze a token
python3 jwt_analyzer.py <token>

# Brute-force with a custom wordlist
python3 jwt_analyzer.py <token> -w /usr/share/seclists/Passwords/Common-Credentials/10k-most-common.txt

# Decode only, skip brute-force
python3 jwt_analyzer.py <token> --no-bruteforce

# Read token from stdin (pipe-friendly)
echo "<token>" | python3 jwt_analyzer.py

# Export findings to JSON
python3 jwt_analyzer.py <token> -o findings.json
```

---

## Sample Output

```
──────────────────────────────────────────────────────
  DECODED TOKEN
──────────────────────────────────────────────────────

  HEADER
    alg          : HS256
    typ          : JWT

  PAYLOAD
    sub          : 1234567890
    name         : John Doe
    role         : user
    iat          : 1516239022  (2018-01-18 01:30:22 UTC)

  SIGNATURE
    4f8c2b3a1d9e…

──────────────────────────────────────────────────────
  SECURITY ANALYSIS
──────────────────────────────────────────────────────

  [HIGH] Potential alg:none Attack
  Server may accept tokens with alg set to "none".

  Exploit:
    eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0.eyJzdWIiOiIx...

──────────────────────────────────────────────────────
  BRUTE-FORCE (HS256) SECRET
──────────────────────────────────────────────────────

  [CRITICAL] Weak Secret Found
  The HS256 signing secret was cracked from the wordlist.

  Secret: "secret"
  You can now forge any token signed with this secret.
```

---

## JWT Security References

- [PortSwigger — JWT Attacks](https://portswigger.net/web-security/jwt)
- [OWASP — Testing JSON Web Tokens](https://owasp.org/www-project-web-security-testing-guide/)
- [RFC 7519 — JSON Web Token](https://datatracker.ietf.org/doc/html/rfc7519)

---

## License

MIT License — see [LICENSE](LICENSE) for details.
