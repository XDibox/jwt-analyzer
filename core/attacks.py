import base64
import hashlib
import hmac
import json
from dataclasses import dataclass, field

from core.decoder import JWT, _b64decode


@dataclass
class Finding:
    name:        str
    severity:    str     # CRITICAL / HIGH / MEDIUM / LOW
    description: str
    exploit:     str = ''


def _b64encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b'=').decode()


def check_alg_none(jwt: JWT) -> Finding | None:
    """Test if the server accepts alg:none (no signature required)."""
    alg = jwt.header.get('alg', '').lower()
    if alg == 'none':
        return Finding(
            name='Algorithm: none',
            severity='CRITICAL',
            description='Token already uses alg:none — signature verification is disabled.',
            exploit='The server accepts unsigned tokens. Any payload can be forged.',
        )

    # Build a forged unsigned token
    forged_header  = dict(jwt.header)
    forged_header['alg'] = 'none'
    h_enc = _b64encode(json.dumps(forged_header, separators=(',', ':')).encode())
    p_enc = jwt.parts[1]
    forged = f'{h_enc}.{p_enc}.'

    return Finding(
        name='Potential alg:none Attack',
        severity='HIGH',
        description='Server may accept tokens with alg set to "none", bypassing signature verification.',
        exploit=f'Try submitting this unsigned token:\n{forged}',
    )


def check_weak_algorithm(jwt: JWT) -> Finding | None:
    alg = jwt.header.get('alg', '')
    if alg in ('HS256', 'HS384', 'HS512'):
        return None   # symmetric — handled by brute-force check
    if alg == 'none':
        return None   # handled by alg_none check
    if alg in ('RS256', 'RS384', 'RS512', 'ES256', 'ES384', 'ES512', 'PS256'):
        return Finding(
            name='Asymmetric Algorithm Detected',
            severity='LOW',
            description=f'Token uses {alg} (asymmetric). Consider key confusion attack (RS256→HS256) if public key is obtainable.',
            exploit='If you can obtain the server public key, try signing a HS256 token with it.',
        )
    return Finding(
        name=f'Unknown Algorithm: {alg}',
        severity='MEDIUM',
        description=f'Non-standard algorithm "{alg}" detected.',
        exploit='',
    )


def check_expiry(jwt: JWT) -> Finding | None:
    import time
    exp = jwt.payload.get('exp')
    if exp is None:
        return Finding(
            name='No Expiration (exp) Claim',
            severity='MEDIUM',
            description='Token has no expiration date — it is valid forever.',
            exploit='Captured tokens remain valid indefinitely.',
        )
    if exp < time.time():
        return Finding(
            name='Expired Token Accepted?',
            severity='LOW',
            description=f'Token expired at {exp}. If the server still accepts it, expiration is not enforced.',
            exploit='Try submitting this expired token and check if the server responds with 200.',
        )
    return None


def check_sensitive_payload(jwt: JWT) -> list[Finding]:
    findings = []
    sensitive_keys = ['password', 'passwd', 'secret', 'token', 'key',
                      'credit_card', 'ssn', 'cvv', 'pin']
    for k, v in jwt.payload.items():
        if any(s in k.lower() for s in sensitive_keys):
            findings.append(Finding(
                name='Sensitive Data in Payload',
                severity='HIGH',
                description=f'Payload contains field "{k}" which may hold sensitive data. '
                            'JWT payloads are base64-encoded, NOT encrypted.',
                exploit=f'Value of "{k}": {v}',
            ))
    return findings


def brute_force_secret(jwt: JWT, wordlist_path: str,
                       on_progress=None) -> tuple[str | None, list[Finding]]:
    alg = jwt.header.get('alg', '')
    if alg not in ('HS256', 'HS384', 'HS512'):
        return None, []

    algo_map = {'HS256': hashlib.sha256, 'HS384': hashlib.sha384, 'HS512': hashlib.sha512}
    hash_fn = algo_map[alg]

    signing_input = f'{jwt.parts[0]}.{jwt.parts[1]}'.encode()
    expected_sig  = jwt.signature

    try:
        with open(wordlist_path, encoding='utf-8') as f:
            secrets = [l.strip() for l in f if l.strip()]
    except FileNotFoundError:
        return None, []

    for i, secret in enumerate(secrets):
        if on_progress and i % 100 == 0:
            on_progress(i, len(secrets), secret)
        sig = hmac.new(secret.encode(), signing_input, hash_fn).digest()
        if sig == expected_sig:
            return secret, [Finding(
                name='Weak Secret Found',
                severity='CRITICAL',
                description=f'The {alg} signing secret was cracked from the wordlist.',
                exploit=f'Secret: "{secret}"\n'
                        f'You can now forge any token signed with this secret.',
            )]

    return None, []
