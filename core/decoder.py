import base64
import json
from dataclasses import dataclass, field


@dataclass
class JWT:
    raw:       str
    header:    dict
    payload:   dict
    signature: bytes
    parts:     list[str]   = field(default_factory=list)
    valid_structure: bool  = True
    error:     str         = ''


def _b64decode(s: str) -> bytes:
    # JWT uses base64url without padding
    s += '=' * (-len(s) % 4)
    return base64.urlsafe_b64decode(s)


def decode(token: str) -> JWT:
    token = token.strip()
    parts = token.split('.')

    if len(parts) != 3:
        return JWT(raw=token, header={}, payload={}, signature=b'',
                   valid_structure=False,
                   error=f'Expected 3 parts separated by ".", got {len(parts)}')

    try:
        header  = json.loads(_b64decode(parts[0]))
        payload = json.loads(_b64decode(parts[1]))
        sig     = _b64decode(parts[2]) if parts[2] else b''
    except Exception as e:
        return JWT(raw=token, header={}, payload={}, signature=b'',
                   valid_structure=False, error=str(e))

    return JWT(raw=token, header=header, payload=payload,
               signature=sig, parts=parts)
