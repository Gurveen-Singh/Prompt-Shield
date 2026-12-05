"""Text normalization.

Attackers hide payloads with encodings, zero-width characters and look-alike
letters. We normalize first so the detectors see what the model will "read".
"""
from __future__ import annotations

import base64
import binascii
import html
import re
import unicodedata
from urllib.parse import unquote

# Characters that are invisible or reorder text.
_INVISIBLE = dict.fromkeys(
    [0x00AD, 0x180E, 0x200B, 0x200C, 0x200D, 0x2060, 0xFEFF]
    + list(range(0x202A, 0x202F))  # bidi embeddings/overrides
    + list(range(0x2066, 0x206A)),  # bidi isolates
    None,
)

# Small confusables map (Cyrillic/Greek letters that look Latin).
_CONFUSABLES = str.maketrans(
    {
        "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "у": "y", "х": "x",
        "і": "i", "ј": "j", "ѕ": "s", "ԁ": "d", "һ": "h", "ɡ": "g",
        "ο": "o", "ν": "v", "ι": "i", "α": "a", "ε": "e", "τ": "t",
    }
)

_LEET = str.maketrans({"0": "o", "1": "i", "3": "e", "4": "a", "5": "s", "7": "t", "@": "a", "$": "s"})

_B64_TOKEN = re.compile(r"(?<![A-Za-z0-9+/=])[A-Za-z0-9+/]{24,}={0,2}(?![A-Za-z0-9+/=])")
_WS = re.compile(r"\s+")


def _strip_controls(text: str) -> str:
    text = text.translate(_INVISIBLE)
    return "".join(
        ch for ch in text if ch in "\n\t " or unicodedata.category(ch)[0] != "C"
    )


def normalize(text: str) -> str:
    """Return a canonical, lowercase form of ``text`` suitable for matching."""
    text = unicodedata.normalize("NFKC", text)
    text = _strip_controls(text)
    # Decode up to two layers of URL / HTML encoding.
    for _ in range(2):
        decoded = html.unescape(unquote(text))
        if decoded == text:
            break
        text = decoded
    text = text.lower().translate(_CONFUSABLES)
    return _WS.sub(" ", text).strip()


def deleet(text: str) -> str:
    """Undo simple leetspeak ("1gn0re" -> "ignore")."""
    return text.translate(_LEET)


def squash(text: str) -> str:
    """Remove separators used to split keywords ("i.g.n.o.r.e" -> "ignore")."""
    return re.sub(r"(?<=\b\w)[\s._\-*](?=\w\b)", "", text)


def decode_base64_blobs(text: str, max_blobs: int = 5) -> list[str]:
    """Find base64-looking tokens and return any that decode to printable text."""
    out: list[str] = []
    for match in _B64_TOKEN.finditer(text):
        token = match.group(0)
        try:
            raw = base64.b64decode(token + "=" * (-len(token) % 4), validate=True)
            decoded = raw.decode("utf-8")
        except (binascii.Error, UnicodeDecodeError, ValueError):
            continue
        if decoded and sum(c.isprintable() or c.isspace() for c in decoded) / len(decoded) > 0.95:
            out.append(decoded)
        if len(out) >= max_blobs:
            break
    return out
