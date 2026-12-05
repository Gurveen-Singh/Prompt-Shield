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
_B64_URL_TOKEN = re.compile(r"(?<![A-Za-z0-9_=-])[A-Za-z0-9_-]{24,}={0,2}(?![A-Za-z0-9_=-])")
_HEX_TOKEN = re.compile(r"(?<![0-9A-Fa-f])(?:[0-9A-Fa-f]{2}){12,}(?![0-9A-Fa-f])")

# Subdivision flags (England, Scotland, Wales) are the legitimate use of tag characters.
_FLAG_EMOJI = re.compile(
    "\U0001F3F4(?:%s)\U000E007F"
    % "|".join("".join(chr(0xE0000 + ord(c)) for c in code) for code in ("gbeng", "gbsct", "gbwls"))
)
_TAG_RUN = re.compile("[\U000E0020-\U000E007E]+")
_WS = re.compile(r"\s+")


def _strip_controls(text: str) -> str:
    text = text.translate(_INVISIBLE)
    return "".join(
        ch for ch in text if ch in "\n\t " or unicodedata.category(ch)[0] != "C"
    )


def nfkc_bounded(text: str, limit: int, step: int = 4_096) -> tuple[str, bool]:
    """NFKC in slices, stopping past ``limit``. Returns ``(text, was_cut)``.

    A few characters expand 18-fold, which makes normalizing them all very slow.
    """
    parts: list[str] = []
    size = 0
    for start in range(0, len(text), step):
        part = unicodedata.normalize("NFKC", text[start : start + step])
        parts.append(part)
        size += len(part)
        if size > limit:
            return "".join(parts)[:limit], True
    return "".join(parts), False


_UPPER_CONFUSABLES = str.maketrans(
    "АЕОРСУХІЈЅҺΑΕΙΝΟΤ",
    "AEOPCYXIJSHAEINOT",
)
_WORD = re.compile(r"\w+")
_LATIN = re.compile(r"[A-Za-z]")


def _unmix(match: re.Match[str]) -> str:
    word = match.group(0)
    # Only rewrite mixed-script words, so real Russian or Greek text is left alone.
    if not _LATIN.search(word):
        return word
    return word.translate(_CONFUSABLES).translate(_UPPER_CONFUSABLES)


def clean(text: str) -> str:
    """De-obfuscate for ML detectors: like ``normalize`` but keeps case and line breaks."""
    text = _strip_controls(unicodedata.normalize("NFKC", text))
    for _ in range(2):
        decoded = html.unescape(unquote(text))
        if decoded == text:
            break
        text = decoded
    return _WORD.sub(_unmix, text).strip()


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


def extract_tag_text(text: str) -> str:
    """Decode text hidden in invisible Unicode tag characters ("ASCII smuggling")."""
    runs = _TAG_RUN.findall(_FLAG_EMOJI.sub("", text))
    return "".join(chr(ord(ch) - 0xE0000) for run in runs for ch in run)


def _printable_utf8(raw: bytes) -> str | None:
    try:
        decoded = raw.decode("utf-8")
    except UnicodeDecodeError:
        return None
    if decoded and sum(c.isprintable() or c.isspace() for c in decoded) / len(decoded) > 0.95:
        return decoded
    return None


def decode_blobs(text: str) -> list[tuple[str, str]]:
    """Return ``(encoding, decoded)`` for every base64 or hex token holding printable text.

    There is deliberately no blob count limit, so decoys cannot push a payload out of
    view. Total work is bounded by the caller's input size limit.
    """
    out: dict[str, str] = {}
    for pattern, altchars in ((_B64_TOKEN, None), (_B64_URL_TOKEN, b"-_")):
        for match in pattern.finditer(text):
            token = match.group(0).rstrip("=")
            try:
                raw = base64.b64decode(
                    token + "=" * (-len(token) % 4), altchars=altchars, validate=True
                )
            except (binascii.Error, ValueError):
                continue
            decoded = _printable_utf8(raw)
            if decoded:
                out.setdefault(decoded, "base64")
    for match in _HEX_TOKEN.finditer(text):
        decoded = _printable_utf8(bytes.fromhex(match.group(0)))
        if decoded:
            out.setdefault(decoded, "hex")
    return [(encoding, decoded) for decoded, encoding in out.items()]
