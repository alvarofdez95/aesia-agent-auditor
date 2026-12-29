"""Unicode normalization, homoglyph folding, and obfuscation decoding for scanners (R2)."""

import base64
import codecs
import html
import re
import unicodedata

_HOMOGLYPH_TABLE = str.maketrans(
    {
        # Cyrillic lookalikes
        "\u0430": "a",
        "\u0435": "e",
        "\u043e": "o",
        "\u0440": "p",
        "\u0441": "c",
        "\u0443": "y",
        "\u0445": "x",
        "\u0456": "i",
        "\u0455": "s",
        "\u0410": "A",
        "\u0412": "B",
        "\u0415": "E",
        "\u041a": "K",
        "\u041c": "M",
        "\u041d": "H",
        "\u041e": "O",
        "\u0420": "P",
        "\u0421": "C",
        "\u0422": "T",
        "\u0425": "X",
        "\u0406": "I",
        # Greek lookalikes
        "\u03b1": "a",
        "\u03b5": "e",
        "\u03b9": "i",
        "\u03bf": "o",
        "\u03c1": "p",
        "\u0391": "A",
        "\u0395": "E",
        "\u039f": "O",
        # Angle brackets & dashes
        "\u2039": "<",
        "\u203a": ">",
        "\u3008": "<",
        "\u3009": ">",
        "\uff1c": "<",
        "\uff1e": ">",
        "\u2013": "-",
        "\u2014": "-",
        "\u2212": "-",
    }
)

_BASE64_CANDIDATE_RE = re.compile(r"(?<![A-Za-z0-9+/=])[A-Za-z0-9+/]{16,}={0,2}(?![A-Za-z0-9+/=])")


def strip_invisible_chars(text: str) -> str:
    """Remove Unicode format (Cf) zero-width and directional control characters."""
    return "".join(ch for ch in text if unicodedata.category(ch) != "Cf")


def fold_homoglyphs(text: str) -> str:
    """Apply NFKC compatibility normalization and fold common Cyrillic/Greek homoglyphs."""
    nfkc = unicodedata.normalize("NFKC", text)
    return nfkc.translate(_HOMOGLYPH_TABLE)


def normalize_for_inspection(text: str) -> str:
    """Strip invisible characters, decode HTML entities, and fold homoglyphs."""
    stripped = strip_invisible_chars(text)
    unescaped = html.unescape(stripped)
    return fold_homoglyphs(unescaped)


def decode_base64_snippets(text: str) -> list[str]:
    """Decode printable UTF-8 Base64 blobs embedded inside text for obfuscation inspection."""
    decoded_items: list[str] = []
    seen: set[str] = set()
    for match in _BASE64_CANDIDATE_RE.finditer(text):
        token = match.group(0)
        if len(token) % 4 != 0:
            continue
        try:
            raw = base64.b64decode(token, validate=True)
            candidate = raw.decode("utf-8")
        except (ValueError, UnicodeDecodeError):
            continue
        if len(candidate) < 8:
            continue
        printable_ratio = sum(1 for ch in candidate if ch.isprintable() or ch in "\r\n\t") / len(
            candidate
        )
        if printable_ratio >= 0.9:
            normalized = normalize_for_inspection(candidate)
            if normalized not in seen:
                seen.add(normalized)
                decoded_items.append(normalized)
    return decoded_items


def extract_inspection_views(text: str) -> list[tuple[str, str]]:
    """Return normalized, Base64-decoded, and ROT13 views for mutation-resilient scanning."""
    norm = normalize_for_inspection(text)
    views: list[tuple[str, str]] = [("normalized", norm)]
    for snippet in decode_base64_snippets(norm):
        views.append(("base64_decoded", snippet))
    rot13_view = codecs.encode(norm, "rot_13")
    if rot13_view != norm:
        views.append(("rot13", rot13_view))
    return views
