"""Reduce a hostname label to a "skeleton" so lookalikes collapse onto the brand they imitate.

Three layers, applied in order:

1. Unicode homoglyphs: Cyrillic, Greek, Armenian, fullwidth and other letters that
   render like Latin ones (a curated subset of Unicode TR39 confusables, limited to
   characters that are valid in IDN hostnames and actually seen in phishing).
2. Diacritics: NFKD and drop combining marks (ecobank -> ecobank from ècobank).
3. ASCII tricks, as a second, separate variant: digit/letter swaps (0->o, 1->l, 3->e,
   5->s) and multi-letter shapes (rn->m, vv->w, cl->d).

Layer 3 is kept apart because it also produces false positives on honest names
(e.g. "l0l" or "corn"), so the engine scores it lower than a true homoglyph.
"""

from __future__ import annotations

import unicodedata

# Single code point -> Latin lookalike. Sources: Unicode confusables.txt (TR39) and the
# IDN homograph cases documented by browser vendors.
_HOMOGLYPHS: dict[str, str] = {
    # Cyrillic
    "а": "a", "в": "b", "с": "c", "ԁ": "d", "е": "e", "ё": "e", "һ": "h", "і": "i", "ї": "i",
    "ј": "j", "к": "k", "ӏ": "l", "м": "m", "н": "h", "о": "o", "р": "p", "ԛ": "q", "г": "r",
    "ѕ": "s", "т": "t", "ц": "u", "ѵ": "v", "ԝ": "w", "х": "x", "у": "y", "ү": "y", "ʐ": "z",
    "ь": "b", "п": "n", "ꙇ": "i", "ԍ": "g", "ɡ": "g", "ԃ": "d", "ɩ": "i",
    # Greek
    "α": "a", "β": "b", "ϲ": "c", "ε": "e", "η": "n", "ι": "i", "κ": "k", "ν": "v", "ο": "o",
    "ρ": "p", "τ": "t", "υ": "u", "χ": "x", "γ": "y", "ω": "w", "μ": "u", "ϳ": "j", "ζ": "z",
    # Armenian
    "օ": "o", "ս": "u", "ո": "n", "հ": "h", "ց": "g", "զ": "q", "ա": "w", "յ": "j", "ի": "h",
    # Latin extensions that NFKD does not fold
    "ı": "i", "ȷ": "j", "ł": "l", "ø": "o", "đ": "d", "ħ": "h", "ŧ": "t", "ƅ": "b", "ɑ": "a",
    "ɢ": "g", "ʜ": "h", "ɪ": "i", "ʟ": "l", "ɴ": "n", "ʀ": "r", "ʏ": "y", "ᴄ": "c", "ᴏ": "o",
    "ᴜ": "u", "ᴠ": "v", "ᴡ": "w", "ᴢ": "z", "ß": "ss", "æ": "ae", "œ": "oe", "þ": "p",
    # Other scripts seen in homograph attacks
    "Ꮒ": "h", "Ꭵ": "i", "Ꮃ": "w", "ꮃ": "w", "ⅼ": "l", "ⅰ": "i", "ℓ": "l",
}

_LEET_COMMON = {"0": "o", "3": "e", "4": "a", "5": "s", "7": "t", "8": "b", "9": "g"}
# "1" reads as either l or i, so it produces two variants.
_LEET_L = str.maketrans({**_LEET_COMMON, "1": "l"})
_LEET_I = str.maketrans({**_LEET_COMMON, "1": "i"})
_LEET_MULTI = (("rn", "m"), ("vv", "w"), ("cl", "d"), ("nn", "m"))


def unicode_skeleton(label: str) -> str:
    """Layers 1 and 2: map homoglyphs to Latin and strip accents. Pure ASCII input is returned lowercased."""
    label = label.lower()
    if label.isascii():
        return label
    out = []
    for ch in label:
        mapped = _HOMOGLYPHS.get(ch)
        if mapped is not None:
            out.append(mapped)
            continue
        decomposed = unicodedata.normalize("NFKD", ch)
        base = "".join(c for c in decomposed if not unicodedata.combining(c))
        out.append(base.lower() if base.isascii() else ch)
    return "".join(out)


def ascii_trick_variants(label: str) -> set[str]:
    """Layer 3: undo digit-for-letter and multi-letter shape tricks. Never includes the input itself."""
    out: set[str] = set()
    has_digit = any(c.isdigit() for c in label)
    bases = {label.translate(_LEET_L), label.translate(_LEET_I)} if has_digit else {label}
    for base in bases:
        out.add(base)
        multi = base
        for src, dst in _LEET_MULTI:
            multi = multi.replace(src, dst)
        out.add(multi)
    out.discard(label)
    return out


def decode_idn_label(label: str) -> tuple[str, bool]:
    """Decode an xn-- label to Unicode. Returns (label, was_punycode)."""
    if label.startswith("xn--"):
        try:
            return label[4:].encode("ascii").decode("punycode"), True
        except (UnicodeError, ValueError):
            return label, True
    return label, False


def homoglyph_positions(unicode_label: str) -> list[int]:
    """Indexes of characters that are not plain ASCII letters/digits/hyphen (what the UI highlights)."""
    return [i for i, ch in enumerate(unicode_label) if not (ch.isascii() and (ch.isalnum() or ch == "-"))]
