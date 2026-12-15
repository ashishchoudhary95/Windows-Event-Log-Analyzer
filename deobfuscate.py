"""Obfuscation-resistant command analysis.

Plain keyword matching is trivially evaded. ``IEX (New-Object Net.WebClient)``
is caught by a substring rule; every one of these is the same command and slips
straight past it:

    I`E`X (New-Object Net.WebClient)                 # backtick escapes
    ('I'+'E'+'X') (New-Object Net.WebClient)         # concatenation
    powershell -enc SQBFAFgAIAAoAE4AZQB3AC0A...      # base64
    ("{1}{0}" -f 'EX','I')                           # format operator
    [char]73+[char]69+[char]88                       # character codes

This module addresses that in two complementary ways, because neither alone is
enough:

1. **Deobfuscate what we can.** :func:`deobfuscate` peels the command apart --
   decoding base64 (repeatedly, since payloads nest), stripping backticks,
   joining concatenated strings, resolving character codes and format
   operators -- and returns every intermediate layer. Detection rules then match
   against *all* layers, so a keyword hidden three transformations deep is still
   found.

2. **Treat obfuscation itself as the signal.** Some encodings cannot be
   statically resolved, and an attacker can always invent a new one. But the act
   of hiding is itself evidence: legitimate administrative scripts do not
   normally contain backtick-shattered keywords, 400-character base64 blobs, or
   twelve-part string concatenations. :func:`obfuscation_signals` scores those
   traits directly, so a command can be flagged as suspicious **even when we
   fail to decode it**.

The second point is the important one. Deobfuscation is an arms race that a
static tool cannot win outright; measuring *how hard something is trying to hide*
degrades gracefully instead of failing silently.

Everything here is read-only string analysis. It decodes attacker input for
inspection; it never executes it.
"""

from __future__ import annotations

import base64
import binascii
import math
import re
from functools import lru_cache
from typing import List, Optional

# Guard rails: obfuscated payloads can be enormous, and this runs per event.
MAX_INPUT = 100_000
MAX_LAYERS = 5
MAX_LAYER_LEN = 50_000
MIN_B64_LEN = 16


# ---------------------------------------------------------------------------
# Layer 1: base64
# ---------------------------------------------------------------------------

# -enc / -e / -EncodedCommand <blob>, plus bare FromBase64String('...')
_ENC_FLAG_RE = re.compile(
    r"(?:-|/|\u2013)(?:e|ec|en|enc|enco|encod|encode|encoded|encodedcommand)\s+"
    r"['\"]?([A-Za-z0-9+/=]{%d,})['\"]?" % MIN_B64_LEN,
    re.IGNORECASE,
)
_FROMB64_RE = re.compile(
    r"frombase64string\s*\(\s*['\"]([A-Za-z0-9+/=\s]{%d,})['\"]" % MIN_B64_LEN,
    re.IGNORECASE,
)
# Any long standalone base64-looking run (catches blobs with no flag at all).
_BARE_B64_RE = re.compile(r"[A-Za-z0-9+/]{40,}={0,2}")


def _try_b64(blob: str) -> Optional[str]:
    """Decode a base64 blob as UTF-16LE (PowerShell's format) or UTF-8."""
    cleaned = re.sub(r"\s+", "", blob)
    if len(cleaned) < MIN_B64_LEN:
        return None
    # base64 needs a length multiple of 4; tolerate missing padding.
    cleaned += "=" * (-len(cleaned) % 4)
    try:
        raw = base64.b64decode(cleaned, validate=True)
    except (binascii.Error, ValueError):
        return None
    if not raw:
        return None

    # PowerShell -EncodedCommand is UTF-16LE: ASCII text shows NUL every 2nd byte.
    for encoding in ("utf-16-le", "utf-8"):
        try:
            text = raw.decode(encoding)
        except (UnicodeDecodeError, LookupError):
            continue
        # Require mostly-printable output, else we "decoded" random bytes.
        if not text:
            continue
        printable = sum(1 for ch in text if ch.isprintable() or ch in "\r\n\t")
        if printable / len(text) > 0.85:
            return text[:MAX_LAYER_LEN]
    return None


def decode_base64_payloads(text: str) -> List[str]:
    """Every base64 payload in ``text`` that decodes to plausible text."""
    found: List[str] = []
    seen: set = set()

    for pattern in (_ENC_FLAG_RE, _FROMB64_RE):
        for match in pattern.finditer(text):
            decoded = _try_b64(match.group(1))
            if decoded and decoded not in seen:
                seen.add(decoded)
                found.append(decoded)

    if not found:  # no flagged blob: try bare runs, but only long ones
        for match in _BARE_B64_RE.finditer(text):
            blob = match.group(0)
            if len(blob) < 40:
                continue
            decoded = _try_b64(blob)
            if decoded and decoded not in seen:
                seen.add(decoded)
                found.append(decoded)
    return found


# ---------------------------------------------------------------------------
# Layer 2: string-level normalization
# ---------------------------------------------------------------------------

_BACKTICK_RE = re.compile(r"`")
# 'I'+'E'+'X'  or  "Inv"+"oke"
_CONCAT_RE = re.compile(r"""(['"])([^'"]*)\1\s*\+\s*(['"])([^'"]*)\3""")
# [char]73  /  [char]0x49
_CHARCODE_RE = re.compile(r"\[char\]\s*(0x[0-9a-f]+|\d{1,3})", re.IGNORECASE)
# ("{1}{0}" -f 'EX','I')
_FORMAT_RE = re.compile(
    r"""["']((?:\{\d+\})+)["']\s*-f\s*((?:\s*["'][^"']*["']\s*,?)+)""",
    re.IGNORECASE,
)
_ENV_RE = re.compile(r"\$\{?env:([a-z_]+)\}?", re.IGNORECASE)


def _join_concats(text: str) -> str:
    """Collapse ``'a'+'b'`` into ``'ab'`` repeatedly."""
    prev = None
    out = text
    for _ in range(20):                       # bounded: concat chains can be long
        if out == prev:
            break
        prev = out
        out = _CONCAT_RE.sub(lambda m: f"{m.group(1)}{m.group(2)}{m.group(4)}{m.group(1)}", out)
    return out


def _resolve_charcodes(text: str) -> str:
    def repl(m):
        raw = m.group(1)
        try:
            code = int(raw, 16) if raw.lower().startswith("0x") else int(raw)
            return chr(code) if 32 <= code < 127 else m.group(0)
        except (ValueError, OverflowError):
            return m.group(0)
    return _CHARCODE_RE.sub(repl, text)


def _resolve_format_operator(text: str) -> str:
    """Resolve ``"{1}{0}" -f 'EX','I'`` into ``IEX``."""
    def repl(m):
        template, arglist = m.group(1), m.group(2)
        args = re.findall(r"""["']([^"']*)["']""", arglist)
        try:
            indices = [int(i) for i in re.findall(r"\{(\d+)\}", template)]
            if any(i >= len(args) for i in indices):
                return m.group(0)
            return "".join(args[i] for i in indices)
        except (ValueError, IndexError):
            return m.group(0)
    return _FORMAT_RE.sub(repl, text)


def normalize(text: str) -> str:
    """Strip the common syntactic hiding tricks from a command string."""
    out = _BACKTICK_RE.sub("", text)          # I`E`X -> IEX
    out = _resolve_charcodes(out)
    out = _resolve_format_operator(out)
    out = _join_concats(out)
    out = _ENV_RE.sub(lambda m: m.group(1), out)
    out = re.sub(r"\s+", " ", out)            # collapse padding whitespace
    return out


def strip_quotes(text: str) -> str:
    """Remove quote characters entirely.

    Last-resort view: ``'I'+'E'+'X'`` becomes ``I+E+X`` and then ``IEX`` once
    the separators go, catching concatenation forms the structured pass missed.
    """
    return re.sub(r"[\s'\"+]", "", text)


def reverse_text(text: str) -> str:
    """Reversed string: attackers use ``[-1..-100] -join ''`` to hide keywords."""
    return text[::-1]


# ---------------------------------------------------------------------------
# Obfuscation scoring -- the signal that survives when decoding fails
# ---------------------------------------------------------------------------

def shannon_entropy(text: str) -> float:
    """Bits per character. Encoded/compressed blobs run high (~4.5-6);
    ordinary English and normal scripts sit lower (~3-4.5)."""
    if not text:
        return 0.0
    counts: dict = {}
    for ch in text:
        counts[ch] = counts.get(ch, 0) + 1
    n = len(text)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


def obfuscation_signals(text: str) -> List[str]:
    """Human-readable reasons this command looks deliberately obscured.

    Each entry is evidence an analyst can evaluate -- not a black-box score.
    """
    signals: List[str] = []
    if not text:
        return signals

    length = len(text)
    low = text.lower()

    backticks = text.count("`")
    if backticks >= 3:
        signals.append(f"{backticks} backtick escape characters (keyword splitting)")

    concats = len(_CONCAT_RE.findall(text))
    if concats >= 2:
        signals.append(f"{concats} adjacent string concatenations")

    charcodes = len(_CHARCODE_RE.findall(text))
    if charcodes >= 3:
        signals.append(f"{charcodes} [char] code conversions")

    if _FORMAT_RE.search(text):
        signals.append("format operator (-f) string reassembly")

    if re.search(r"-join\s*['\"]{2}|\[-1\.\.-\d+\]", text, re.IGNORECASE):
        signals.append("string reversal / -join reassembly")

    replaces = len(re.findall(r"-replace", low))
    if replaces >= 2:
        signals.append(f"{replaces} chained -replace operations")

    for match in _BARE_B64_RE.finditer(text):
        if len(match.group(0)) >= 100:
            signals.append(f"{len(match.group(0))}-character base64 blob")
            break

    if re.search(r"gzipstream|deflatestream|memorystream", low):
        signals.append("in-memory decompression (gzip/deflate)")

    if re.search(r"frombase64string", low) and re.search(r"iex|invoke-expression", low):
        signals.append("base64 decode piped directly to execution")

    # Entropy only counts on substantial strings; short commands are noisy.
    if length >= 120:
        entropy = shannon_entropy(text)
        if entropy > 5.0:
            signals.append(f"high character entropy ({entropy:.1f} bits/char)")

    # Very heavy punctuation is typical of token-mangled payloads.
    if length >= 80:
        symbols = sum(1 for ch in text if ch in "+{}[]()'\"`^$|")
        if symbols / length > 0.25:
            signals.append(f"{symbols * 100 // length}% special characters")

    return signals


# ---------------------------------------------------------------------------
# Public entry point
# ---------------------------------------------------------------------------

class Deobfuscated:
    """Result of analyzing one command string.

    ``layers`` holds every textual view produced -- the original, each decoded
    base64 payload (recursively), and normalized/quote-stripped/reversed forms.
    Detection rules scan all of them, so a keyword buried under several
    transformations is still matched.
    """

    __slots__ = ("original", "layers", "decoded_payloads", "signals", "depth")

    def __init__(self, original: str, layers: List[str], decoded_payloads: List[str],
                 signals: List[str], depth: int):
        self.original = original
        self.layers = layers
        self.decoded_payloads = decoded_payloads
        self.signals = signals
        self.depth = depth

    @property
    def was_obfuscated(self) -> bool:
        return bool(self.decoded_payloads) or bool(self.signals)

    @property
    def revealed(self) -> str:
        """Best single 'what this really says' string, for evidence output."""
        return self.decoded_payloads[0] if self.decoded_payloads else self.original


@lru_cache(maxsize=4096)
def _deobfuscate_cached(text: str) -> Deobfuscated:
    return _deobfuscate_uncached(text)


def deobfuscate(text: str) -> Deobfuscated:
    """Peel a command apart and report every view of it, plus hiding signals.

    Results are cached: several rules inspect the same command during one run
    (the PowerShell rule, the process rule, the obfuscation rule, and the
    PowerShell-then-log-clear correlation), and decoding it once per rule made
    large logs needlessly slow. The returned object is treated as immutable by
    all callers, so sharing it is safe.
    """
    if not text:
        return _deobfuscate_uncached(text or "")
    try:
        return _deobfuscate_cached(text)
    except TypeError:            # unhashable input: fall back to direct work
        return _deobfuscate_uncached(text)


def _deobfuscate_uncached(text: str) -> Deobfuscated:
    original = (text or "")[:MAX_INPUT]
    if not original.strip():
        return Deobfuscated(original, [original], [], [], 0)

    layers: List[str] = [original]
    decoded_payloads: List[str] = []
    seen: set = {original}

    # Iteratively decode base64; real payloads nest (encoded -> decode -> encoded).
    frontier = [original]
    depth = 0
    while frontier and depth < MAX_LAYERS:
        next_frontier: List[str] = []
        for chunk in frontier:
            for decoded in decode_base64_payloads(chunk):
                if decoded not in seen:
                    seen.add(decoded)
                    decoded_payloads.append(decoded)
                    layers.append(decoded)
                    next_frontier.append(decoded)
        if not next_frontier:
            break
        frontier = next_frontier
        depth += 1

    # Syntactic normalization of every textual layer gathered so far.
    # Transforms are CHAINED as well as applied singly: resolving [char] codes
    # yields `I+E+X`, which only becomes `IEX` after separators are stripped, so
    # normalize -> strip_quotes must run as a pair.
    def _norm_then_strip(t: str) -> str:
        return strip_quotes(normalize(t))

    def _norm_then_reverse(t: str) -> str:
        return reverse_text(normalize(t))

    transforms = (normalize, strip_quotes, reverse_text, _norm_then_strip, _norm_then_reverse)
    for view in list(layers):
        for transform in transforms:
            try:
                produced = transform(view)
            except (re.error, ValueError):
                continue
            if produced and produced not in seen and len(produced) <= MAX_LAYER_LEN:
                seen.add(produced)
                layers.append(produced)

    signals = obfuscation_signals(original)
    return Deobfuscated(original, layers, decoded_payloads, signals, depth)
