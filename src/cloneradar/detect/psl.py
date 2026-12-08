"""Public Suffix List matching, so we know which part of a hostname a person registered.

`login.mtn-momo.com.gh.secure-gh.xyz` -> registrable domain `secure-gh.xyz`.
Both the ICANN and PRIVATE sections are used: on `mtn-promo.pages.dev` the attacker
controls `mtn-promo`, so `mtn-promo.pages.dev` is the registrable unit.

The list is vendored (data/public_suffix_list.dat, MPL-2.0, publicsuffix.org) so the
tool works offline and gives stable results. Refresh it with `cloneradar update-psl`.
"""

from __future__ import annotations

from dataclasses import dataclass
from functools import lru_cache
from importlib import resources
from pathlib import Path


def _to_ascii(label: str) -> str:
    try:
        return label.encode("idna").decode("ascii")
    except UnicodeError:
        return label


@dataclass(frozen=True, slots=True)
class Split:
    subdomain: str  # may be ""
    registrable: str  # e.g. "secure-gh.xyz"; "" when the name is itself a public suffix
    suffix: str  # e.g. "xyz", "com.gh"

    @property
    def label(self) -> str:
        """The label the registrant chose: 'secure-gh' in 'secure-gh.xyz'."""
        return self.registrable.split(".", 1)[0] if self.registrable else ""


class PublicSuffixList:
    def __init__(self, text: str):
        self.rules: set[str] = set()
        self.wildcards: set[str] = set()  # "ck" for "*.ck"
        self.exceptions: set[str] = set()  # "www.ck" for "!www.ck"
        for line in text.splitlines():
            line = line.strip()
            if not line or line.startswith("//"):
                continue
            rule = line.split()[0]
            if rule.startswith("!"):
                self.exceptions.add(".".join(_to_ascii(p) for p in rule[1:].split(".")))
            elif rule.startswith("*."):
                self.wildcards.add(".".join(_to_ascii(p) for p in rule[2:].split(".")))
            else:
                self.rules.add(".".join(_to_ascii(p) for p in rule.split(".")))

    @classmethod
    def load(cls, path: str | Path | None = None) -> "PublicSuffixList":
        if path:
            return cls(Path(path).read_text(encoding="utf-8"))
        text = resources.files("cloneradar.detect").joinpath("data/public_suffix_list.dat").read_text(encoding="utf-8")
        return cls(text)

    def suffix_len(self, labels: list[str]) -> int:
        """Number of trailing labels that form the public suffix (at least 1: unknown TLDs count as suffixes)."""
        n = len(labels)
        best = 1
        for i in range(n):
            cand = ".".join(labels[i:])
            k = n - i
            if cand in self.exceptions:
                return k - 1
            if cand in self.rules and k > best:
                best = k
            if i + 1 < n and ".".join(labels[i + 1 :]) in self.wildcards and k > best:
                best = k
        return best

    def split(self, hostname: str) -> Split:
        host = hostname.strip(".").lower()
        labels = host.split(".")
        k = self.suffix_len(labels)
        if k >= len(labels):
            return Split("", "", host)
        suffix = ".".join(labels[-k:])
        registrable = ".".join(labels[-k - 1 :])
        sub = ".".join(labels[: -k - 1])
        return Split(sub, registrable, suffix)


@lru_cache(maxsize=1)
def default_psl() -> PublicSuffixList:
    return PublicSuffixList.load()
