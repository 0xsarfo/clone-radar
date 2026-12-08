"""Decode Certificate Transparency log entries.

Two wire formats reach us:

* RFC 6962 logs return a MerkleTreeLeaf per entry from get-entries (base64 JSON).
* Static CT ("tiled", C2SP static-ct-api) logs serve data tiles: up to 256
  concatenated TileLeaf structures in one binary blob.

Both carry the same TimestampedEntry inside. For a final certificate it holds the
whole DER certificate; for a precertificate it holds the TBSCertificate (the poison
extension already removed). We parse either with ct.der.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass
from typing import Iterator

X509_ENTRY = 0
PRECERT_ENTRY = 1


class LeafError(ValueError):
    pass


@dataclass(slots=True)
class RawEntry:
    index: int  # position in the log
    timestamp_ms: int  # when the log saw it (ms since epoch)
    entry_type: int
    der: bytes  # full certificate (x509) or TBSCertificate (precert)

    @property
    def is_precert(self) -> bool:
        return self.entry_type == PRECERT_ENTRY


def _u24(b: bytes, off: int) -> int:
    return (b[off] << 16) | (b[off + 1] << 8) | b[off + 2]


def _timestamped_entry(b: bytes, off: int) -> tuple[int, int, bytes, int]:
    """Parse a TimestampedEntry starting at off. Returns (timestamp, type, der, new_offset).

    The trailing CtExtensions are skipped; callers that need them read them separately.
    """
    if off + 10 > len(b):
        raise LeafError("truncated TimestampedEntry")
    ts, et = struct.unpack_from(">QH", b, off)
    off += 10
    if et == X509_ENTRY:
        n = _u24(b, off)
        off += 3
        der = b[off : off + n]
        off += n
    elif et == PRECERT_ENTRY:
        off += 32  # issuer_key_hash
        n = _u24(b, off)
        off += 3
        der = b[off : off + n]
        off += n
    else:
        raise LeafError(f"unknown entry type {et}")
    if len(der) != n:
        raise LeafError("truncated certificate")
    return ts, et, der, off


def parse_merkle_tree_leaf(leaf_input: bytes, index: int) -> RawEntry:
    """RFC 6962 MerkleTreeLeaf: version(1) leaf_type(1) TimestampedEntry."""
    if len(leaf_input) < 2 or leaf_input[0] != 0 or leaf_input[1] != 0:
        raise LeafError("unsupported MerkleTreeLeaf version/type")
    ts, et, der, _ = _timestamped_entry(leaf_input, 2)
    return RawEntry(index=index, timestamp_ms=ts, entry_type=et, der=bytes(der))


def iter_tile_leaves(tile: bytes, first_index: int) -> Iterator[RawEntry]:
    """Iterate a static-ct-api data tile.

    TileLeaf {
        TimestampedEntry timestamped_entry;   // extensions hold the leaf_index
        select (entry_type) { x509_entry: Empty; precert_entry: ASN.1Cert pre_certificate; };
        Fingerprint certificate_chain<0..2^16-1>;
    }
    The leaf_index extension (type 0, 5 bytes) is checked against our own count so a
    misaligned or wrong tile is caught instead of silently mislabelled.
    """
    off = 0
    idx = first_index
    n = len(tile)
    while off < n:
        ts, et, der, off = _timestamped_entry(tile, off)
        ext_len = struct.unpack_from(">H", tile, off)[0]
        ext = tile[off + 2 : off + 2 + ext_len]
        off += 2 + ext_len
        _check_leaf_index(ext, idx)
        if et == PRECERT_ENTRY:
            pre_len = _u24(tile, off)
            off += 3 + pre_len
        chain_len = struct.unpack_from(">H", tile, off)[0]
        off += 2 + chain_len
        if off > n:
            raise LeafError("tile entry runs past end")
        yield RawEntry(index=idx, timestamp_ms=ts, entry_type=et, der=bytes(der))
        idx += 1


def _check_leaf_index(ext: bytes, expected: int) -> None:
    pos = 0
    while pos + 3 <= len(ext):
        etype = ext[pos]
        elen = struct.unpack_from(">H", ext, pos + 1)[0]
        data = ext[pos + 3 : pos + 3 + elen]
        if etype == 0 and elen == 5:
            got = int.from_bytes(data, "big")
            if got != expected:
                raise LeafError(f"leaf_index mismatch: tile says {got}, expected {expected}")
            return
        pos += 3 + elen
