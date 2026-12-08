"""A small, fast DER reader for the parts of an X.509 certificate Clone Radar needs.

Full ASN.1 libraries are correct but slow when you feed them a few thousand
certificates a second. We only need a handful of fields (serial, issuer, validity,
subject CN, SAN dNSNames), so this walks the TLV structure directly and skips
everything else without decoding it.

Malformed input raises DERError; callers treat that entry as unparseable and move on.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone

__all__ = ["DERError", "CertInfo", "parse_certificate", "parse_tbs"]


class DERError(ValueError):
    pass


# Tags
SEQUENCE = 0x30
SET = 0x31
INTEGER = 0x02
OID = 0x06
OCTET_STRING = 0x04
BOOLEAN = 0x01
UTC_TIME = 0x17
GENERALIZED_TIME = 0x18
CTX_0_CONSTRUCTED = 0xA0  # [0] EXPLICIT version
CTX_1 = 0x81  # [1] IMPLICIT issuerUniqueID
CTX_2 = 0x82  # [2] IMPLICIT subjectUniqueID
CTX_3_CONSTRUCTED = 0xA3  # [3] EXPLICIT extensions
SAN_DNS_NAME = 0x82  # GeneralName dNSName [2] IMPLICIT IA5String

OID_SAN = bytes.fromhex("551d11")  # 2.5.29.17
OID_CN = bytes.fromhex("550403")  # 2.5.4.3
OID_O = bytes.fromhex("55040a")  # 2.5.4.10
# CT poison extension 1.3.6.1.4.1.11129.2.4.3 marks a precertificate
OID_CT_POISON = bytes.fromhex("2b06010401d679020403")


def _read_tlv(buf: bytes, pos: int, end: int) -> tuple[int, int, int]:
    """Read one TLV at pos. Returns (tag, value_start, value_end)."""
    if pos + 2 > end:
        raise DERError("truncated TLV header")
    tag = buf[pos]
    if tag & 0x1F == 0x1F:
        raise DERError("high-tag-number form not supported")
    length = buf[pos + 1]
    pos += 2
    if length & 0x80:
        n = length & 0x7F
        if n == 0 or n > 4:
            raise DERError("bad length encoding")
        if pos + n > end:
            raise DERError("truncated length")
        length = int.from_bytes(buf[pos : pos + n], "big")
        pos += n
    vend = pos + length
    if vend > end:
        raise DERError("value runs past end")
    return tag, pos, vend


def _children(buf: bytes, start: int, end: int):
    pos = start
    while pos < end:
        tag, vs, ve = _read_tlv(buf, pos, end)
        yield tag, vs, ve
        pos = ve


_STRING_TAGS = {0x0C: "utf-8", 0x13: "ascii", 0x16: "ascii", 0x14: "latin-1", 0x1E: "utf-16-be", 0x1C: "utf-32-be"}


def _decode_string(tag: int, raw: bytes) -> str:
    enc = _STRING_TAGS.get(tag, "latin-1")
    return raw.decode(enc, errors="replace")


def _parse_name(buf: bytes, start: int, end: int) -> dict[str, str]:
    """Name ::= SEQUENCE OF RDN; RDN ::= SET OF AttributeTypeAndValue. Keep CN and O."""
    out: dict[str, str] = {}
    for tag, rs, re_ in _children(buf, start, end):
        if tag != SET:
            continue
        for tag2, as_, ae in _children(buf, rs, re_):
            if tag2 != SEQUENCE:
                continue
            it = _children(buf, as_, ae)
            otag, os_, oe = next(it)
            if otag != OID:
                continue
            oid = buf[os_:oe]
            key = "CN" if oid == OID_CN else "O" if oid == OID_O else None
            if key is None or key in out:
                continue
            vtag, vs, ve = next(it)
            out[key] = _decode_string(vtag, buf[vs:ve])
    return out


def _parse_time(tag: int, raw: bytes) -> datetime | None:
    try:
        s = raw.decode("ascii")
        if tag == UTC_TIME:
            # YYMMDDHHMMSSZ; RFC 5280: YY >= 50 means 19YY
            yy = int(s[0:2])
            year = 1900 + yy if yy >= 50 else 2000 + yy
            return datetime(year, int(s[2:4]), int(s[4:6]), int(s[6:8]), int(s[8:10]), int(s[10:12]), tzinfo=timezone.utc)
        if tag == GENERALIZED_TIME:
            return datetime(int(s[0:4]), int(s[4:6]), int(s[6:8]), int(s[8:10]), int(s[10:12]), int(s[12:14]), tzinfo=timezone.utc)
    except (ValueError, UnicodeDecodeError):
        return None
    return None


@dataclass(slots=True)
class CertInfo:
    serial: bytes
    issuer_raw: bytes  # DER of issuer Name, used for dedupe keys
    issuer_cn: str | None
    issuer_o: str | None
    subject_cn: str | None
    not_before: datetime | None
    not_after: datetime | None
    dns_names: list[str] = field(default_factory=list)
    is_precert: bool = False

    def all_names(self) -> list[str]:
        """SAN names, plus the subject CN when it looks like a hostname and is not already there."""
        names = list(self.dns_names)
        cn = self.subject_cn
        if cn and "." in cn and " " not in cn and cn.lower() not in (n.lower() for n in names):
            names.append(cn)
        return names


def parse_tbs(buf: bytes, start: int = 0, end: int | None = None) -> CertInfo:
    """Parse a DER TBSCertificate (the whole buffer, or buf[start:end] when it is the TLV itself)."""
    if end is None:
        end = len(buf)
    tag, s, e = _read_tlv(buf, start, end)
    if tag != SEQUENCE:
        raise DERError("TBSCertificate is not a SEQUENCE")
    it = _children(buf, s, e)
    tag, vs, ve = next(it)
    if tag == CTX_0_CONSTRUCTED:  # version
        tag, vs, ve = next(it)
    if tag != INTEGER:
        raise DERError("missing serial")
    serial = bytes(buf[vs:ve])
    next(it)  # signature AlgorithmIdentifier
    tag, is_, ie = next(it)
    if tag != SEQUENCE:
        raise DERError("issuer is not a SEQUENCE")
    issuer_raw = bytes(buf[is_ - _hdr_len(ie - is_) : ie])  # DER is minimal-length, so the header size is exact
    issuer = _parse_name(buf, is_, ie)
    tag, vs_, ve_ = next(it)  # validity
    nb = na = None
    if tag == SEQUENCE:
        vit = _children(buf, vs_, ve_)
        t1, a, b = next(vit)
        nb = _parse_time(t1, bytes(buf[a:b]))
        t2, a, b = next(vit)
        na = _parse_time(t2, bytes(buf[a:b]))
    tag, ss, se = next(it)  # subject
    subject = _parse_name(buf, ss, se) if tag == SEQUENCE else {}
    next(it)  # subjectPublicKeyInfo
    dns: list[str] = []
    precert = False
    for tag, xs, xe in it:
        if tag != CTX_3_CONSTRUCTED:
            continue  # issuerUniqueID / subjectUniqueID
        etag, es, ee = _read_tlv(buf, xs, xe)
        if etag != SEQUENCE:
            raise DERError("extensions is not a SEQUENCE")
        for ext_tag, ext_s, ext_e in _children(buf, es, ee):
            if ext_tag != SEQUENCE:
                continue
            eit = _children(buf, ext_s, ext_e)
            otag, os_, oe = next(eit)
            oid = buf[os_:oe]
            if oid == OID_CT_POISON:
                precert = True
                continue
            if oid != OID_SAN:
                continue
            vtag, vs2, ve2 = next(eit)
            if vtag == BOOLEAN:  # critical flag
                vtag, vs2, ve2 = next(eit)
            if vtag != OCTET_STRING:
                continue
            stag, sss, sse = _read_tlv(buf, vs2, ve2)
            if stag != SEQUENCE:
                continue
            for gtag, gs, ge in _children(buf, sss, sse):
                if gtag == SAN_DNS_NAME:
                    dns.append(bytes(buf[gs:ge]).decode("ascii", errors="replace"))
    return CertInfo(
        serial=serial,
        issuer_raw=issuer_raw,
        issuer_cn=issuer.get("CN"),
        issuer_o=issuer.get("O"),
        subject_cn=subject.get("CN"),
        not_before=nb,
        not_after=na,
        dns_names=dns,
        is_precert=precert,
    )


def _hdr_len(content_len: int) -> int:
    """Length of a DER TLV header for a value of content_len bytes."""
    if content_len < 0x80:
        return 2
    n = (content_len.bit_length() + 7) // 8
    return 2 + n


def parse_certificate(buf: bytes) -> CertInfo:
    """Parse a DER Certificate (SEQUENCE { tbsCertificate, signatureAlgorithm, signature })."""
    tag, s, e = _read_tlv(buf, 0, len(buf))
    if tag != SEQUENCE:
        raise DERError("Certificate is not a SEQUENCE")
    # The TBSCertificate TLV starts at s, the first child of Certificate.
    _tag, _vs, tbs_end = _read_tlv(buf, s, e)
    return parse_tbs(buf, s, tbs_end)
