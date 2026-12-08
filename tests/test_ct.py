import struct

import pytest

from cloneradar.ct.der import DERError, parse_certificate, parse_tbs
from cloneradar.ct.leaf import LeafError, iter_tile_leaves, parse_merkle_tree_leaf
from cloneradar.ct.sources import parse_log_list, select_current_logs, tile_path


def test_tile_path_encoding():
    assert tile_path(0) == "000"
    assert tile_path(5) == "005"
    assert tile_path(1000) == "x001/000"
    assert tile_path(1234067) == "x001/x234/067"
    assert tile_path(6654950) == "x006/x654/950"


def test_real_tile_decodes_all_256_entries(real_tile):
    data, first = real_tile
    entries = list(iter_tile_leaves(data, first))
    assert len(entries) == 256
    assert entries[0].index == first and entries[-1].index == first + 255
    assert {e.entry_type for e in entries} <= {0, 1}
    assert all(e.timestamp_ms > 1_700_000_000_000 for e in entries)


def test_der_parser_matches_cryptography_on_real_certificates(real_tile):
    x509 = pytest.importorskip("cryptography.x509")
    data, first = real_tile
    checked = 0
    for e in iter_tile_leaves(data, first):
        if e.is_precert:
            info = parse_tbs(e.der)
            assert info.serial and info.not_after
            continue
        info = parse_certificate(e.der)
        cert = x509.load_der_x509_certificate(e.der)
        try:
            san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value.get_values_for_type(x509.DNSName)
        except x509.ExtensionNotFound:
            san = []
        assert info.dns_names == san
        assert int.from_bytes(info.serial, "big", signed=True) == cert.serial_number
        assert info.not_before == cert.not_valid_before_utc
        assert info.not_after == cert.not_valid_after_utc
        assert info.issuer_raw == cert.issuer.public_bytes()
        checked += 1
    assert checked > 50


def test_wrong_leaf_index_is_detected(real_tile):
    data, first = real_tile
    with pytest.raises(LeafError):
        list(iter_tile_leaves(data, first + 1))


def test_merkle_tree_leaf_roundtrip(real_tile):
    data, first = real_tile
    e = next(x for x in iter_tile_leaves(data, first) if not x.is_precert)
    leaf = b"\x00\x00" + struct.pack(">QH", e.timestamp_ms, 0) + len(e.der).to_bytes(3, "big") + e.der + b"\x00\x00"
    back = parse_merkle_tree_leaf(leaf, 42)
    assert back.der == e.der and back.index == 42 and back.timestamp_ms == e.timestamp_ms


@pytest.mark.parametrize("junk", [b"", b"\x30", b"\x30\x82\xff\xff", b"\x04\x00", b"\x30\x03\x02\x01"])
def test_der_parser_rejects_junk(junk):
    with pytest.raises((DERError, StopIteration)):
        parse_certificate(junk)


def test_log_selection_by_temporal_interval():
    data = {"operators": [{"name": "Op", "logs": [
        {"description": "Op Old", "url": "https://a/", "state": {"usable": {}},
         "temporal_interval": {"start_inclusive": "2025-01-01T00:00:00Z", "end_exclusive": "2025-07-01T00:00:00Z"}},
        {"description": "Op Now", "url": "https://b/", "state": {"usable": {}},
         "temporal_interval": {"start_inclusive": "2026-07-01T00:00:00Z", "end_exclusive": "2027-07-01T00:00:00Z"}},
        {"description": "Op Retired", "url": "https://c/", "state": {"retired": {}},
         "temporal_interval": {"start_inclusive": "2026-07-01T00:00:00Z", "end_exclusive": "2027-07-01T00:00:00Z"}},
    ], "tiled_logs": [
        {"description": "Op Tiles", "monitoring_url": "https://d", "submission_url": "https://e/", "state": {"usable": {}},
         "temporal_interval": {"start_inclusive": "2027-01-01T00:00:00Z", "end_exclusive": "2027-07-01T00:00:00Z"}},
    ]}]}
    from datetime import datetime, timezone

    logs = select_current_logs(parse_log_list(data), now=datetime(2026, 12, 8, tzinfo=timezone.utc))
    assert [lg.slug for lg in logs] == ["op-now", "op-tiles"]
    assert logs[1].kind == "tiled" and logs[1].url == "https://d/"
