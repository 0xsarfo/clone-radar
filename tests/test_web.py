from fastapi.testclient import TestClient

from cloneradar.web.app import create_app

from .conftest import ROOT


def _client(tmp_path):
    app = create_app(db=f"sqlite:///{tmp_path}/web.db", watchlist_path=str(ROOT / "watchlist.yaml"))
    return TestClient(app)


def test_pages_and_security_headers(tmp_path):
    with _client(tmp_path) as c:
        r = c.get("/")
        assert r.status_code == 200 and "Clone Radar" in r.text
        csp = r.headers["content-security-policy"]
        assert "script-src 'self'" in csp and "unsafe-inline" not in csp
        assert r.headers["x-content-type-options"] == "nosniff"
        assert c.get("/static/app.js").status_code == 200
        assert c.get("/healthz").json() == {"ok": True}


def test_api_status_brands_sightings(tmp_path):
    with _client(tmp_path) as c:
        st = c.get("/api/status").json()
        assert st["totals"]["sightings"] == 0 and st["brands"] > 20
        brands = c.get("/api/brands").json()["brands"]
        assert any(b["id"] == "mtn" for b in brands)
        assert c.get("/api/sightings").json() == {"sightings": []}
        assert c.get("/api/hourly").json() == {"buckets": []}
        assert c.get("/api/sightings?limit=9999").status_code == 422


def test_check_endpoint(tmp_path):
    with _client(tmp_path) as c:
        r = c.get("/api/check", params={"domain": "https://mtn.com.gh.verify-now.xyz/login?x=1"}).json()
        assert r["domain"] == "mtn.com.gh.verify-now.xyz"
        assert r["matches"][0]["brand_id"] == "mtn"
        r = c.get("/api/check", params={"domain": "ecоbank.com"}).json()  # Cyrillic typed straight in
        assert r["domain"].startswith("xn--") and r["matches"][0]["techniques"][0] == "homoglyph"
        assert c.get("/api/check", params={"domain": "ecobank.com"}).json()["matches"] == []
        assert c.get("/api/domain/nothing.example").status_code == 404


def test_check_rate_limit(tmp_path):
    with _client(tmp_path) as c:
        codes = [c.get("/api/check", params={"domain": "a.com"}).status_code for _ in range(65)]
        assert codes.count(429) >= 1


def test_load_dotenv_keeps_existing_env(tmp_path, monkeypatch):
    from cloneradar.cli import load_dotenv

    f = tmp_path / ".env"
    f.write_text('# c\nCR_T_A=from-file\nexport CR_T_B="quoted"\nCR_T_C=file\nbad line\n')
    monkeypatch.delenv("CR_T_A", raising=False)
    monkeypatch.delenv("CR_T_B", raising=False)
    monkeypatch.setenv("CR_T_C", "shell")
    load_dotenv(f)
    import os

    assert os.environ["CR_T_A"] == "from-file" and os.environ["CR_T_B"] == "quoted" and os.environ["CR_T_C"] == "shell"
    for k in ("CR_T_A", "CR_T_B"):
        monkeypatch.delenv(k)
