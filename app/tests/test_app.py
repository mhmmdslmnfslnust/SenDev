import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from app import app  # noqa: E402


def test_health():
    client = app.test_client()
    resp = client.get("/health")
    assert resp.status_code == 200
    assert resp.get_json()["status"] == "ok"


def test_users_search():
    client = app.test_client()
    resp = client.get("/users/search?q=ali")
    assert resp.status_code == 200
    names = [u["name"] for u in resp.get_json()["results"]]
    assert "alice" in names
