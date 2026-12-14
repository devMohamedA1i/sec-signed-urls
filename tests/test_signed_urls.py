import time

from sec_signed_urls import sign_url, verify_url
from sec_signed_urls.cli import main


def test_roundtrip_and_expiry():
    url = sign_url(
        "secret", "GET", "https://files.test/a.pdf", expires_at=2000, scope="download", ip="1.2.3.4"
    )
    assert verify_url("secret", "GET", url, scope="download", ip="1.2.3.4", now=1500).ok
    assert not verify_url("secret", "GET", url, scope="download", ip="1.2.3.4", now=2500).ok
    assert not verify_url("secret", "POST", url, scope="download", ip="1.2.3.4", now=1500).ok
    assert not verify_url("secret", "GET", url, scope="upload", ip="1.2.3.4", now=1500).ok
    assert not verify_url("secret", "GET", url, scope="download", ip="9.9.9.9", now=1500).ok


def test_tamper_detected():
    url = sign_url("secret", "GET", "https://files.test/a.pdf", expires_at=int(time.time()) + 3600)
    tampered = url.replace("a.pdf", "b.pdf")
    assert not verify_url("secret", "GET", tampered).ok


def test_cli(monkeypatch, capsys):
    monkeypatch.setenv("SIGNED_URL_SECRET", "test-secret")
    assert main(["sign", "https://files.test/a.pdf", "--ttl-seconds", "60"]) == 0
    signed = capsys.readouterr().out.strip()
    assert "signature=" in signed
    assert main(["verify", signed, "--json"]) == 0
