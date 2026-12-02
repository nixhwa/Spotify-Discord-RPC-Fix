"""Unit tests for IP validation, certificate matching, HTTP probe parsing, and DoH parsing."""

from __future__ import annotations

from src.ip_scanner import (
    _match_spotify_cert_hostname,
    _parse_http_status_and_body,
    is_valid_public_ipv4,
    parse_doh_answers,
)


def test_is_valid_public_ipv4() -> None:
    assert is_valid_public_ipv4("188.130.251.99") is True
    assert is_valid_public_ipv4("50.7.85.220") is True
    assert is_valid_public_ipv4("127.0.0.1") is False
    assert is_valid_public_ipv4("192.168.1.1") is False
    assert is_valid_public_ipv4("10.0.0.1") is False
    assert is_valid_public_ipv4("0.0.0.0") is False
    assert is_valid_public_ipv4("not-an-ip") is False
    assert is_valid_public_ipv4("2001:4860:4860::8888") is False


def test_match_spotify_cert_hostname() -> None:
    valid_wildcard = {"subjectAltName": (("DNS", "*.spotify.com"), ("DNS", "spotify.com"))}
    ok, detail = _match_spotify_cert_hostname(valid_wildcard, "api.spotify.com")
    assert ok is True
    assert "*.spotify.com" in detail

    valid_exact = {"subjectAltName": (("DNS", "api.spotify.com"),)}
    ok, _ = _match_spotify_cert_hostname(valid_exact, "api.spotify.com")
    assert ok is True

    isp_stub = {"subjectAltName": (("DNS", "*.blockpage.isp.ru"),)}
    ok, detail = _match_spotify_cert_hostname(isp_stub, "api.spotify.com")
    assert ok is False
    assert "Чужой сертификат" in detail


def test_parse_http_status_and_body() -> None:
    resp_401 = (
        b"HTTP/1.1 401 Unauthorized\r\n"
        b"Content-Type: application/json\r\n\r\n"
        b'{"error":{"status":401,"message":"No token provided"}}'
    )
    code, reason, body = _parse_http_status_and_body(resp_401)
    assert code == 401
    assert reason == "Unauthorized"
    assert "No token provided" in body

    resp_403 = b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n"
    code, reason, _ = _parse_http_status_and_body(resp_403)
    assert code == 403
    assert reason == "Forbidden"


def test_parse_doh_answers_filters_non_a_and_private_ips() -> None:
    payload = {
        "Answer": [
            {"type": 5, "data": "edge.spotify.com."},
            {"type": 1, "data": "127.0.0.1"},
            {"type": 1, "data": "35.186.224.25"},
            {"type": 1, "data": "192.168.0.1"},
            {"type": 1, "data": "bad-ip"},
        ]
    }
    assert parse_doh_answers(payload) == ["35.186.224.25"]

