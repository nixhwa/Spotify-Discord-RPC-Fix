"""3-stage IPv4 discovery and verification for Spotify domains (no geo-block guarantee)."""

from __future__ import annotations

import ipaddress
import socket
import ssl
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, field
from enum import Enum
from typing import Callable, Iterable

import httpx

from src.config import CURATED_CANDIDATE_IPS, DOH_QUERY_DOMAINS

SPOTIFY_CHECK_HOST = "api.spotify.com"
SPOTIFY_PROBE_PATH = "/v1/me"
CONNECT_TIMEOUT_SEC = 3.0
TLS_TIMEOUT_SEC = 3.0
HTTP_TIMEOUT_SEC = 3.0


class CheckStatus(str, Enum):
    """Overall verification status for a candidate IP."""

    PENDING = "pending"
    CHECKING = "checking"
    WORKING = "working"
    BLOCKED = "blocked"
    ERROR = "error"


@dataclass(slots=True)
class CandidateIP:
    """Candidate IP with its discovery source."""

    ip: str
    sources: list[str] = field(default_factory=list)

    @property
    def source_label(self) -> str:
        return ", ".join(self.sources) if self.sources else "Неизвестно"


@dataclass(slots=True)
class IPCheckResult:
    """Detailed outcome of the 3-stage verification for a single IPv4 address."""

    ip: str
    source: str
    tcp_ok: bool = False
    latency_ms: float | None = None
    tcp_detail: str = "—"
    tls_ok: bool = False
    tls_detail: str = "—"
    api_ok: bool = False
    http_status: int | None = None
    api_detail: str = "—"
    status: CheckStatus = CheckStatus.ERROR
    status_label: str = "Ошибка"

    @property
    def sort_key(self) -> tuple[int, float, str]:
        """Sort working IPs first by lowest latency, then blocked/error."""
        rank = 0 if self.status == CheckStatus.WORKING else (1 if self.status == CheckStatus.BLOCKED else 2)
        lat = self.latency_ms if self.latency_ms is not None else 99999.0
        return (rank, lat, self.ip)


def is_valid_public_ipv4(ip_str: str) -> bool:
    """Validate that string is a routable public IPv4 address."""
    try:
        addr = ipaddress.IPv4Address(ip_str.strip())
    except ipaddress.AddressValueError:
        return False
    return not (
        addr.is_private
        or addr.is_loopback
        or addr.is_link_local
        or addr.is_multicast
        or addr.is_reserved
        or addr.is_unspecified
    )


def _match_spotify_cert_hostname(cert: dict | None, hostname: str = SPOTIFY_CHECK_HOST) -> tuple[bool, str]:
    """Verify certificate SAN/CN genuinely covers Spotify domains."""
    if not cert:
        return False, "Пустой сертификат"

    dns_names: list[str] = []
    for key, val in cert.get("subjectAltName", ()):
        if key == "DNS":
            dns_names.append(val.lower())

    if not dns_names:
        for rdn in cert.get("subject", ()):
            for attr_key, attr_val in rdn:
                if attr_key == "commonName":
                    dns_names.append(str(attr_val).lower())

    target = hostname.lower()
    for pattern in dns_names:
        if pattern == target:
            return True, f"Валидный ({pattern})"
        if pattern.startswith("*."):
            suffix = pattern[1:]  # ".spotify.com"
            if target.endswith(suffix) and target.count(".") == suffix.count("."):
                if "spotify" in pattern:
                    return True, f"Валидный ({pattern})"

    preview = dns_names[0] if dns_names else "нет SAN/CN"
    return False, f"Чужой сертификат ({preview})"


def _parse_http_status_and_body(raw_response: bytes) -> tuple[int | None, str, str]:
    """Extract HTTP status code, reason phrase, and body preview from raw HTTP response."""
    if not raw_response:
        return None, "Пустой ответ", ""
    header_part, _, body_part = raw_response.partition(b"\r\n\r\n")
    lines = header_part.decode("iso-8859-1", errors="replace").splitlines()
    if not lines:
        return None, "Некорректный HTTP", ""
    parts = lines[0].split(" ", 2)
    if len(parts) < 2 or not parts[0].upper().startswith("HTTP/"):
        return None, "Не HTTP ответ", ""
    try:
        code = int(parts[1])
    except ValueError:
        return None, "Неверный код статуса", ""
    reason = parts[2].strip() if len(parts) > 2 else ""
    body_preview = body_part[:1024].decode("utf-8", errors="replace")
    return code, reason, body_preview


def verify_ip_three_stage(ip: str, source: str = "Вручную") -> IPCheckResult:
    """Run strict 3-stage check on an IPv4 address:
    1. TCP connect to port 443 + latency measurement (ms)
    2. TLS SNI handshake with server_hostname='api.spotify.com' + cert check
    3. Direct HTTPS GET https://api.spotify.com/v1/me over that IP
    """
    result = IPCheckResult(ip=ip.strip(), source=source)

    if not is_valid_public_ipv4(result.ip):
        result.tcp_detail = "Некорректный IPv4"
        result.status = CheckStatus.ERROR
        result.status_label = "Неверный IP"
        return result

    # Stage 1: TCP Connect & Latency
    raw_sock: socket.socket | None = None
    ssl_sock: ssl.SSLSocket | None = None
    try:
        t0 = time.perf_counter()
        raw_sock = socket.create_connection((result.ip, 443), timeout=CONNECT_TIMEOUT_SEC)
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        result.tcp_ok = True
        result.latency_ms = round(elapsed_ms, 1)
        result.tcp_detail = f"{round(elapsed_ms)} мс"
    except socket.timeout:
        result.tcp_detail = "Таймаут (3 с)"
        result.status = CheckStatus.ERROR
        result.status_label = "Нет ответа"
        return result
    except OSError as exc:
        result.tcp_detail = f"TCP ошибка ({exc.winerror or exc.errno or 'refused'})"
        result.status = CheckStatus.ERROR
        result.status_label = "Порт 443 закрыт"
        return result

    # Stage 2: TLS SNI Handshake + Certificate Verification
    try:
        raw_sock.settimeout(TLS_TIMEOUT_SEC)
        ctx = ssl.create_default_context()
        ctx.check_hostname = True
        ctx.verify_mode = ssl.CERT_REQUIRED
        ssl_sock = ctx.wrap_socket(raw_sock, server_hostname=SPOTIFY_CHECK_HOST)
        cert = ssl_sock.getpeercert()
        cert_ok, cert_detail = _match_spotify_cert_hostname(cert, SPOTIFY_CHECK_HOST)
        if not cert_ok:
            result.tls_ok = False
            result.tls_detail = cert_detail
            result.status = CheckStatus.ERROR
            result.status_label = "Подмена сертификата"
            return result
        result.tls_ok = True
        result.tls_detail = cert_detail
    except ssl.SSLCertVerificationError as exc:
        result.tls_detail = f"Неверный SSL ({exc.reason or 'verify failed'})"
        result.status = CheckStatus.ERROR
        result.status_label = "Ошибка SSL"
        return result
    except socket.timeout:
        result.tls_detail = "Таймаут TLS (3 с)"
        result.status = CheckStatus.ERROR
        result.status_label = "TLS таймаут"
        return result
    except (ssl.SSLError, OSError) as exc:
        reason = getattr(exc, "reason", None) or "TLS сброшен"
        result.tls_detail = f"TLS сброшен ({reason})"
        result.status = CheckStatus.ERROR
        result.status_label = "TLS ошибка"
        return result

    # Stage 3: HTTPS API Probe (Geo-block check) directly via this TLS socket
    try:
        ssl_sock.settimeout(HTTP_TIMEOUT_SEC)
        http_req = (
            f"GET {SPOTIFY_PROBE_PATH} HTTP/1.1\r\n"
            f"Host: {SPOTIFY_CHECK_HOST}\r\n"
            "User-Agent: Spotify-Discord-RPC-Fix/1.0\r\n"
            "Accept: application/json\r\n"
            "Accept-Encoding: identity\r\n"
            "Connection: close\r\n\r\n"
        ).encode("ascii")
        ssl_sock.sendall(http_req)

        chunks: list[bytes] = []
        total = 0
        while total < 8192:
            data = ssl_sock.recv(4096)
            if not data:
                break
            chunks.append(data)
            total += len(data)
            if b"\r\n\r\n" in b"".join(chunks) and total > 512:
                break

        raw_resp = b"".join(chunks)
        code, reason, body_preview = _parse_http_status_and_body(raw_resp)
        result.http_status = code

        if code in (200, 401):
            # Guard against rare 200 HTML ISP/proxy captive pages
            if code == 200 and "<html" in body_preview.lower():
                result.api_ok = False
                result.api_detail = "HTTP 200 (HTML заглушка)"
                result.status = CheckStatus.BLOCKED
                result.status_label = "Геоблок / Ошибка"
            else:
                result.api_ok = True
                result.api_detail = f"HTTP {code} OK"
                result.status = CheckStatus.WORKING
                result.status_label = "Работает"
        elif code in (403, 451):
            result.api_ok = False
            result.api_detail = f"HTTP {code} (Геоблок)"
            result.status = CheckStatus.BLOCKED
            result.status_label = "Геоблок / Ошибка"
        elif code is not None:
            result.api_ok = False
            result.api_detail = f"HTTP {code} {reason}".strip()
            result.status = CheckStatus.BLOCKED
            result.status_label = "Геоблок / Ошибка"
        else:
            result.api_ok = False
            result.api_detail = reason
            result.status = CheckStatus.ERROR
            result.status_label = "Геоблок / Ошибка"
    except (ssl.SSLError, socket.timeout, OSError):
        result.api_ok = False
        result.api_detail = "Сброс соединения"
        result.status = CheckStatus.ERROR
        result.status_label = "Геоблок / Ошибка"
    finally:
        try:
            if ssl_sock is not None:
                ssl_sock.close()
            elif raw_sock is not None:
                raw_sock.close()
        except OSError:
            pass

    return result


def parse_doh_answers(payload: dict) -> list[str]:
    """Extract valid public IPv4 addresses from a DoH JSON response."""
    ips: list[str] = []
    for item in payload.get("Answer", []) or []:
        if item.get("type") == 1:  # A record
            ip_val = str(item.get("data", "")).strip()
            if is_valid_public_ipv4(ip_val):
                ips.append(ip_val)
    return ips


def fetch_doh_candidates(
    domains: Iterable[str] = DOH_QUERY_DOMAINS,
    log_cb: Callable[[str], None] | None = None,
) -> list[CandidateIP]:
    """Discover Spotify IPv4 candidates from built-in list + Cloudflare & Google DoH."""
    by_ip: dict[str, list[str]] = {}

    def add_ip(ip: str, source: str) -> None:
        if not is_valid_public_ipv4(ip):
            return
        sources = by_ip.setdefault(ip, [])
        if source not in sources:
            sources.append(source)

    for ip in CURATED_CANDIDATE_IPS:
        add_ip(ip, "Встроенный SNI")

    doh_endpoints = [
        ("DoH Cloudflare", "https://cloudflare-dns.com/dns-query", {"Accept": "application/dns-json"}),
        ("DoH Google", "https://dns.google/resolve", {"Accept": "application/json"}),
    ]

    total_doh = 0
    with httpx.Client(timeout=4.0, follow_redirects=True) as client:
        for provider_name, url, headers in doh_endpoints:
            found_count = 0
            last_error: str | None = None
            for domain in domains:
                try:
                    resp = client.get(url, params={"name": domain, "type": "A"}, headers=headers)
                    if resp.status_code == 200:
                        ips = parse_doh_answers(resp.json())
                        for ip in ips:
                            add_ip(ip, provider_name)
                            found_count += 1
                            total_doh += 1
                except Exception as exc:
                    last_error = type(exc).__name__
                    continue
            if log_cb:
                if found_count > 0:
                    log_cb(f"{provider_name}: получено {found_count} A-записей")
                elif last_error:
                    log_cb(f"{provider_name}: недоступен ({last_error})")
                else:
                    log_cb(f"{provider_name}: получено 0 A-записей")

    if total_doh == 0:
        sys_count = 0
        for domain in domains:
            try:
                infos = socket.getaddrinfo(domain, 443, socket.AF_INET, socket.SOCK_STREAM)
                for info in infos:
                    ip = info[4][0]
                    if is_valid_public_ipv4(ip):
                        add_ip(ip, "Системный DNS")
                        sys_count += 1
            except OSError:
                continue
        if log_cb and sys_count > 0:
            log_cb(f"Системный DNS (резерв): получено {sys_count} A-записей")

    return [CandidateIP(ip=ip, sources=srcs) for ip, srcs in by_ip.items()]


def scan_candidates(
    candidates: list[CandidateIP],
    on_progress: Callable[[int, int, IPCheckResult], None] | None = None,
    should_stop: Callable[[], bool] | None = None,
    max_workers: int = 8,
) -> list[IPCheckResult]:
    """Verify all candidate IPs concurrently using a thread pool without blocking UI."""
    results: list[IPCheckResult] = []
    total = len(candidates)
    if total == 0:
        return results

    completed = 0
    with ThreadPoolExecutor(max_workers=max_workers) as executor:
        future_map = {
            executor.submit(verify_ip_three_stage, cand.ip, cand.source_label): cand
            for cand in candidates
        }
        for future in as_completed(future_map):
            if should_stop and should_stop():
                for pending in future_map:
                    pending.cancel()
                break
            try:
                res = future.result()
            except Exception as exc:
                cand = future_map[future]
                res = IPCheckResult(
                    ip=cand.ip,
                    source=cand.source_label,
                    tcp_detail=str(exc),
                    status=CheckStatus.ERROR,
                    status_label="Ошибка",
                )
            results.append(res)
            completed += 1
            if on_progress:
                on_progress(completed, total, res)

    results.sort(key=lambda r: r.sort_key)
    return results
