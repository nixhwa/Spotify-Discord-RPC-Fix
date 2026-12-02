"""3-stage multi-domain IPv4 discovery and verification for Spotify (anti-geoblock & anti-false-positive)."""

from __future__ import annotations

import ipaddress
import socket
import ssl
import struct
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from dataclasses import dataclass, field
from enum import Enum
from typing import Callable, Iterable

import httpx

from src.config import CURATED_CANDIDATE_IPS, DOH_QUERY_DOMAINS

SPOTIFY_API_HOST = "api.spotify.com"
SPOTIFY_XPUI_HOST = "xpui.app.spotify.com"
SPOTIFY_ACCOUNTS_HOST = "accounts.spotify.com"
SPOTIFY_OPEN_HOST = "open.spotify.com"

CONNECT_TIMEOUT_SEC = 3.0
TLS_TIMEOUT_SEC = 3.0
HTTP_TIMEOUT_SEC = 3.0


class CheckStatus(str, Enum):
    """Overall verification status for a candidate IP."""

    PENDING = "pending"
    CHECKING = "checking"
    WORKING = "working"
    PARTIAL = "partial"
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
        """Sort fully working IPs first by lowest latency, then partial, then blocked/error."""
        order = {
            CheckStatus.WORKING: 0,
            CheckStatus.PARTIAL: 1,
            CheckStatus.CHECKING: 2,
            CheckStatus.BLOCKED: 3,
            CheckStatus.ERROR: 4,
            CheckStatus.PENDING: 5,
        }
        rank = order.get(self.status, 4)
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


def _match_spotify_cert_hostname(cert: dict | None, hostname: str = SPOTIFY_API_HOST) -> tuple[bool, str]:
    """Verify certificate SAN/CN genuinely covers the given Spotify hostname."""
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
            suffix = pattern[1:]
            if target.endswith(suffix) and target.count(".") == suffix.count("."):
                if "spotify" in pattern:
                    return True, f"Валидный ({pattern})"

    preview = dns_names[0] if dns_names else "нет SAN/CN"
    return False, f"Чужой SSL ({preview})"


def _parse_http_status_and_body(raw_response: bytes) -> tuple[int | None, str, str]:
    """Extract HTTP status code, reason phrase, and headers+body preview from raw HTTP response."""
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


def _extract_location_header(raw_response: bytes) -> str:
    """Extract HTTP Location header value (lowercase) if present."""
    header_part, _, _ = raw_response.partition(b"\r\n\r\n")
    for line in header_part.decode("iso-8859-1", errors="replace").splitlines()[1:]:
        if line.lower().startswith("location:"):
            return line.split(":", 1)[1].strip().lower()
    return ""


def is_geoblock_response(status_code: int | None, location: str = "", body_preview: str = "") -> tuple[bool, str]:
    """Detect Spotify regional geo-blocks (403, 451, or redirect to /why-not-available/)."""
    if status_code in (403, 451):
        return True, f"HTTP {status_code}"
    if "why-not-available" in location:
        return True, "why-not-available"
    lower_body = body_preview.lower()
    if status_code == 200 and "<html" in lower_body and "spotify" not in lower_body:
        return True, "HTML-заглушка"
    if "not available in your country" in lower_body:
        return True, "Регион недоступен"
    return False, ""


def _tls_https_probe(ip: str, hostname: str, path: str, timeout: float = HTTP_TIMEOUT_SEC) -> tuple[bool, str, int | None, str, str]:
    """Open a direct TLS connection to `(ip, 443)` with SNI `hostname`, verify cert, and send GET `path`.

    Returns (tls_ok, tls_detail, http_status, location, body_preview).
    """
    raw_sock: socket.socket | None = None
    ssl_sock: ssl.SSLSocket | None = None
    try:
        raw_sock = socket.create_connection((ip, 443), timeout=timeout)
        ctx = ssl.create_default_context()
        ctx.check_hostname = True
        ctx.verify_mode = ssl.CERT_REQUIRED
        ssl_sock = ctx.wrap_socket(raw_sock, server_hostname=hostname)
        cert = ssl_sock.getpeercert()
        cert_ok, cert_detail = _match_spotify_cert_hostname(cert, hostname)
        if not cert_ok:
            return False, cert_detail, None, "", ""

        req = (
            f"GET {path} HTTP/1.1\r\n"
            f"Host: {hostname}\r\n"
            "User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64)\r\n"
            "Accept: application/json,text/html,*/*\r\n"
            "Accept-Encoding: identity\r\n"
            "Connection: close\r\n\r\n"
        ).encode("ascii")
        ssl_sock.sendall(req)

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
        location = _extract_location_header(raw_resp)
        return True, cert_detail, code, location, body_preview or reason
    except ssl.SSLCertVerificationError as exc:
        return False, f"Чужой SSL ({exc.reason or 'verify failed'})", None, "", ""
    except socket.timeout:
        return False, "Таймаут TLS (3 с)", None, "", ""
    except (ssl.SSLError, OSError) as exc:
        reason = getattr(exc, "reason", None) or "TLS сброшен"
        return False, f"TLS сброшен ({reason})", None, "", ""
    finally:
        try:
            if ssl_sock is not None:
                ssl_sock.close()
            elif raw_sock is not None:
                raw_sock.close()
        except OSError:
            pass


def verify_ip_three_stage(ip: str, source: str = "Вручную") -> IPCheckResult:
    """Run strict multi-domain 3-stage verification so only genuine SNI proxies pass:
    1. TCP Connect & Latency to port 443
    2. TLS SNI Handshake + Cert validation on api.spotify.com AND xpui.app.spotify.com
    3. Direct HTTPS API + Geo-block probe on api.spotify.com (/v1/me) AND open/accounts.spotify.com
    """
    result = IPCheckResult(ip=ip.strip(), source=source)

    if not is_valid_public_ipv4(result.ip):
        result.tcp_detail = "Некорректный IPv4"
        result.status = CheckStatus.ERROR
        result.status_label = "Неверный IP"
        return result

    # Stage 1: TCP Connect & Latency
    try:
        t0 = time.perf_counter()
        probe_sock = socket.create_connection((result.ip, 443), timeout=CONNECT_TIMEOUT_SEC)
        elapsed_ms = (time.perf_counter() - t0) * 1000.0
        probe_sock.close()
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

    # Stage 2 & 3A: api.spotify.com TLS + /v1/me probe
    api_tls_ok, api_tls_detail, api_code, api_loc, api_body = _tls_https_probe(
        result.ip, SPOTIFY_API_HOST, "/v1/me"
    )
    if not api_tls_ok:
        result.tls_ok = False
        result.tls_detail = api_tls_detail
        result.status = CheckStatus.ERROR
        result.status_label = "TLS ошибка"
        return result

    result.tls_ok = True
    result.tls_detail = api_tls_detail
    result.http_status = api_code

    api_blocked, api_block_reason = is_geoblock_response(api_code, api_loc, api_body)
    if api_blocked or api_code not in (200, 401):
        result.api_ok = False
        result.api_detail = f"API: {api_block_reason or f'HTTP {api_code}'}"
        result.status = CheckStatus.BLOCKED
        result.status_label = "Геоблок / Ошибка"
        return result

    # Stage 2B: Verify multi-domain SNI support on xpui.app.spotify.com (catches Google/Fastly single-service LBs)
    xpui_tls_ok, xpui_tls_detail, xpui_code, _, _ = _tls_https_probe(
        result.ip, SPOTIFY_XPUI_HOST, "/"
    )
    if not xpui_tls_ok:
        result.tls_ok = False
        result.tls_detail = f"xpui: {xpui_tls_detail}"
        result.api_ok = False
        result.api_detail = f"api HTTP {api_code}, но нет SNI xpui"
        result.status = CheckStatus.PARTIAL
        result.status_label = "Не SNI-прокси"
        return result

    # Stage 3B: Verify open.spotify.com & accounts.spotify.com are NOT geo-blocked (403 / why-not-available)
    open_ok, _, open_code, open_loc, open_body = _tls_https_probe(result.ip, SPOTIFY_OPEN_HOST, "/")
    open_blocked, open_reason = is_geoblock_response(open_code, open_loc, open_body)
    if not open_ok or open_blocked:
        result.api_ok = False
        result.api_detail = f"open: {open_reason or 'ошибка'}"
        result.status = CheckStatus.PARTIAL
        result.status_label = "Геоблок (open)"
        return result

    acc_ok, _, acc_code, acc_loc, acc_body = _tls_https_probe(result.ip, SPOTIFY_ACCOUNTS_HOST, "/")
    acc_blocked, acc_reason = is_geoblock_response(acc_code, acc_loc, acc_body)
    if not acc_ok or acc_blocked:
        result.api_ok = False
        result.api_detail = f"accounts: {acc_reason or 'ошибка'}"
        result.status = CheckStatus.PARTIAL
        result.status_label = "Геоблок (auth)"
        return result

    if xpui_code in (403, 451):
        result.api_ok = False
        result.api_detail = f"xpui: HTTP {xpui_code}"
        result.status = CheckStatus.BLOCKED
        result.status_label = "Геоблок / Ошибка"
        return result

    result.api_ok = True
    result.api_detail = f"API {api_code} · Open/Auth OK"
    result.status = CheckStatus.WORKING
    result.status_label = "Работает"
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


def build_dns_wire_query(domain: str) -> bytes:
    """Build a standard RFC 1035 / RFC 8484 DNS A-record query packet."""
    header = b"\x00\x00\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00"
    labels = b"".join(bytes([len(part)]) + part.encode("ascii") for part in domain.strip(".").split(".") if part)
    return header + labels + b"\x00\x00\x01\x00\x01"


def parse_dns_wire_response(data: bytes) -> list[str]:
    """Parse IPv4 A records from a raw DNS wireformat response."""
    if len(data) < 12:
        return []
    ancount = struct.unpack("!H", data[6:8])[0]
    qdcount = struct.unpack("!H", data[4:6])[0]
    idx = 12
    for _ in range(qdcount):
        while idx < len(data) and data[idx] != 0:
            if data[idx] & 0xC0 == 0xC0:
                idx += 2
                break
            idx += data[idx] + 1
        else:
            idx += 1
        idx += 4  # QTYPE + QCLASS

    ips: list[str] = []
    for _ in range(ancount):
        if idx >= len(data):
            break
        if data[idx] & 0xC0 == 0xC0:
            idx += 2
        else:
            while idx < len(data) and data[idx] != 0:
                idx += data[idx] + 1
            idx += 1
        if idx + 10 > len(data):
            break
        rtype, _, _, rdlen = struct.unpack("!HHIH", data[idx : idx + 10])
        idx += 10
        if idx + rdlen > len(data):
            break
        if rtype == 1 and rdlen == 4:
            ip_val = ".".join(str(b) for b in data[idx : idx + 4])
            if is_valid_public_ipv4(ip_val):
                ips.append(ip_val)
        idx += rdlen
    return ips


def parse_hosts_feed_spotify_ips(hosts_text: str) -> list[str]:
    """Extract unique public IPv4 addresses mapped to Spotify domains in a remote hosts file."""
    ips: list[str] = []
    seen: set[str] = set()
    for line in hosts_text.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        code = stripped.split("#", 1)[0].strip()
        parts = code.split()
        if len(parts) < 2:
            continue
        ip_val = parts[0]
        domains = [h.lower() for h in parts[1:]]
        if any("spotify" in h or "scdn.co" in h for h in domains):
            if is_valid_public_ipv4(ip_val) and ip_val not in seen:
                seen.add(ip_val)
                ips.append(ip_val)
    return ips


def fetch_doh_candidates(
    domains: Iterable[str] = DOH_QUERY_DOMAINS,
    log_cb: Callable[[str], None] | None = None,
) -> list[CandidateIP]:
    """Discover candidate IPs from curated SNI proxies, SmartDNS DoH (malw.link), remote hosts, and DoH."""
    by_ip: dict[str, list[str]] = {}

    def add_ip(ip: str, source: str) -> None:
        if not is_valid_public_ipv4(ip):
            return
        sources = by_ip.setdefault(ip, [])
        if source not in sources:
            sources.append(source)

    for ip in CURATED_CANDIDATE_IPS:
        add_ip(ip, "SNI-база")

    # 1. SmartDNS HTTP/2 RFC 8484 DoH (returns active SNI proxy IPs)
    try:
        with httpx.Client(http2=True, timeout=5.0, follow_redirects=True) as h2_client:
            malw_count = 0
            for domain in ("api.spotify.com", "xpui.app.spotify.com", "open.spotify.com"):
                try:
                    resp = h2_client.post(
                        "https://dns.malw.link/dns-query",
                        content=build_dns_wire_query(domain),
                        headers={
                            "Content-Type": "application/dns-message",
                            "Accept": "application/dns-message",
                        },
                    )
                    if resp.status_code == 200:
                        for ip in parse_dns_wire_response(resp.content):
                            add_ip(ip, "SmartDNS malw.link")
                            malw_count += 1
                except Exception:
                    continue
            if log_cb:
                log_cb(f"SmartDNS malw.link: получено {malw_count} A-записей")
    except Exception as exc:
        if log_cb:
            log_cb(f"SmartDNS malw.link: недоступен ({type(exc).__name__})")

    # 2. Remote community hosts feed (ImMALWARE/dns.malw.link)
    try:
        with httpx.Client(timeout=4.5, follow_redirects=True) as client:
            r = client.get("https://raw.githubusercontent.com/ImMALWARE/dns.malw.link/master/hosts")
            if r.status_code == 200:
                feed_ips = parse_hosts_feed_spotify_ips(r.text)
                for ip in feed_ips:
                    add_ip(ip, "GitHub malw.link")
                if log_cb and feed_ips:
                    log_cb(f"GitHub hosts feed: найдено IP ({', '.join(feed_ips)})")
    except Exception:
        pass

    # 3. Standard DoH JSON (Cloudflare & Google)
    doh_endpoints = [
        ("DoH Cloudflare", "https://cloudflare-dns.com/dns-query", {"Accept": "application/dns-json"}),
        ("DoH Google", "https://dns.google/resolve", {"Accept": "application/json"}),
    ]
    domain_list = list(domains)
    total_doh = 0
    with httpx.Client(timeout=4.0, follow_redirects=True) as client:
        for provider_name, url, headers in doh_endpoints:
            found_count = 0
            last_error: str | None = None
            for domain in domain_list:
                try:
                    resp = client.get(url, params={"name": domain, "type": "A"}, headers=headers)
                    if resp.status_code == 200:
                        for ip in parse_doh_answers(resp.json()):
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
