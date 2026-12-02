"""Application configuration, constants, Spotify palette, and persistence."""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path
from typing import Any

APP_NAME = "Spotify Discord RPC Fix"
APP_VERSION = "1.2.0"

# Minimalist deep obsidian + Spotify green palette
PALETTE = {
    "bg_main": "#09090B",
    "bg_card": "#111114",
    "bg_elevated": "#18181D",
    "bg_hover": "#202027",
    "border": "#1E1E24",
    "border_strong": "#2C2C35",
    "accent": "#1DB954",
    "accent_hover": "#1ED760",
    "accent_pressed": "#169C46",
    "text_primary": "#F4F4F6",
    "text_secondary": "#8E8E9B",
    "text_muted": "#585864",
    "status_green": "#1DB954",
    "status_yellow": "#F59B23",
    "status_red": "#E91429",
}

DEFAULT_SPOTIFY_DOMAINS: list[str] = [
    "api.spotify.com",
    "xpui.app.spotify.com",
    "appresolve.spotify.com",
    "login5.spotify.com",
    "login.app.spotify.com",
    "encore.scdn.co",
    "ap-gew1.spotify.com",
    "gew1-spclient.spotify.com",
    "spclient.wg.spotify.com",
    "api-partner.spotify.com",
    "aet.spotify.com",
    "www.spotify.com",
    "accounts.spotify.com",
    "open.spotify.com",
    "spotifycdn.com",
    "lexicon-assets.spotifycdn.com",
]

# Key domains queried over DoH to discover fresh edge/proxy IPv4 addresses
DOH_QUERY_DOMAINS: list[str] = [
    "api.spotify.com",
    "xpui.app.spotify.com",
    "spclient.wg.spotify.com",
    "accounts.spotify.com",
    "open.spotify.com",
    "login5.spotify.com",
]

# Built-in curated SNI-proxy / SmartDNS / community IPv4 candidates
CURATED_CANDIDATE_IPS: list[str] = [
    "188.130.251.99",
    "50.7.85.220",
    "204.12.192.222",
    "204.12.192.220",
    "95.81.117.88",
    "63.141.252.206",
    "48.102.233.174",
    "217.60.179.6",
    "193.233.112.67",
    "185.246.223.127",
    "45.155.204.190",
    "95.182.120.241",
    "178.215.238.111",
    "194.147.142.19",
    "193.26.157.66",
    "89.110.80.175",
]

HOSTS_PATH = Path(r"C:\Windows\System32\drivers\etc\hosts")
MARKER_START = "# >>> SPOTIFY-RPC-FIX START >>>"
MARKER_END = "# <<< SPOTIFY-RPC-FIX END <<<"
OLD_SPOTIFY_PREFIX = "# [old-spotify] "


def get_resource_path(relative_path: str) -> Path:
    """Resolve asset paths both in source checkout and PyInstaller --onefile bundle."""
    base_dir = Path(getattr(sys, "_MEIPASS", Path(__file__).resolve().parent.parent))
    return base_dir / relative_path


def get_app_dir() -> Path:
    """Return directory containing the executable or project root."""
    if getattr(sys, "frozen", False):
        return Path(sys.executable).resolve().parent
    return Path(__file__).resolve().parent.parent


def get_settings_path() -> Path:
    """Return per-user settings JSON path in %APPDATA%."""
    appdata = os.environ.get("APPDATA")
    base = Path(appdata) if appdata else Path.home() / ".config"
    settings_dir = base / "SpotifyDiscordRPCFix"
    settings_dir.mkdir(parents=True, exist_ok=True)
    return settings_dir / "settings.json"


def load_domain_settings() -> dict[str, Any]:
    """Load enabled/disabled domains and custom domains from disk."""
    default_state = {
        "domains": {domain: True for domain in DEFAULT_SPOTIFY_DOMAINS},
        "custom_domains": [],
    }
    path = get_settings_path()
    if not path.exists():
        return default_state
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
        saved_domains = raw.get("domains", {})
        custom = [
            d.strip().lower()
            for d in raw.get("custom_domains", [])
            if isinstance(d, str) and d.strip()
        ]
        merged_domains: dict[str, bool] = {}
        for domain in DEFAULT_SPOTIFY_DOMAINS:
            merged_domains[domain] = bool(saved_domains.get(domain, True))
        for domain in custom:
            if domain not in merged_domains:
                merged_domains[domain] = bool(saved_domains.get(domain, True))
        return {
            "domains": merged_domains,
            "custom_domains": [d for d in custom if d not in DEFAULT_SPOTIFY_DOMAINS],
        }
    except Exception:
        return default_state


def save_domain_settings(domains_map: dict[str, bool], custom_domains: list[str]) -> None:
    """Persist domain configuration to %APPDATA%."""
    path = get_settings_path()
    payload = {
        "domains": domains_map,
        "custom_domains": custom_domains,
    }
    path.write_text(json.dumps(payload, indent=2, ensure_ascii=False), encoding="utf-8")

