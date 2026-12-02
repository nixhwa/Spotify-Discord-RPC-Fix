"""Unit tests for safe Windows hosts file manipulation."""

from __future__ import annotations

from pathlib import Path

from src.config import MARKER_END, MARKER_START
from src.hosts_manager import (
    apply_spotify_hosts,
    build_updated_hosts_content,
    clear_spotify_hosts,
    ensure_hosts_backup,
    inspect_hosts,
)


def test_preserves_unrelated_entries_and_isolates_block(tmp_path: Path) -> None:
    hosts_file = tmp_path / "hosts"
    original = (
        "# Local system entries\r\n"
        "127.0.0.1 localhost\r\n"
        "::1 localhost\r\n"
        "192.168.1.50 my-nas.local # keep comment\r\n"
    )
    hosts_file.write_bytes(original.encode("utf-8"))

    ok, _ = apply_spotify_hosts(
        ip_address="188.130.251.99",
        domains=["api.spotify.com", "xpui.app.spotify.com"],
        hosts_path=hosts_file,
        flush_dns=False,
    )
    assert ok

    updated = hosts_file.read_text(encoding="utf-8")
    assert "127.0.0.1 localhost" in updated
    assert "::1 localhost" in updated
    assert "192.168.1.50 my-nas.local # keep comment" in updated
    assert MARKER_START in updated
    assert "188.130.251.99 api.spotify.com" in updated
    assert "188.130.251.99 xpui.app.spotify.com" in updated
    assert MARKER_END in updated

    # Backup created once
    bak_file = tmp_path / "hosts.bak"
    assert bak_file.exists()
    assert bak_file.read_text(encoding="utf-8") == original.replace("\r\n", "\n") or bak_file.read_bytes() == original.encode("utf-8")


def test_comments_conflicting_external_spotify_lines(tmp_path: Path) -> None:
    hosts_file = tmp_path / "hosts"
    original = (
        "127.0.0.1 localhost\n"
        "1.2.3.4 api.spotify.com\n"
        "5.6.7.8 open.spotify.com # old manual rule\n"
        "10.0.0.5 internal.corp\n"
    )
    hosts_file.write_text(original, encoding="utf-8")

    ok, msg = apply_spotify_hosts(
        ip_address="50.7.85.220",
        domains=["api.spotify.com"],
        hosts_path=hosts_file,
        flush_dns=False,
    )
    assert ok
    assert "Закомментировано старых записей Spotify: 2" in msg

    updated = hosts_file.read_text(encoding="utf-8")
    assert "# [old-spotify] 1.2.3.4 api.spotify.com" in updated
    assert "# [old-spotify] 5.6.7.8 open.spotify.com # old manual rule" in updated
    assert "10.0.0.5 internal.corp" in updated
    assert "50.7.85.220 api.spotify.com" in updated


def test_reapplying_replaces_only_marker_block_and_clear_removes_it(tmp_path: Path) -> None:
    hosts_file = tmp_path / "hosts"
    hosts_file.write_text("127.0.0.1 localhost\r\n127.0.0.1 dev.local\r\n", encoding="utf-8")

    apply_spotify_hosts("188.130.251.99", ["api.spotify.com"], hosts_path=hosts_file, flush_dns=False)
    apply_spotify_hosts("204.12.192.222", ["api.spotify.com", "login5.spotify.com"], hosts_path=hosts_file, flush_dns=False)

    status = inspect_hosts(hosts_file)
    assert status.active_ip == "204.12.192.222"
    assert status.block_domains == ["api.spotify.com", "login5.spotify.com"]

    content = hosts_file.read_text(encoding="utf-8")
    assert content.count(MARKER_START) == 1
    assert "188.130.251.99" not in content

    ok, _ = clear_spotify_hosts(hosts_path=hosts_file, flush_dns=False)
    assert ok
    cleared = hosts_file.read_text(encoding="utf-8")
    assert MARKER_START not in cleared
    assert MARKER_END not in cleared
    assert "127.0.0.1 localhost" in cleared
    assert "127.0.0.1 dev.local" in cleared

    status_after = inspect_hosts(hosts_file)
    assert status_after.active_ip is None


def test_backup_not_overwritten_on_subsequent_edits(tmp_path: Path) -> None:
    hosts_file = tmp_path / "hosts"
    hosts_file.write_text("127.0.0.1 initial\n", encoding="utf-8")

    ensure_hosts_backup(hosts_file)
    hosts_file.write_text("127.0.0.1 modified\n", encoding="utf-8")
    ensure_hosts_backup(hosts_file)

    assert (tmp_path / "hosts.bak").read_text(encoding="utf-8") == "127.0.0.1 initial\n"


def test_build_updated_hosts_handles_empty_file() -> None:
    new_text, conflicts = build_updated_hosts_content("", "95.81.117.88", ["api.spotify.com"], newline="\n")
    assert conflicts == 0
    assert new_text == f"{MARKER_START}\n95.81.117.88 api.spotify.com\n{MARKER_END}\n"

