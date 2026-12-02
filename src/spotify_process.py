"""Helpers to locate, terminate, and restart the Windows Spotify desktop client."""

from __future__ import annotations

import os
import subprocess
import time
import winreg
from pathlib import Path


def _creation_flags() -> int:
    return getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000)


def find_spotify_executable() -> Path | None:
    """Locate Spotify.exe from common install paths or Windows Registry."""
    candidates: list[Path] = []

    appdata = os.environ.get("APPDATA")
    if appdata:
        candidates.append(Path(appdata) / "Spotify" / "Spotify.exe")

    local_appdata = os.environ.get("LOCALAPPDATA")
    if local_appdata:
        candidates.append(Path(local_appdata) / "Microsoft" / "WindowsApps" / "Spotify.exe")

    program_files = os.environ.get("PROGRAMFILES")
    if program_files:
        candidates.append(Path(program_files) / "Spotify" / "Spotify.exe")

    for cand in candidates:
        if cand.exists():
            return cand

    # Fallback: check Windows Uninstall / App Paths registry
    reg_paths = [
        (winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\Uninstall\Spotify"),
        (winreg.HKEY_CURRENT_USER, r"Software\Spotify"),
    ]
    for root_key, subkey in reg_paths:
        try:
            with winreg.OpenKey(root_key, subkey) as key:
                for value_name in ("InstallLocation", "DisplayIcon", ""):
                    try:
                        val, _ = winreg.QueryValueEx(key, value_name)
                        if not isinstance(val, str):
                            continue
                        cleaned = val.split(",")[0].strip().strip('"')
                        path = Path(cleaned)
                        if path.is_dir():
                            path = path / "Spotify.exe"
                        if path.exists() and path.name.lower() == "spotify.exe":
                            return path
                    except FileNotFoundError:
                        continue
        except OSError:
            continue

    return None


def _get_running_spotify_path() -> Path | None:
    """Query WMI/CIM or PowerShell for currently running Spotify.exe path before closing it."""
    try:
        proc = subprocess.run(
            [
                "powershell",
                "-NoProfile",
                "-Command",
                "(Get-Process -Name Spotify -ErrorAction SilentlyContinue | Select-Object -First 1 -ExpandProperty Path)",
            ],
            capture_output=True,
            text=True,
            timeout=5,
            creationflags=_creation_flags(),
        )
        out = proc.stdout.strip()
        if out:
            p = Path(out)
            if p.exists():
                return p
    except Exception:
        pass
    return None


def restart_spotify() -> tuple[bool, str]:
    """Stop running Spotify.exe processes and launch Spotify cleanly."""
    exe_path = _get_running_spotify_path() or find_spotify_executable()

    # Terminate running Spotify processes cleanly, then force if needed
    subprocess.run(
        ["taskkill", "/IM", "Spotify.exe", "/T"],
        capture_output=True,
        text=True,
        timeout=5,
        creationflags=_creation_flags(),
    )
    time.sleep(0.8)
    subprocess.run(
        ["taskkill", "/F", "/IM", "Spotify.exe", "/T"],
        capture_output=True,
        text=True,
        timeout=5,
        creationflags=_creation_flags(),
    )
    time.sleep(0.7)

    if exe_path and exe_path.exists():
        try:
            subprocess.Popen(
                [str(exe_path)],
                creationflags=subprocess.DETACHED_PROCESS | _creation_flags(),
                close_fds=True,
            )
            return True, f"Spotify перезапущен ({exe_path})."
        except Exception as exc:
            return False, f"Spotify остановлен, но не удалось запустить {exe_path}: {exc}"

    # Fallback: launch via spotify: URI protocol (works for Microsoft Store / UWP versions too)
    try:
        os.startfile("spotify:")  # type: ignore[attr-defined]
        return True, "Spotify перезапущен через системный протокол spotify:."
    except Exception as exc:
        return False, f"Spotify.exe не найден автоматически ({exc}). Запустите Spotify вручную."

