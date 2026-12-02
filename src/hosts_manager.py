"""Safe Windows hosts file manager with isolated marker blocks, conflict protection, backup, and UAC elevation."""

from __future__ import annotations

import ctypes
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable

from src.config import (
    DEFAULT_SPOTIFY_DOMAINS,
    HOSTS_PATH,
    MARKER_END,
    MARKER_START,
    OLD_SPOTIFY_PREFIX,
    get_app_dir,
)


@dataclass(slots=True)
class HostsStatus:
    """Current state of Spotify entries inside the Windows hosts file."""

    exists: bool
    active_ip: str | None
    block_domains: list[str]
    external_spotify_lines: list[str]

    @property
    def summary_text(self) -> str:
        if self.active_ip:
            return f"Фикс активен: {self.active_ip} ({len(self.block_domains)} дом.)"
        if self.external_spotify_lines:
            return f"Найдены сторонние записи Spotify ({len(self.external_spotify_lines)})"
        return "Записи Spotify не найдены"


def is_admin() -> bool:
    """Check whether the current process has Windows Administrator privileges."""
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def _read_hosts_text(hosts_path: Path) -> tuple[str, str]:
    """Read hosts file preserving line separator style."""
    if not hosts_path.exists():
        return "", "\r\n"
    raw_bytes = hosts_path.read_bytes()
    for enc in ("utf-8-sig", "utf-8", "cp1251", "latin-1"):
        try:
            text = raw_bytes.decode(enc)
            break
        except UnicodeDecodeError:
            continue
    else:
        text = raw_bytes.decode("utf-8", errors="replace")

    newline = "\r\n" if "\r\n" in text else "\n"
    return text, newline


def _extract_hosts_from_line(line: str) -> list[str]:
    """Extract target hostnames from an active (uncommented) hosts line."""
    stripped = line.strip()
    if not stripped or stripped.startswith("#"):
        return []
    code_part = stripped.split("#", 1)[0].strip()
    parts = code_part.split()
    if len(parts) < 2:
        return []
    return [h.lower() for h in parts[1:]]


def inspect_hosts(
    hosts_path: Path = HOSTS_PATH,
    known_domains: Iterable[str] = DEFAULT_SPOTIFY_DOMAINS,
) -> HostsStatus:
    """Inspect current Spotify fix state without modifying the file."""
    if not hosts_path.exists():
        return HostsStatus(exists=False, active_ip=None, block_domains=[], external_spotify_lines=[])

    text, _ = _read_hosts_text(hosts_path)
    lines = text.splitlines()
    known_set = {d.strip().lower() for d in known_domains if d.strip()}

    in_block = False
    block_domains: list[str] = []
    block_ips: list[str] = []
    external_lines: list[str] = []

    for line in lines:
        stripped = line.strip()
        if stripped == MARKER_START:
            in_block = True
            continue
        if stripped == MARKER_END:
            in_block = False
            continue

        if in_block:
            if stripped and not stripped.startswith("#"):
                parts = stripped.split("#", 1)[0].split()
                if len(parts) >= 2:
                    block_ips.append(parts[0])
                    block_domains.extend(parts[1:])
        else:
            hosts_in_line = _extract_hosts_from_line(line)
            if any(h in known_set or h.endswith(".spotify.com") or h.endswith(".spotifycdn.com") for h in hosts_in_line):
                external_lines.append(stripped)

    active_ip = block_ips[0] if block_ips else None
    return HostsStatus(
        exists=True,
        active_ip=active_ip,
        block_domains=block_domains,
        external_spotify_lines=external_lines,
    )


def ensure_hosts_backup(hosts_path: Path = HOSTS_PATH, fallback_dir: Path | None = None) -> Path | None:
    """Create hosts.bak once before first modification (never overwrites existing clean backup)."""
    if not hosts_path.exists():
        return None

    primary_bak = hosts_path.with_name("hosts.bak")
    if primary_bak.exists():
        return primary_bak

    try:
        shutil.copy2(hosts_path, primary_bak)
        return primary_bak
    except OSError:
        pass

    target_dir = fallback_dir or get_app_dir()
    secondary_bak = target_dir / "hosts.bak"
    if not secondary_bak.exists():
        secondary_bak.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(hosts_path, secondary_bak)
    return secondary_bak


def build_updated_hosts_content(
    original_text: str,
    ip_address: str | None,
    domains: Iterable[str],
    newline: str = "\r\n",
    comment_external_spotify: bool = True,
) -> tuple[str, int]:
    """Produce updated hosts content while strictly preserving all non-Spotify lines.

    When `ip_address` is provided, writes/replaces the isolated marker block and comments out
    any conflicting external Spotify entries with `# [old-spotify] `.
    When `ip_address` is None, removes the isolated marker block cleanly.
    Returns (new_content, count_of_commented_conflicting_lines).
    """
    clean_domains = []
    seen = set()
    for d in domains:
        dom = d.strip().lower()
        if dom and dom not in seen:
            seen.add(dom)
            clean_domains.append(dom)

    spotify_domain_set = set(DEFAULT_SPOTIFY_DOMAINS) | seen

    raw_lines = original_text.splitlines()
    preserved_lines: list[str] = []
    in_block = False
    commented_conflicts = 0

    for line in raw_lines:
        stripped = line.strip()
        if stripped == MARKER_START:
            in_block = True
            continue
        if stripped == MARKER_END:
            in_block = False
            continue
        if in_block:
            continue

        if comment_external_spotify and ip_address is not None:
            hosts_in_line = _extract_hosts_from_line(line)
            is_spotify_conflict = any(
                h in spotify_domain_set or h.endswith(".spotify.com") or h.endswith(".spotifycdn.com")
                for h in hosts_in_line
            )
            if is_spotify_conflict and not stripped.startswith(OLD_SPOTIFY_PREFIX.strip()):
                preserved_lines.append(f"{OLD_SPOTIFY_PREFIX}{line}")
                commented_conflicts += 1
                continue

        preserved_lines.append(line)

    # Trim trailing blank lines only around our appended block to keep file tidy
    while preserved_lines and preserved_lines[-1] == "":
        preserved_lines.pop()

    if ip_address is not None and clean_domains:
        if preserved_lines:
            preserved_lines.append("")
        preserved_lines.append(MARKER_START)
        for dom in clean_domains:
            preserved_lines.append(f"{ip_address} {dom}")
        preserved_lines.append(MARKER_END)

    if not preserved_lines:
        return "", commented_conflicts

    return newline.join(preserved_lines) + newline, commented_conflicts


def flush_dns_cache() -> tuple[bool, str]:
    """Execute `ipconfig /flushdns` silently without showing a console window."""
    creationflags = getattr(subprocess, "CREATE_NO_WINDOW", 0x08000000)
    try:
        proc = subprocess.run(
            ["ipconfig", "/flushdns"],
            capture_output=True,
            text=True,
            timeout=10,
            creationflags=creationflags,
        )
        if proc.returncode == 0:
            return True, "Кэш DNS успешно очищен (ipconfig /flushdns)"
        err = (proc.stderr or proc.stdout or "").strip()
        return False, f"ipconfig /flushdns вернул код {proc.returncode}: {err}"
    except Exception as exc:
        return False, f"Не удалось выполнить flushdns: {exc}"


def apply_spotify_hosts(
    ip_address: str,
    domains: Iterable[str],
    hosts_path: Path = HOSTS_PATH,
    flush_dns: bool = True,
) -> tuple[bool, str]:
    """Safely write Spotify marker block into hosts, backing up first and flushing DNS."""
    domain_list = [d.strip() for d in domains if d.strip()]
    if not domain_list:
        return False, "Не выбрано ни одного домена Spotify для записи."

    bak_path = ensure_hosts_backup(hosts_path)
    original_text, newline = _read_hosts_text(hosts_path)
    new_text, conflict_count = build_updated_hosts_content(
        original_text=original_text,
        ip_address=ip_address,
        domains=domain_list,
        newline=newline,
        comment_external_spotify=True,
    )

    hosts_path.parent.mkdir(parents=True, exist_ok=True)
    hosts_path.write_text(new_text, encoding="utf-8", newline="")

    dns_msg = ""
    if flush_dns:
        _, dns_msg = flush_dns_cache()

    parts = [f"IP {ip_address} записан в hosts ({len(domain_list)} доменов)."]
    if bak_path:
        parts.append(f"Бэкап: {bak_path.name}.")
    if conflict_count:
        parts.append(f"Закомментировано старых записей Spotify: {conflict_count}.")
    if dns_msg:
        parts.append(dns_msg + ".")
    return True, " ".join(parts)


def clear_spotify_hosts(
    hosts_path: Path = HOSTS_PATH,
    flush_dns: bool = True,
) -> tuple[bool, str]:
    """Remove only the isolated Spotify marker block from hosts and flush DNS."""
    if not hosts_path.exists():
        return True, "Файл hosts не найден, очистка не требуется."

    ensure_hosts_backup(hosts_path)
    original_text, newline = _read_hosts_text(hosts_path)
    new_text, _ = build_updated_hosts_content(
        original_text=original_text,
        ip_address=None,
        domains=(),
        newline=newline,
        comment_external_spotify=False,
    )
    hosts_path.write_text(new_text, encoding="utf-8", newline="")

    dns_msg = ""
    if flush_dns:
        _, dns_msg = flush_dns_cache()

    msg = "Записи блока SPOTIFY-RPC-FIX удалены из hosts."
    if dns_msg:
        msg += f" {dns_msg}."
    return True, msg


def open_hosts_in_editor(hosts_path: Path = HOSTS_PATH) -> tuple[bool, str]:
    """Open Windows hosts file in default text editor (Notepad fallback)."""
    try:
        subprocess.Popen(["notepad.exe", str(hosts_path)])
        return True, f"Открыт файл {hosts_path}"
    except Exception as exc:
        return False, f"Не удалось открыть hosts: {exc}"


class _SHELLEXECUTEINFOW(ctypes.Structure):
    _fields_ = [
        ("cbSize", ctypes.c_ulong),
        ("fMask", ctypes.c_ulong),
        ("hwnd", ctypes.c_void_p),
        ("lpVerb", ctypes.c_wchar_p),
        ("lpFile", ctypes.c_wchar_p),
        ("lpParameters", ctypes.c_wchar_p),
        ("lpDirectory", ctypes.c_wchar_p),
        ("nShow", ctypes.c_int),
        ("hInstApp", ctypes.c_void_p),
        ("lpIDList", ctypes.c_void_p),
        ("lpClass", ctypes.c_wchar_p),
        ("hkeyClass", ctypes.c_void_p),
        ("dwHotKey", ctypes.c_ulong),
        ("hIconOrMonitor", ctypes.c_void_p),
        ("hProcess", ctypes.c_void_p),
    ]


def _build_elevation_command_args(extra_args: list[str]) -> str:
    """Build Windows ShellExecuteW lpParameters string for script or frozen exe."""
    if getattr(sys, "frozen", False):
        args = extra_args
    else:
        script_path = str(Path(sys.argv[0]).resolve())
        args = [script_path, *extra_args]
    return subprocess.list2cmdline(args)


def relaunch_as_admin() -> bool:
    """Request UAC elevation to relaunch the GUI as Administrator."""
    params = _build_elevation_command_args([])
    ret = ctypes.windll.shell32.ShellExecuteW(None, "runas", sys.executable, params, None, 1)
    return int(ret) > 32


def run_elevated_hosts_action(
    action: str,
    ip_address: str | None = None,
    domains: list[str] | None = None,
    timeout_sec: float = 45.0,
) -> tuple[bool, str]:
    """Execute apply/clear hosts operation via UAC-elevated helper invocation of this app.

    Uses ShellExecuteExW with SEE_MASK_NOCLOSEPROCESS so UAC cancellation and child exit
    are detected immediately without hanging or crashing.
    """
    see_mask_nocloseprocess = 0x00000040
    error_cancelled = 1223
    wait_object_0 = 0x00000000

    with tempfile.TemporaryDirectory(prefix="spotify_rpc_fix_") as tmp_dir:
        tmp = Path(tmp_dir)
        payload_path = tmp / "payload.json"
        result_path = tmp / "result.json"
        payload = {
            "action": action,
            "ip": ip_address,
            "domains": domains or [],
            "result_path": str(result_path),
        }
        payload_path.write_text(json.dumps(payload, ensure_ascii=False), encoding="utf-8")

        params = _build_elevation_command_args(["--elevated-task", str(payload_path)])
        sei = _SHELLEXECUTEINFOW()
        sei.cbSize = ctypes.sizeof(_SHELLEXECUTEINFOW)
        sei.fMask = see_mask_nocloseprocess
        sei.hwnd = None
        sei.lpVerb = "runas"
        sei.lpFile = sys.executable
        sei.lpParameters = params
        sei.lpDirectory = None
        sei.nShow = 0

        shell32 = ctypes.WinDLL("shell32", use_last_error=True)
        kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
        shell32.ShellExecuteExW.argtypes = [ctypes.POINTER(_SHELLEXECUTEINFOW)]
        shell32.ShellExecuteExW.restype = ctypes.c_bool

        ok_launch = shell32.ShellExecuteExW(ctypes.byref(sei))
        if not ok_launch:
            err_code = ctypes.get_last_error()
            if err_code == error_cancelled:
                return False, "Запрос прав администратора (UAC) отменён пользователем."
            return False, f"Не удалось запустить elevated-процесс (код Win32: {err_code})."

        h_proc = sei.hProcess
        try:
            deadline = time.monotonic() + timeout_sec
            while time.monotonic() < deadline:
                if result_path.exists():
                    try:
                        data = json.loads(result_path.read_text(encoding="utf-8"))
                        return bool(data.get("ok", False)), str(data.get("message", ""))
                    except Exception:
                        pass
                if h_proc:
                    wait_res = kernel32.WaitForSingleObject(ctypes.c_void_p(h_proc), 100)
                    if wait_res == wait_object_0:
                        # Process exited; give filesystem a brief moment to flush result_path
                        if result_path.exists():
                            try:
                                data = json.loads(result_path.read_text(encoding="utf-8"))
                                return bool(data.get("ok", False)), str(data.get("message", ""))
                            except Exception:
                                pass
                        return False, "Повышенный процесс завершился без отчёта."
                else:
                    time.sleep(0.1)
        finally:
            if h_proc:
                kernel32.CloseHandle(ctypes.c_void_p(h_proc))

        return False, "Превышено время ожидания elevated-процесса UAC."


def handle_elevated_task_cli(payload_file: str) -> int:
    """Run inside the UAC-elevated child process, perform hosts change, write JSON result."""
    payload_path = Path(payload_file)
    result_path: Path | None = None
    try:
        payload = json.loads(payload_path.read_text(encoding="utf-8"))
        result_path = Path(payload["result_path"])
        action = payload.get("action")
        if action == "apply":
            ok, msg = apply_spotify_hosts(
                ip_address=str(payload["ip"]),
                domains=list(payload.get("domains", [])),
            )
        elif action == "clear":
            ok, msg = clear_spotify_hosts()
        else:
            ok, msg = False, f"Неизвестное действие: {action}"
    except Exception as exc:
        ok, msg = False, f"Ошибка elevated-задачи: {exc}"

    if result_path is not None:
        result_path.write_text(
            json.dumps({"ok": ok, "message": msg}, ensure_ascii=False),
            encoding="utf-8",
        )
    return 0 if ok else 1

