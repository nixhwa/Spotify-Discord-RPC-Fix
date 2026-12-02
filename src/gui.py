"""Modern dark Spotify-themed PySide6 desktop GUI for Spotify Discord RPC Fix."""

from __future__ import annotations

import ctypes
import re
import sys
from datetime import datetime
from typing import Callable

from PySide6.QtCore import QObject, Qt, QThread, Signal
from PySide6.QtGui import QColor, QFont, QIcon, QPixmap
from PySide6.QtWidgets import (
    QAbstractItemView,
    QApplication,
    QCheckBox,
    QFrame,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QLineEdit,
    QMainWindow,
    QMessageBox,
    QPlainTextEdit,
    QProgressBar,
    QPushButton,
    QScrollArea,
    QTableWidget,
    QTableWidgetItem,
    QTabWidget,
    QVBoxLayout,
    QWidget,
)

from src.config import (
    APP_NAME,
    APP_VERSION,
    DEFAULT_SPOTIFY_DOMAINS,
    PALETTE,
    get_resource_path,
    load_domain_settings,
    save_domain_settings,
)
from src.hosts_manager import (
    apply_spotify_hosts,
    clear_spotify_hosts,
    inspect_hosts,
    is_admin,
    open_hosts_in_editor,
    relaunch_as_admin,
    run_elevated_hosts_action,
)
from src.ip_scanner import (
    CandidateIP,
    CheckStatus,
    IPCheckResult,
    fetch_doh_candidates,
    is_valid_public_ipv4,
    scan_candidates,
    verify_ip_three_stage,
)
from src.spotify_process import restart_spotify

DOMAIN_REGEX = re.compile(r"^(?=.{3,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$")


def apply_windows_dark_titlebar(hwnd: int) -> None:
    """Enable dark window frame on Windows 10/11 via DwmSetWindowAttribute."""
    try:
        dwmapi = ctypes.windll.dwmapi
        value = ctypes.c_int(1)
        # 20 = DWMWA_USE_IMMUTABLE_DARK_MODE (Win 11 / Win 10 20H1+), 19 = older Win 10
        for attr in (20, 19):
            res = dwmapi.DwmSetWindowAttribute(
                ctypes.c_void_p(hwnd),
                ctypes.c_uint(attr),
                ctypes.byref(value),
                ctypes.sizeof(value),
            )
            if res == 0:
                break
    except Exception:
        pass


class ScanWorker(QObject):
    """Background worker for DoH candidate discovery and 3-stage IP verification."""

    log_message = Signal(str)
    status_text = Signal(str)
    candidates_ready = Signal(list)
    progress_updated = Signal(int, int, object)
    finished = Signal(list, bool)

    def __init__(self, manual_ip: str | None = None) -> None:
        super().__init__()
        self.manual_ip = manual_ip
        self._stop_requested = False

    def stop(self) -> None:
        self._stop_requested = True

    def run(self) -> None:
        try:
            if self.manual_ip:
                ip = self.manual_ip.strip()
                self.status_text.emit(f"Проверка IP {ip}...")
                self.log_message.emit(f"Запущена ручная 3-этапная проверка IP: {ip}")
                res = verify_ip_three_stage(ip, source="Вручную")
                self.progress_updated.emit(1, 1, res)
                self.finished.emit([res], False)
                return

            self.status_text.emit("Поиск кандидатов (встроенная база + DoH Cloudflare/Google)...")
            self.log_message.emit("Поиск кандидатов IPv4 через встроенную базу SNI и DoH...")
            candidates: list[CandidateIP] = fetch_doh_candidates(log_cb=self.log_message.emit)
            self.candidates_ready.emit(candidates)

            if self._stop_requested:
                self.finished.emit([], True)
                return

            total = len(candidates)
            self.log_message.emit(f"Найдено уникальных IPv4-кандидатов: {total}. Начинаем 3-этапную проверку...")
            self.status_text.emit(f"Проверка 0 / {total}...")

            def on_progress(done: int, tot: int, res: IPCheckResult) -> None:
                self.progress_updated.emit(done, tot, res)
                self.status_text.emit(f"Проверено {done} / {tot}: {res.ip} ({res.status_label})")

            results = scan_candidates(
                candidates,
                on_progress=on_progress,
                should_stop=lambda: self._stop_requested,
                max_workers=8,
            )
            self.finished.emit(results, self._stop_requested)
        except Exception as exc:
            self.log_message.emit(f"Ошибка сканирования: {exc}")
            self.finished.emit([], False)


class TaskWorker(QObject):
    """Generic background worker for elevated hosts actions or Spotify restart."""

    finished = Signal(bool, str)

    def __init__(self, fn: Callable[[], tuple[bool, str]]) -> None:
        super().__init__()
        self._fn = fn

    def run(self) -> None:
        try:
            ok, msg = self._fn()
        except Exception as exc:
            ok, msg = False, str(exc)
        self.finished.emit(ok, msg)


class SpotifyFixWindow(QMainWindow):
    """Main application window styled in Spotify dark aesthetic."""

    def __init__(self) -> None:
        super().__init__()
        self.setWindowTitle(f"{APP_NAME} v{APP_VERSION}")
        self.resize(1060, 740)
        self.setMinimumSize(940, 640)

        icon_path = get_resource_path("assets/icon.ico")
        if icon_path.exists():
            self.setWindowIcon(QIcon(str(icon_path)))

        self._admin_mode = is_admin()
        settings = load_domain_settings()
        self._domains_map: dict[str, bool] = settings["domains"]
        self._custom_domains: list[str] = settings["custom_domains"]
        self._domain_checkboxes: dict[str, QCheckBox] = {}

        self._results_by_ip: dict[str, IPCheckResult] = {}
        self._scan_thread: QThread | None = None
        self._scan_worker: ScanWorker | None = None
        self._task_thread: QThread | None = None
        self._task_worker: TaskWorker | None = None
        self._is_scanning = False

        self._build_ui()
        self._apply_stylesheet()
        self._refresh_hosts_status()
        self._rebuild_domains_list()

        mode_str = "Администратор" if self._admin_mode else "Обычный режим (при записи будет вызван UAC)"
        self._append_log(f"Приложение готово к работе. Права: {mode_str}.")

    def showEvent(self, event) -> None:  # type: ignore[override]
        super().showEvent(event)
        apply_windows_dark_titlebar(int(self.winId()))

    def closeEvent(self, event) -> None:  # type: ignore[override]
        if self._scan_worker is not None:
            self._scan_worker.stop()
        if self._scan_thread is not None and self._scan_thread.isRunning():
            self._scan_thread.quit()
            self._scan_thread.wait(1500)
        if self._task_thread is not None and self._task_thread.isRunning():
            self._task_thread.quit()
            self._task_thread.wait(1500)
        super().closeEvent(event)

    def _build_ui(self) -> None:
        central = QWidget()
        central.setObjectName("CentralRoot")
        self.setCentralWidget(central)

        root = QVBoxLayout(central)
        root.setContentsMargins(18, 16, 18, 16)
        root.setSpacing(12)

        # 1. Header Panel
        header = QFrame()
        header.setObjectName("CardFrame")
        header_layout = QHBoxLayout(header)
        header_layout.setContentsMargins(16, 12, 16, 12)
        header_layout.setSpacing(12)

        logo_label = QLabel()
        logo_png = get_resource_path("assets/icon.png")
        if logo_png.exists():
            pix = QPixmap(str(logo_png)).scaled(
                40, 40, Qt.AspectRatioMode.KeepAspectRatio, Qt.TransformationMode.SmoothTransformation
            )
            logo_label.setPixmap(pix)
        logo_label.setFixedSize(40, 40)

        title_col = QVBoxLayout()
        title_col.setSpacing(2)
        title_lbl = QLabel(APP_NAME)
        title_lbl.setObjectName("AppTitle")
        subtitle_lbl = QLabel("Поиск рабочих IPv4 без геоблока и безопасная настройка hosts для Spotify & Discord RPC")
        subtitle_lbl.setObjectName("AppSubtitle")
        title_col.addWidget(title_lbl)
        title_col.addWidget(subtitle_lbl)

        self.hosts_badge = QLabel("Записи Spotify не найдены")
        self.hosts_badge.setObjectName("StatusPillNeutral")
        self.hosts_badge.setAlignment(Qt.AlignmentFlag.AlignCenter)

        self.admin_btn = QPushButton()
        self.admin_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        if self._admin_mode:
            self.admin_btn.setText("Администратор")
            self.admin_btn.setObjectName("AdminPillOk")
            self.admin_btn.setEnabled(False)
        else:
            self.admin_btn.setText("Обычный режим · Повысить права")
            self.admin_btn.setObjectName("AdminPillWarn")
            self.admin_btn.setToolTip("Перезапустить приложение с правами администратора (UAC)")
            self.admin_btn.clicked.connect(self._on_relaunch_admin)

        header_layout.addWidget(logo_label)
        header_layout.addLayout(title_col, 1)
        header_layout.addWidget(self.hosts_badge)
        header_layout.addWidget(self.admin_btn)
        root.addWidget(header)

        # 2. Scan Controls Card
        scan_card = QFrame()
        scan_card.setObjectName("CardFrame")
        scan_layout = QVBoxLayout(scan_card)
        scan_layout.setContentsMargins(16, 14, 16, 12)
        scan_layout.setSpacing(10)

        top_controls = QHBoxLayout()
        top_controls.setSpacing(10)

        self.scan_btn = QPushButton("Найти и проверить IP")
        self.scan_btn.setObjectName("PrimaryButton")
        self.scan_btn.setMinimumHeight(40)
        self.scan_btn.setMinimumWidth(220)
        self.scan_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.scan_btn.clicked.connect(self._on_scan_clicked)

        manual_divider = QFrame()
        manual_divider.setFrameShape(QFrame.Shape.VLine)
        manual_divider.setObjectName("VerticalDivider")

        self.manual_ip_input = QLineEdit()
        self.manual_ip_input.setObjectName("DarkInput")
        self.manual_ip_input.setPlaceholderText("Свой IPv4-адрес (например: 188.130.251.99)")
        self.manual_ip_input.setMinimumHeight(38)
        self.manual_ip_input.returnPressed.connect(self._on_check_manual_ip)

        self.manual_check_btn = QPushButton("Проверить свой IP")
        self.manual_check_btn.setObjectName("SecondaryButton")
        self.manual_check_btn.setMinimumHeight(38)
        self.manual_check_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.manual_check_btn.clicked.connect(self._on_check_manual_ip)

        top_controls.addWidget(self.scan_btn)
        top_controls.addWidget(manual_divider)
        top_controls.addWidget(self.manual_ip_input, 1)
        top_controls.addWidget(self.manual_check_btn)
        scan_layout.addLayout(top_controls)

        progress_row = QHBoxLayout()
        progress_row.setSpacing(12)
        self.progress_bar = QProgressBar()
        self.progress_bar.setObjectName("SpotifyProgress")
        self.progress_bar.setRange(0, 100)
        self.progress_bar.setValue(0)
        self.progress_bar.setTextVisible(False)
        self.progress_bar.setFixedHeight(6)

        self.progress_label = QLabel("Нажмите «Найти и проверить IP» для запуска 3-этапной проверки")
        self.progress_label.setObjectName("MutedText")
        self.progress_label.setMinimumWidth(340)

        progress_row.addWidget(self.progress_bar, 1)
        progress_row.addWidget(self.progress_label)
        scan_layout.addLayout(progress_row)
        root.addWidget(scan_card)

        # 3. Main Tabs: Results Table & Domains Settings
        self.tabs = QTabWidget()
        self.tabs.setObjectName("MainTabs")

        # Tab 1: Results Table
        results_tab = QWidget()
        results_layout = QVBoxLayout(results_tab)
        results_layout.setContentsMargins(0, 8, 0, 0)
        results_layout.setSpacing(6)

        self.results_table = QTableWidget(0, 5)
        self.results_table.setObjectName("ResultsTable")
        self.results_table.setHorizontalHeaderLabels([
            "IP-адрес",
            "Пинг",
            "TLS / SNI",
            "Spotify API (без 403)",
            "Итоговый статус",
        ])
        self.results_table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.results_table.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
        self.results_table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.results_table.setAlternatingRowColors(False)
        self.results_table.setShowGrid(False)
        self.results_table.verticalHeader().setVisible(False)
        self.results_table.verticalHeader().setDefaultSectionSize(38)
        self.results_table.setFocusPolicy(Qt.FocusPolicy.NoFocus)

        header_view = self.results_table.horizontalHeader()
        header_view.setSectionResizeMode(0, QHeaderView.ResizeMode.Stretch)
        header_view.setSectionResizeMode(1, QHeaderView.ResizeMode.ResizeToContents)
        header_view.setSectionResizeMode(2, QHeaderView.ResizeMode.Stretch)
        header_view.setSectionResizeMode(3, QHeaderView.ResizeMode.Stretch)
        header_view.setSectionResizeMode(4, QHeaderView.ResizeMode.ResizeToContents)
        self.results_table.itemSelectionChanged.connect(self._on_table_selection_changed)

        results_layout.addWidget(self.results_table)
        self.tabs.addTab(results_tab, "Результаты проверки IP")

        # Tab 2: Domains Panel
        domains_tab = QWidget()
        domains_layout = QVBoxLayout(domains_tab)
        domains_layout.setContentsMargins(0, 8, 0, 0)
        domains_layout.setSpacing(10)

        dom_toolbar = QHBoxLayout()
        dom_toolbar.setSpacing(8)
        self.domain_input = QLineEdit()
        self.domain_input.setObjectName("DarkInput")
        self.domain_input.setPlaceholderText("Добавить свой домен (например: audio-ak-spotify-com.akamaized.net)")
        self.domain_input.setMinimumHeight(34)
        self.domain_input.returnPressed.connect(self._on_add_domain)

        add_dom_btn = QPushButton("Добавить домен")
        add_dom_btn.setObjectName("SecondaryButton")
        add_dom_btn.setMinimumHeight(34)
        add_dom_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        add_dom_btn.clicked.connect(self._on_add_domain)

        enable_all_btn = QPushButton("Включить все")
        enable_all_btn.setObjectName("GhostButton")
        enable_all_btn.setMinimumHeight(34)
        enable_all_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        enable_all_btn.clicked.connect(self._on_enable_all_domains)

        reset_dom_btn = QPushButton("Сбросить по умолчанию")
        reset_dom_btn.setObjectName("GhostButton")
        reset_dom_btn.setMinimumHeight(34)
        reset_dom_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        reset_dom_btn.clicked.connect(self._on_reset_domains)

        dom_toolbar.addWidget(self.domain_input, 1)
        dom_toolbar.addWidget(add_dom_btn)
        dom_toolbar.addWidget(enable_all_btn)
        dom_toolbar.addWidget(reset_dom_btn)
        domains_layout.addLayout(dom_toolbar)

        scroll = QScrollArea()
        scroll.setObjectName("DomainScroll")
        scroll.setWidgetResizable(True)
        self._domain_container = QWidget()
        self._domain_container.setObjectName("DomainListContainer")
        self._domain_list_layout = QVBoxLayout(self._domain_container)
        self._domain_list_layout.setContentsMargins(10, 10, 10, 10)
        self._domain_list_layout.setSpacing(6)
        scroll.setWidget(self._domain_container)
        domains_layout.addWidget(scroll, 1)

        self.tabs.addTab(domains_tab, f"Домены Spotify ({len(self._domains_map)})")
        root.addWidget(self.tabs, 1)

        # 4. Hosts & Utilities Action Card
        actions_card = QFrame()
        actions_card.setObjectName("CardFrame")
        actions_layout = QHBoxLayout(actions_card)
        actions_layout.setContentsMargins(16, 12, 16, 12)
        actions_layout.setSpacing(10)

        self.apply_btn = QPushButton("Применить выбранный IP в hosts")
        self.apply_btn.setObjectName("PrimaryButton")
        self.apply_btn.setMinimumHeight(38)
        self.apply_btn.setEnabled(False)
        self.apply_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.apply_btn.clicked.connect(self._on_apply_hosts)

        self.clear_btn = QPushButton("Очистить записи Spotify из hosts")
        self.clear_btn.setObjectName("DangerOutlineButton")
        self.clear_btn.setMinimumHeight(38)
        self.clear_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.clear_btn.clicked.connect(self._on_clear_hosts)

        self.open_hosts_btn = QPushButton("Открыть файл hosts")
        self.open_hosts_btn.setObjectName("SecondaryButton")
        self.open_hosts_btn.setMinimumHeight(38)
        self.open_hosts_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.open_hosts_btn.clicked.connect(self._on_open_hosts)

        self.restart_spotify_btn = QPushButton("Перезапустить Spotify")
        self.restart_spotify_btn.setObjectName("SecondaryButton")
        self.restart_spotify_btn.setMinimumHeight(38)
        self.restart_spotify_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.restart_spotify_btn.clicked.connect(self._on_restart_spotify)

        actions_layout.addWidget(self.apply_btn, 2)
        actions_layout.addWidget(self.clear_btn, 2)
        actions_layout.addWidget(self.open_hosts_btn, 1)
        actions_layout.addWidget(self.restart_spotify_btn, 1)
        root.addWidget(actions_card)

        # 5. Compact Activity Log Card
        log_card = QFrame()
        log_card.setObjectName("CardFrame")
        log_layout = QVBoxLayout(log_card)
        log_layout.setContentsMargins(14, 10, 14, 10)
        log_layout.setSpacing(6)

        log_header = QHBoxLayout()
        log_title = QLabel("Журнал действий")
        log_title.setObjectName("SectionLabel")
        clear_log_btn = QPushButton("Очистить")
        clear_log_btn.setObjectName("LinkButton")
        clear_log_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        clear_log_btn.clicked.connect(lambda: self.log_view.clear())
        log_header.addWidget(log_title)
        log_header.addStretch(1)
        log_header.addWidget(clear_log_btn)

        self.log_view = QPlainTextEdit()
        self.log_view.setObjectName("LogBox")
        self.log_view.setReadOnly(True)
        self.log_view.setMaximumHeight(110)
        self.log_view.setMinimumHeight(88)
        log_font = QFont("Consolas", 9)
        self.log_view.setFont(log_font)

        log_layout.addLayout(log_header)
        log_layout.addWidget(self.log_view)
        root.addWidget(log_card)

    def _apply_stylesheet(self) -> None:
        p = PALETTE
        self.setStyleSheet(
            f"""
            QWidget#CentralRoot {{
                background-color: {p["bg_main"]};
                color: {p["text_primary"]};
                font-family: "Segoe UI", Arial, sans-serif;
                font-size: 13px;
            }}
            QFrame#CardFrame {{
                background-color: {p["bg_card"]};
                border: 1px solid {p["border"]};
                border-radius: 12px;
            }}
            QLabel#AppTitle {{
                color: {p["text_primary"]};
                font-size: 18px;
                font-weight: 700;
            }}
            QLabel#AppSubtitle {{
                color: {p["text_secondary"]};
                font-size: 12px;
            }}
            QLabel#SectionLabel {{
                color: {p["text_secondary"]};
                font-size: 12px;
                font-weight: 600;
            }}
            QLabel#MutedText {{
                color: {p["text_secondary"]};
                font-size: 12px;
            }}
            QLabel#StatusPillActive {{
                background-color: rgba(29, 185, 84, 0.16);
                color: {p["status_green"]};
                border: 1px solid rgba(29, 185, 84, 0.45);
                border-radius: 14px;
                padding: 5px 12px;
                font-size: 12px;
                font-weight: 600;
            }}
            QLabel#StatusPillWarn {{
                background-color: rgba(245, 155, 35, 0.16);
                color: {p["status_yellow"]};
                border: 1px solid rgba(245, 155, 35, 0.45);
                border-radius: 14px;
                padding: 5px 12px;
                font-size: 12px;
                font-weight: 600;
            }}
            QLabel#StatusPillNeutral {{
                background-color: {p["bg_elevated"]};
                color: {p["text_secondary"]};
                border: 1px solid {p["border"]};
                border-radius: 14px;
                padding: 5px 12px;
                font-size: 12px;
                font-weight: 600;
            }}
            QPushButton#AdminPillOk {{
                background-color: rgba(29, 185, 84, 0.15);
                color: {p["status_green"]};
                border: 1px solid rgba(29, 185, 84, 0.4);
                border-radius: 14px;
                padding: 5px 12px;
                font-size: 12px;
                font-weight: 600;
            }}
            QPushButton#AdminPillWarn {{
                background-color: rgba(245, 155, 35, 0.15);
                color: {p["status_yellow"]};
                border: 1px solid rgba(245, 155, 35, 0.45);
                border-radius: 14px;
                padding: 5px 12px;
                font-size: 12px;
                font-weight: 600;
            }}
            QPushButton#AdminPillWarn:hover {{
                background-color: rgba(245, 155, 35, 0.25);
            }}
            QPushButton#PrimaryButton {{
                background-color: {p["accent"]};
                color: #000000;
                border: none;
                border-radius: 19px;
                padding: 8px 18px;
                font-size: 13px;
                font-weight: 700;
            }}
            QPushButton#PrimaryButton:hover {{
                background-color: {p["accent_hover"]};
            }}
            QPushButton#PrimaryButton:pressed {{
                background-color: {p["accent_pressed"]};
            }}
            QPushButton#PrimaryButton:disabled {{
                background-color: #2A2A2A;
                color: {p["text_muted"]};
            }}
            QPushButton#SecondaryButton {{
                background-color: {p["bg_elevated"]};
                color: {p["text_primary"]};
                border: 1px solid #383838;
                border-radius: 18px;
                padding: 7px 14px;
                font-size: 12px;
                font-weight: 600;
            }}
            QPushButton#SecondaryButton:hover {{
                background-color: {p["bg_hover"]};
                border-color: #505050;
            }}
            QPushButton#SecondaryButton:disabled {{
                color: {p["text_muted"]};
            }}
            QPushButton#GhostButton {{
                background-color: transparent;
                color: {p["text_secondary"]};
                border: 1px solid {p["border"]};
                border-radius: 16px;
                padding: 6px 12px;
                font-size: 12px;
            }}
            QPushButton#GhostButton:hover {{
                color: {p["text_primary"]};
                background-color: {p["bg_elevated"]};
            }}
            QPushButton#DangerOutlineButton {{
                background-color: transparent;
                color: #FF6B78;
                border: 1px solid rgba(233, 20, 41, 0.55);
                border-radius: 19px;
                padding: 8px 16px;
                font-size: 12px;
                font-weight: 600;
            }}
            QPushButton#DangerOutlineButton:hover {{
                background-color: rgba(233, 20, 41, 0.16);
                border-color: {p["status_red"]};
                color: #FFFFFF;
            }}
            QPushButton#DangerOutlineButton:disabled {{
                color: {p["text_muted"]};
                border-color: {p["border"]};
            }}
            QPushButton#LinkButton {{
                background: transparent;
                border: none;
                color: {p["text_secondary"]};
                font-size: 11px;
                padding: 2px 6px;
            }}
            QPushButton#LinkButton:hover {{
                color: {p["text_primary"]};
            }}
            QFrame#VerticalDivider {{
                color: {p["border"]};
                max-width: 1px;
            }}
            QLineEdit#DarkInput {{
                background-color: {p["bg_elevated"]};
                color: {p["text_primary"]};
                border: 1px solid #363636;
                border-radius: 10px;
                padding: 6px 12px;
                font-size: 13px;
            }}
            QLineEdit#DarkInput:focus {{
                border-color: {p["accent"]};
            }}
            QProgressBar#SpotifyProgress {{
                background-color: {p["bg_elevated"]};
                border: none;
                border-radius: 3px;
            }}
            QProgressBar#SpotifyProgress::chunk {{
                background-color: {p["accent"]};
                border-radius: 3px;
            }}
            QTabWidget#MainTabs::pane {{
                background-color: {p["bg_card"]};
                border: 1px solid {p["border"]};
                border-radius: 12px;
                padding: 8px;
                top: -1px;
            }}
            QTabBar::tab {{
                background-color: {p["bg_card"]};
                color: {p["text_secondary"]};
                border: 1px solid {p["border"]};
                border-bottom: none;
                border-top-left-radius: 8px;
                border-top-right-radius: 8px;
                padding: 8px 18px;
                margin-right: 4px;
                font-weight: 600;
                font-size: 12px;
            }}
            QTabBar::tab:selected {{
                background-color: {p["bg_elevated"]};
                color: {p["text_primary"]};
                border-bottom: 2px solid {p["accent"]};
            }}
            QTabBar::tab:hover:!selected {{
                color: {p["text_primary"]};
            }}
            QTableWidget#ResultsTable {{
                background-color: {p["bg_card"]};
                color: {p["text_primary"]};
                border: none;
                outline: 0;
                selection-background-color: rgba(29, 185, 84, 0.20);
                selection-color: {p["text_primary"]};
            }}
            QTableWidget#ResultsTable::item {{
                padding: 6px 10px;
                border-bottom: 1px solid #222222;
            }}
            QTableWidget#ResultsTable::item:selected {{
                background-color: rgba(29, 185, 84, 0.20);
            }}
            QHeaderView::section {{
                background-color: {p["bg_elevated"]};
                color: {p["text_secondary"]};
                border: none;
                border-bottom: 1px solid {p["border"]};
                padding: 8px 10px;
                font-size: 12px;
                font-weight: 600;
            }}
            QScrollArea#DomainScroll {{
                background-color: {p["bg_card"]};
                border: none;
            }}
            QWidget#DomainListContainer {{
                background-color: {p["bg_card"]};
            }}
            QCheckBox {{
                color: {p["text_primary"]};
                spacing: 8px;
                font-size: 13px;
            }}
            QCheckBox::indicator {{
                width: 17px;
                height: 17px;
                border-radius: 4px;
                border: 1px solid #4A4A4A;
                background-color: {p["bg_elevated"]};
            }}
            QCheckBox::indicator:checked {{
                background-color: {p["accent"]};
                border-color: {p["accent"]};
            }}
            QPlainTextEdit#LogBox {{
                background-color: #101010;
                color: {p["text_secondary"]};
                border: 1px solid #262626;
                border-radius: 8px;
                padding: 6px 8px;
            }}
            QScrollBar:vertical {{
                background: {p["bg_card"]};
                width: 8px;
                margin: 0px;
            }}
            QScrollBar::handle:vertical {{
                background: #3A3A3A;
                border-radius: 4px;
                min-height: 24px;
            }}
            QScrollBar::handle:vertical:hover {{
                background: #525252;
            }}
            QScrollBar::add-line:vertical, QScrollBar::sub-line:vertical {{
                height: 0px;
            }}
            QMessageBox {{
                background-color: {p["bg_card"]};
                color: {p["text_primary"]};
            }}
            QMessageBox QLabel {{
                color: {p["text_primary"]};
            }}
            QMessageBox QPushButton {{
                background-color: {p["bg_elevated"]};
                color: {p["text_primary"]};
                border: 1px solid #404040;
                border-radius: 8px;
                padding: 6px 16px;
                min-width: 72px;
            }}
            QMessageBox QPushButton:hover {{
                background-color: {p["bg_hover"]};
            }}
            """
        )

    def _append_log(self, message: str) -> None:
        ts = datetime.now().strftime("%H:%M:%S")
        self.log_view.appendPlainText(f"[{ts}] {message}")

    def _refresh_hosts_status(self) -> None:
        status = inspect_hosts(known_domains=self._domains_map.keys())
        self.hosts_badge.setText(status.summary_text)
        if status.active_ip:
            self.hosts_badge.setObjectName("StatusPillActive")
        elif status.external_spotify_lines:
            self.hosts_badge.setObjectName("StatusPillWarn")
        else:
            self.hosts_badge.setObjectName("StatusPillNeutral")
        self.hosts_badge.style().unpolish(self.hosts_badge)
        self.hosts_badge.style().polish(self.hosts_badge)

    def _rebuild_domains_list(self) -> None:
        while self._domain_list_layout.count():
            item = self._domain_list_layout.takeAt(0)
            widget = item.widget()
            if widget is not None:
                widget.deleteLater()
        self._domain_checkboxes.clear()

        for domain, enabled in self._domains_map.items():
            row = QFrame()
            row.setStyleSheet(
                f"QFrame {{ background-color: {PALETTE['bg_elevated']}; border-radius: 8px; }}"
            )
            row_layout = QHBoxLayout(row)
            row_layout.setContentsMargins(12, 6, 12, 6)

            cb = QCheckBox(domain)
            cb.setChecked(enabled)
            cb.stateChanged.connect(lambda state, d=domain: self._on_domain_toggled(d, state))
            self._domain_checkboxes[domain] = cb
            row_layout.addWidget(cb, 1)

            if domain in self._custom_domains:
                tag = QLabel("Пользовательский")
                tag.setStyleSheet(f"color: {PALETTE['accent']}; font-size: 11px;")
                del_btn = QPushButton("Удалить")
                del_btn.setObjectName("LinkButton")
                del_btn.setCursor(Qt.CursorShape.PointingHandCursor)
                del_btn.clicked.connect(lambda _=False, d=domain: self._on_remove_custom_domain(d))
                row_layout.addWidget(tag)
                row_layout.addWidget(del_btn)
            else:
                tag = QLabel("Базовый")
                tag.setStyleSheet(f"color: {PALETTE['text_muted']}; font-size: 11px;")
                row_layout.addWidget(tag)

            self._domain_list_layout.addWidget(row)

        self._domain_list_layout.addStretch(1)
        self._update_domain_tab_title()

    def _update_domain_tab_title(self) -> None:
        active = sum(1 for v in self._domains_map.values() if v)
        total = len(self._domains_map)
        self.tabs.setTabText(1, f"Домены Spotify ({active}/{total})")

    def _persist_domains(self) -> None:
        save_domain_settings(self._domains_map, self._custom_domains)
        self._update_domain_tab_title()

    def _on_domain_toggled(self, domain: str, state: int) -> None:
        self._domains_map[domain] = state == Qt.CheckState.Checked.value
        self._persist_domains()

    def _on_add_domain(self) -> None:
        raw = self.domain_input.text().strip().lower()
        if not raw:
            return
        if not DOMAIN_REGEX.match(raw):
            QMessageBox.warning(self, "Некорректный домен", f"Введите корректное доменное имя (получено: {raw}).")
            return
        if raw in self._domains_map:
            self._domains_map[raw] = True
            self.domain_input.clear()
            self._persist_domains()
            self._rebuild_domains_list()
            return
        self._domains_map[raw] = True
        if raw not in DEFAULT_SPOTIFY_DOMAINS:
            self._custom_domains.append(raw)
        self.domain_input.clear()
        self._persist_domains()
        self._rebuild_domains_list()
        self._append_log(f"Добавлен пользовательский домен: {raw}")

    def _on_remove_custom_domain(self, domain: str) -> None:
        self._domains_map.pop(domain, None)
        if domain in self._custom_domains:
            self._custom_domains.remove(domain)
        self._persist_domains()
        self._rebuild_domains_list()
        self._append_log(f"Удалён пользовательский домен: {domain}")

    def _on_enable_all_domains(self) -> None:
        for d in self._domains_map:
            self._domains_map[d] = True
        self._persist_domains()
        self._rebuild_domains_list()

    def _on_reset_domains(self) -> None:
        self._domains_map = {d: True for d in DEFAULT_SPOTIFY_DOMAINS}
        self._custom_domains = []
        self._persist_domains()
        self._rebuild_domains_list()
        self._append_log("Список доменов сброшен к настройкам по умолчанию (16 доменов).")

    def _selected_domains(self) -> list[str]:
        return [d for d, enabled in self._domains_map.items() if enabled]

    def _set_scanning_ui(self, scanning: bool) -> None:
        self._is_scanning = scanning
        if scanning:
            self.scan_btn.setText("Остановить проверку")
            self.manual_check_btn.setEnabled(False)
            self.manual_ip_input.setEnabled(False)
        else:
            self.scan_btn.setText("Найти и проверить IP")
            self.manual_check_btn.setEnabled(True)
            self.manual_ip_input.setEnabled(True)

    def _on_scan_clicked(self) -> None:
        if self._is_scanning:
            if self._scan_worker is not None:
                self._scan_worker.stop()
            self.progress_label.setText("Остановка проверки...")
            return

        self._results_by_ip.clear()
        self.results_table.setRowCount(0)
        self.apply_btn.setEnabled(False)
        self.progress_bar.setRange(0, 0)  # indeterminate during DoH fetch
        self._start_scan_worker(manual_ip=None)

    def _on_check_manual_ip(self) -> None:
        if self._is_scanning:
            return
        ip = self.manual_ip_input.text().strip()
        if not is_valid_public_ipv4(ip):
            QMessageBox.warning(
                self,
                "Некорректный IPv4",
                "Введите корректный публичный IPv4-адрес (например: 188.130.251.99).",
            )
            return
        self.progress_bar.setRange(0, 1)
        self.progress_bar.setValue(0)
        self._start_scan_worker(manual_ip=ip)

    def _start_scan_worker(self, manual_ip: str | None) -> None:
        self._set_scanning_ui(True)
        thread = QThread(self)
        worker = ScanWorker(manual_ip=manual_ip)
        worker.moveToThread(thread)

        thread.started.connect(worker.run)
        worker.log_message.connect(self._append_log)
        worker.status_text.connect(self.progress_label.setText)
        worker.candidates_ready.connect(self._on_candidates_ready)
        worker.progress_updated.connect(self._on_scan_progress)
        worker.finished.connect(self._on_scan_finished)
        worker.finished.connect(thread.quit)
        thread.finished.connect(worker.deleteLater)
        thread.finished.connect(thread.deleteLater)

        self._scan_thread = thread
        self._scan_worker = worker
        thread.start()

    def _on_candidates_ready(self, candidates: list[CandidateIP]) -> None:
        self.progress_bar.setRange(0, max(1, len(candidates)))
        self.progress_bar.setValue(0)
        for cand in candidates:
            self._results_by_ip[cand.ip] = IPCheckResult(
                ip=cand.ip,
                source=cand.source_label,
                tcp_detail="...",
                tls_detail="...",
                api_detail="...",
                status=CheckStatus.CHECKING,
                status_label="В очереди...",
            )
        self._render_results_table()

    def _on_scan_progress(self, done: int, total: int, result: IPCheckResult) -> None:
        self.progress_bar.setRange(0, max(1, total))
        self.progress_bar.setValue(done)
        self._results_by_ip[result.ip] = result
        self._render_results_table()

    def _on_scan_finished(self, results: list[IPCheckResult], stopped: bool) -> None:
        self._set_scanning_ui(False)
        self._scan_worker = None
        self._scan_thread = None

        for res in results:
            self._results_by_ip[res.ip] = res
        self._render_results_table(auto_select_best=True)

        working = [r for r in self._results_by_ip.values() if r.status == CheckStatus.WORKING]
        working.sort(key=lambda r: r.sort_key)

        if stopped:
            self.progress_label.setText("Проверка остановлена пользователем")
            self._append_log("Проверка остановлена пользователем.")
        elif working:
            best = working[0]
            self.progress_label.setText(f"Найдено рабочих IP: {len(working)}. Лучший: {best.ip} ({best.tcp_detail})")
            self._append_log(f"Проверка завершена. Рабочих IP: {len(working)}. Лучший: {best.ip} ({best.tcp_detail}).")
        else:
            self.progress_label.setText("Рабочих IP без геоблока не найдено")
            self._append_log("Проверка завершена: рабочих IP без геоблока не найдено. Попробуйте добавить свежий IP вручную.")

    def _render_results_table(self, auto_select_best: bool = False) -> None:
        selected_ip = self._get_selected_ip()
        items = sorted(self._results_by_ip.values(), key=lambda r: r.sort_key)

        self.results_table.blockSignals(True)
        try:
            self.results_table.setRowCount(len(items))
            best_row_idx: int | None = None

            for row_idx, res in enumerate(items):
                ip_item = QTableWidgetItem(f"{res.ip}   [{res.source}]")
                ip_item.setData(Qt.ItemDataRole.UserRole, res.ip)

                ping_item = QTableWidgetItem(res.tcp_detail)
                ping_item.setTextAlignment(Qt.AlignmentFlag.AlignCenter)

                tls_prefix = "✓ " if res.tls_ok else ("… " if res.status == CheckStatus.CHECKING else "✗ ")
                tls_item = QTableWidgetItem(f"{tls_prefix}{res.tls_detail}")

                api_prefix = "✓ " if res.api_ok else ("… " if res.status == CheckStatus.CHECKING else "✗ ")
                api_item = QTableWidgetItem(f"{api_prefix}{res.api_detail}")

                status_item = QTableWidgetItem(f"● {res.status_label}")
                status_item.setTextAlignment(Qt.AlignmentFlag.AlignCenter)
                font_bold = status_item.font()
                font_bold.setBold(True)
                status_item.setFont(font_bold)

                if res.status == CheckStatus.WORKING:
                    color = QColor(PALETTE["status_green"])
                    if best_row_idx is None:
                        best_row_idx = row_idx
                elif res.status == CheckStatus.CHECKING:
                    color = QColor(PALETTE["status_yellow"])
                else:
                    color = QColor(PALETTE["status_red"])

                status_item.setForeground(color)
                if res.tls_ok:
                    tls_item.setForeground(QColor(PALETTE["status_green"]))
                elif res.status != CheckStatus.CHECKING:
                    tls_item.setForeground(QColor(PALETTE["text_secondary"]))

                if res.api_ok:
                    api_item.setForeground(QColor(PALETTE["status_green"]))
                elif res.status != CheckStatus.CHECKING:
                    api_item.setForeground(QColor(PALETTE["text_secondary"]))

                self.results_table.setItem(row_idx, 0, ip_item)
                self.results_table.setItem(row_idx, 1, ping_item)
                self.results_table.setItem(row_idx, 2, tls_item)
                self.results_table.setItem(row_idx, 3, api_item)
                self.results_table.setItem(row_idx, 4, status_item)

                if selected_ip and res.ip == selected_ip and not auto_select_best:
                    self.results_table.selectRow(row_idx)

            if auto_select_best and best_row_idx is not None:
                self.results_table.selectRow(best_row_idx)
            elif auto_select_best and len(items) > 0 and self.results_table.currentRow() < 0:
                self.results_table.selectRow(0)
        finally:
            self.results_table.blockSignals(False)

        self._on_table_selection_changed()

    def _get_selected_ip(self) -> str | None:
        row = self.results_table.currentRow()
        if row < 0:
            return None
        item = self.results_table.item(row, 0)
        if item is None:
            return None
        return item.data(Qt.ItemDataRole.UserRole)

    def _on_table_selection_changed(self) -> None:
        ip = self._get_selected_ip()
        self.apply_btn.setEnabled(bool(ip))
        if ip:
            self.apply_btn.setText(f"Применить {ip} в hosts")
        else:
            self.apply_btn.setText("Применить выбранный IP в hosts")

    def _run_background_task(
        self,
        fn: Callable[[], tuple[bool, str]],
        on_done: Callable[[bool, str], None],
    ) -> None:
        self.apply_btn.setEnabled(False)
        self.clear_btn.setEnabled(False)
        self.restart_spotify_btn.setEnabled(False)

        thread = QThread(self)
        worker = TaskWorker(fn)
        worker.moveToThread(thread)

        def finished_handler(ok: bool, msg: str) -> None:
            self.clear_btn.setEnabled(True)
            self.restart_spotify_btn.setEnabled(True)
            self._on_table_selection_changed()
            on_done(ok, msg)
            thread.quit()

        thread.started.connect(worker.run)
        worker.finished.connect(finished_handler)
        thread.finished.connect(worker.deleteLater)
        thread.finished.connect(thread.deleteLater)
        self._task_thread = thread
        self._task_worker = worker
        thread.start()

    def _on_apply_hosts(self) -> None:
        ip = self._get_selected_ip()
        if not ip:
            return
        domains = self._selected_domains()
        if not domains:
            QMessageBox.warning(self, "Нет доменов", "Выберите хотя бы один домен во вкладке «Домены Spotify».")
            return

        res = self._results_by_ip.get(ip)
        if res and res.status != CheckStatus.WORKING:
            reply = QMessageBox.question(
                self,
                "IP не прошёл проверку",
                f"IP-адрес {ip} имеет статус «{res.status_label}».\n"
                "Вы уверены, что хотите прописать его в файл hosts?",
                QMessageBox.StandardButton.Yes | QMessageBox.StandardButton.No,
            )
            if reply != QMessageBox.StandardButton.Yes:
                return

        def job() -> tuple[bool, str]:
            if is_admin():
                return apply_spotify_hosts(ip, domains)
            return run_elevated_hosts_action("apply", ip_address=ip, domains=domains)

        self._append_log(f"Применение IP {ip} в файл hosts ({len(domains)} доменов)...")
        self._run_background_task(job, self._on_hosts_action_done)

    def _on_clear_hosts(self) -> None:
        def job() -> tuple[bool, str]:
            if is_admin():
                return clear_spotify_hosts()
            return run_elevated_hosts_action("clear")

        self._append_log("Очистка блока SPOTIFY-RPC-FIX из файла hosts...")
        self._run_background_task(job, self._on_hosts_action_done)

    def _on_hosts_action_done(self, ok: bool, msg: str) -> None:
        self._refresh_hosts_status()
        self._append_log(msg)
        if ok:
            QMessageBox.information(self, "Готово", msg)
        else:
            QMessageBox.warning(self, "Операция не выполнена", msg)

    def _on_open_hosts(self) -> None:
        ok, msg = open_hosts_in_editor()
        self._append_log(msg)
        if not ok:
            QMessageBox.warning(self, "Ошибка", msg)

    def _on_restart_spotify(self) -> None:
        self._append_log("Перезапуск клиента Spotify...")
        self._run_background_task(restart_spotify, self._on_spotify_restarted)

    def _on_spotify_restarted(self, ok: bool, msg: str) -> None:
        self._append_log(msg)
        if not ok:
            QMessageBox.warning(self, "Spotify", msg)

    def _on_relaunch_admin(self) -> None:
        if relaunch_as_admin():
            self.close()
        else:
            self._append_log("Перезапуск с правами администратора отменён пользователем.")


def run_gui() -> int:
    """Create Qt application and start the main event loop."""
    try:
        ctypes.windll.shell32.SetCurrentProcessExplicitAppUserModelID("SpotifyDiscordRPCFix.App.1.0")
    except Exception:
        pass

    app = QApplication(sys.argv)
    app.setApplicationName(APP_NAME)
    app.setStyle("Fusion")

    window = SpotifyFixWindow()
    window.show()
    return app.exec()
