"""Minimalist dark PySide6 desktop GUI for Spotify Discord RPC Fix."""

from __future__ import annotations

import ctypes
import re
import sys
from datetime import datetime
from typing import Callable

from PySide6.QtCore import (
    QEasingCurve,
    QObject,
    QPropertyAnimation,
    QTimer,
    Qt,
    QThread,
    Signal,
    Slot,
)
from PySide6.QtGui import QColor, QFont, QIcon, QPixmap
from PySide6.QtWidgets import (
    QAbstractItemView,
    QApplication,
    QButtonGroup,
    QCheckBox,
    QFrame,
    QGraphicsDropShadowEffect,
    QGraphicsOpacityEffect,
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
    QStackedWidget,
    QTableWidget,
    QTableWidgetItem,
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

    @Slot()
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
            self.log_message.emit(f"Найдено уникальных IPv4-кандидатов: {total}. Запуск 3-этапной проверки...")
            self.status_text.emit(f"Проверка 0 из {total}...")

            def on_progress(done: int, tot: int, res: IPCheckResult) -> None:
                self.progress_updated.emit(done, tot, res)
                self.status_text.emit(f"Проверено {done} из {tot} · {res.ip} ({res.status_label})")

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
    """Background worker for UAC-elevated hosts edits or Spotify restart."""

    finished = Signal(str, bool, str)

    def __init__(self, task_kind: str, fn: Callable[[], tuple[bool, str]]) -> None:
        super().__init__()
        self._task_kind = task_kind
        self._fn = fn

    @Slot()
    def run(self) -> None:
        try:
            ok, msg = self._fn()
        except Exception as exc:
            ok, msg = False, str(exc)
        self.finished.emit(self._task_kind, ok, msg)


class ToastBanner(QFrame):
    """Smooth non-blocking animated toast notification inside the main window."""

    def __init__(self, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.setObjectName("ToastBanner")
        self.setVisible(False)

        layout = QHBoxLayout(self)
        layout.setContentsMargins(14, 9, 14, 9)
        layout.setSpacing(10)

        self._dot = QLabel("●")
        self._dot.setFixedWidth(12)
        self._text = QLabel("")
        self._text.setWordWrap(True)
        self._text.setStyleSheet(f"color: {PALETTE['text_primary']}; font-size: 12px; font-weight: 500;")

        close_btn = QPushButton("✕")
        close_btn.setObjectName("LinkButton")
        close_btn.setFixedSize(20, 20)
        close_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        close_btn.clicked.connect(self.hide_smooth)

        layout.addWidget(self._dot)
        layout.addWidget(self._text, 1)
        layout.addWidget(close_btn)

        self._opacity = QGraphicsOpacityEffect(self)
        self._opacity.setOpacity(0.0)
        self.setGraphicsEffect(self._opacity)

        self._anim = QPropertyAnimation(self._opacity, b"opacity", self)
        self._anim.setDuration(220)
        self._anim.setEasingCurve(QEasingCurve.Type.OutCubic)
        self._anim.finished.connect(self._on_anim_finished)

        self._hide_timer = QTimer(self)
        self._hide_timer.setSingleShot(True)
        self._hide_timer.timeout.connect(self.hide_smooth)
        self._hiding = False

    def show_toast(self, message: str, success: bool = True, duration_ms: int = 5000) -> None:
        color = PALETTE["status_green"] if success else PALETTE["status_red"]
        bg = "rgba(29, 185, 84, 0.14)" if success else "rgba(233, 20, 41, 0.14)"
        border = "rgba(29, 185, 84, 0.45)" if success else "rgba(233, 20, 41, 0.45)"
        self.setStyleSheet(
            f"QFrame#ToastBanner {{ background-color: {bg}; border: 1px solid {border}; border-radius: 10px; }}"
        )
        self._dot.setStyleSheet(f"color: {color}; font-size: 12px;")
        self._text.setText(message)

        self._hide_timer.stop()
        self._hiding = False
        self.setVisible(True)
        self._anim.stop()
        self._anim.setStartValue(self._opacity.opacity())
        self._anim.setEndValue(1.0)
        self._anim.start()
        self._hide_timer.start(duration_ms)

    @Slot()
    def hide_smooth(self) -> None:
        if not self.isVisible():
            return
        self._hide_timer.stop()
        self._hiding = True
        self._anim.stop()
        self._anim.setStartValue(self._opacity.opacity())
        self._anim.setEndValue(0.0)
        self._anim.start()

    @Slot()
    def _on_anim_finished(self) -> None:
        if self._hiding:
            self.setVisible(False)
            self._hiding = False


class SpotifyFixWindow(QMainWindow):
    """Minimalist dark Spotify-themed application window."""

    def __init__(self) -> None:
        super().__init__()
        self.setWindowTitle(f"{APP_NAME} v{APP_VERSION}")
        self.resize(1020, 720)
        self.setMinimumSize(900, 620)

        icon_path = get_resource_path("assets/icon.ico")
        if icon_path.exists():
            self.setWindowIcon(QIcon(str(icon_path)))

        self._admin_mode = is_admin()
        settings = load_domain_settings()
        self._domains_map: dict[str, bool] = settings["domains"]
        self._custom_domains: list[str] = settings["custom_domains"]

        self._results_by_ip: dict[str, IPCheckResult] = {}
        self._scan_thread: QThread | None = None
        self._scan_worker: ScanWorker | None = None
        self._task_thread: QThread | None = None
        self._task_worker: TaskWorker | None = None
        self._is_scanning = False
        self._is_busy_task = False
        self._log_expanded = False

        self._progress_anim: QPropertyAnimation | None = None

        self._build_ui()
        self._apply_stylesheet()
        self._refresh_hosts_status()
        self._rebuild_domains_list()

        mode_str = "Администратор" if self._admin_mode else "Обычный режим (UAC при записи)"
        self._append_log(f"Готово к работе. Режим запуска: {mode_str}.")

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
        root.setContentsMargins(22, 18, 22, 18)
        root.setSpacing(14)

        # 1. Minimalist Top Bar
        header = QHBoxLayout()
        header.setContentsMargins(2, 0, 2, 0)
        header.setSpacing(12)

        logo_label = QLabel()
        logo_png = get_resource_path("assets/icon.png")
        if logo_png.exists():
            pix = QPixmap(str(logo_png)).scaled(
                34, 34, Qt.AspectRatioMode.KeepAspectRatio, Qt.TransformationMode.SmoothTransformation
            )
            logo_label.setPixmap(pix)
        logo_label.setFixedSize(34, 34)

        title_col = QVBoxLayout()
        title_col.setSpacing(1)
        title_row = QHBoxLayout()
        title_row.setSpacing(8)
        title_lbl = QLabel(APP_NAME)
        title_lbl.setObjectName("AppTitle")
        ver_pill = QLabel(f"v{APP_VERSION}")
        ver_pill.setObjectName("VersionPill")
        title_row.addWidget(title_lbl)
        title_row.addWidget(ver_pill)
        title_row.addStretch(1)

        subtitle_lbl = QLabel("Восстановление Spotify и Discord Rich Presence через чистый маршрут без геоблока")
        subtitle_lbl.setObjectName("AppSubtitle")
        title_col.addLayout(title_row)
        title_col.addWidget(subtitle_lbl)

        self.hosts_badge = QLabel("○ Записи не найдены")
        self.hosts_badge.setObjectName("StatusPillNeutral")
        self.hosts_badge.setAlignment(Qt.AlignmentFlag.AlignCenter)

        self.admin_btn = QPushButton()
        self.admin_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        if self._admin_mode:
            self.admin_btn.setText("Администратор")
            self.admin_btn.setObjectName("AdminPillOk")
            self.admin_btn.setEnabled(False)
        else:
            self.admin_btn.setText("Повысить права")
            self.admin_btn.setObjectName("AdminPillWarn")
            self.admin_btn.setToolTip("Перезапустить от имени администратора (UAC)")
            self.admin_btn.clicked.connect(self._on_relaunch_admin)

        header.addWidget(logo_label)
        header.addLayout(title_col, 1)
        header.addWidget(self.hosts_badge)
        header.addWidget(self.admin_btn)
        root.addLayout(header)

        # 2. Hero Scan Card
        scan_card = QFrame()
        scan_card.setObjectName("SurfaceCard")
        scan_layout = QVBoxLayout(scan_card)
        scan_layout.setContentsMargins(16, 14, 16, 12)
        scan_layout.setSpacing(10)

        top_controls = QHBoxLayout()
        top_controls.setSpacing(10)

        self.scan_btn = QPushButton("Найти и проверить IP")
        self.scan_btn.setObjectName("PrimaryButton")
        self.scan_btn.setMinimumHeight(40)
        self.scan_btn.setMinimumWidth(210)
        self.scan_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.scan_btn.clicked.connect(self._on_scan_clicked)

        glow = QGraphicsDropShadowEffect(self.scan_btn)
        glow.setBlurRadius(18)
        glow.setOffset(0, 2)
        glow.setColor(QColor(29, 185, 84, 70))
        self.scan_btn.setGraphicsEffect(glow)

        self.manual_ip_input = QLineEdit()
        self.manual_ip_input.setObjectName("DarkInput")
        self.manual_ip_input.setPlaceholderText("Проверить свой IPv4 (например: 188.130.251.99)")
        self.manual_ip_input.setMinimumHeight(40)
        self.manual_ip_input.returnPressed.connect(self._on_check_manual_ip)

        self.manual_check_btn = QPushButton("Проверить")
        self.manual_check_btn.setObjectName("SecondaryButton")
        self.manual_check_btn.setMinimumHeight(40)
        self.manual_check_btn.setMinimumWidth(116)
        self.manual_check_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.manual_check_btn.clicked.connect(self._on_check_manual_ip)

        top_controls.addWidget(self.scan_btn)
        top_controls.addSpacing(4)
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
        self.progress_bar.setFixedHeight(4)

        self.progress_label = QLabel("Готово к запуску 3-этапной проверки (TCP → TLS SNI → Spotify API)")
        self.progress_label.setObjectName("MutedText")

        progress_row.addWidget(self.progress_bar, 1)
        progress_row.addWidget(self.progress_label)
        scan_layout.addLayout(progress_row)
        root.addWidget(scan_card)

        # 3. Minimalist Segmented Navigation + Stacked Views
        nav_row = QHBoxLayout()
        nav_row.setSpacing(8)

        seg_box = QFrame()
        seg_box.setObjectName("SegmentContainer")
        seg_layout = QHBoxLayout(seg_box)
        seg_layout.setContentsMargins(4, 4, 4, 4)
        seg_layout.setSpacing(4)

        self.tab_results_btn = QPushButton("Результаты проверки")
        self.tab_results_btn.setObjectName("SegmentButton")
        self.tab_results_btn.setCheckable(True)
        self.tab_results_btn.setChecked(True)
        self.tab_results_btn.setCursor(Qt.CursorShape.PointingHandCursor)

        self.tab_domains_btn = QPushButton(f"Домены Spotify · {len(self._domains_map)}")
        self.tab_domains_btn.setObjectName("SegmentButton")
        self.tab_domains_btn.setCheckable(True)
        self.tab_domains_btn.setCursor(Qt.CursorShape.PointingHandCursor)

        self._nav_group = QButtonGroup(self)
        self._nav_group.setExclusive(True)
        self._nav_group.addButton(self.tab_results_btn, 0)
        self._nav_group.addButton(self.tab_domains_btn, 1)
        self._nav_group.idClicked.connect(self._on_switch_view)

        seg_layout.addWidget(self.tab_results_btn)
        seg_layout.addWidget(self.tab_domains_btn)

        self.summary_hint = QLabel("Рабочие адреса автоматически поднимаются наверх")
        self.summary_hint.setObjectName("DimHint")

        nav_row.addWidget(seg_box)
        nav_row.addStretch(1)
        nav_row.addWidget(self.summary_hint)
        root.addLayout(nav_row)

        # Stacked Card Container
        content_card = QFrame()
        content_card.setObjectName("SurfaceCard")
        content_layout = QVBoxLayout(content_card)
        content_layout.setContentsMargins(8, 8, 8, 8)

        self.stack = QStackedWidget()

        # View 0: Results Table
        self.results_table = QTableWidget(0, 5)
        self.results_table.setObjectName("ResultsTable")
        self.results_table.setHorizontalHeaderLabels([
            "IP-АДРЕС",
            "ПИНГ",
            "TLS / SNI",
            "SPOTIFY API",
            "СТАТУС",
        ])
        self.results_table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.results_table.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
        self.results_table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.results_table.setShowGrid(False)
        self.results_table.verticalHeader().setVisible(False)
        self.results_table.verticalHeader().setDefaultSectionSize(42)
        self.results_table.setFocusPolicy(Qt.FocusPolicy.NoFocus)

        hv = self.results_table.horizontalHeader()
        hv.setSectionResizeMode(0, QHeaderView.ResizeMode.Interactive)
        hv.setSectionResizeMode(1, QHeaderView.ResizeMode.ResizeToContents)
        hv.setSectionResizeMode(2, QHeaderView.ResizeMode.Stretch)
        hv.setSectionResizeMode(3, QHeaderView.ResizeMode.Stretch)
        hv.setSectionResizeMode(4, QHeaderView.ResizeMode.ResizeToContents)
        self.results_table.setColumnWidth(0, 275)
        self.results_table.itemSelectionChanged.connect(self._on_table_selection_changed)
        self.stack.addWidget(self.results_table)

        # View 1: Domains Manager
        domains_page = QWidget()
        domains_layout = QVBoxLayout(domains_page)
        domains_layout.setContentsMargins(6, 6, 6, 6)
        domains_layout.setSpacing(10)

        dom_toolbar = QHBoxLayout()
        dom_toolbar.setSpacing(8)
        self.domain_input = QLineEdit()
        self.domain_input.setObjectName("DarkInput")
        self.domain_input.setPlaceholderText("Добавить домен (например: audio-ak-spotify-com.akamaized.net)")
        self.domain_input.setMinimumHeight(36)
        self.domain_input.returnPressed.connect(self._on_add_domain)

        add_dom_btn = QPushButton("Добавить")
        add_dom_btn.setObjectName("SecondaryButton")
        add_dom_btn.setMinimumHeight(36)
        add_dom_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        add_dom_btn.clicked.connect(self._on_add_domain)

        enable_all_btn = QPushButton("Включить все")
        enable_all_btn.setObjectName("GhostButton")
        enable_all_btn.setMinimumHeight(36)
        enable_all_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        enable_all_btn.clicked.connect(self._on_enable_all_domains)

        reset_dom_btn = QPushButton("По умолчанию")
        reset_dom_btn.setObjectName("GhostButton")
        reset_dom_btn.setMinimumHeight(36)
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
        self._domain_list_layout.setContentsMargins(2, 2, 6, 2)
        self._domain_list_layout.setSpacing(6)
        scroll.setWidget(self._domain_container)
        domains_layout.addWidget(scroll, 1)

        self.stack.addWidget(domains_page)
        content_layout.addWidget(self.stack)
        root.addWidget(content_card, 1)

        # Non-blocking smooth inline Toast Banner
        self.toast = ToastBanner(self)
        root.addWidget(self.toast)

        # 4. Action Dock
        actions_card = QFrame()
        actions_card.setObjectName("SurfaceCard")
        actions_layout = QHBoxLayout(actions_card)
        actions_layout.setContentsMargins(14, 10, 14, 10)
        actions_layout.setSpacing(10)

        self.apply_btn = QPushButton("Применить выбранный IP в hosts")
        self.apply_btn.setObjectName("PrimaryButton")
        self.apply_btn.setMinimumHeight(38)
        self.apply_btn.setEnabled(False)
        self.apply_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.apply_btn.clicked.connect(self._on_apply_hosts)

        self.clear_btn = QPushButton("Очистить hosts")
        self.clear_btn.setObjectName("DangerOutlineButton")
        self.clear_btn.setMinimumHeight(38)
        self.clear_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.clear_btn.clicked.connect(self._on_clear_hosts)

        self.open_hosts_btn = QPushButton("Открыть hosts")
        self.open_hosts_btn.setObjectName("SecondaryButton")
        self.open_hosts_btn.setMinimumHeight(38)
        self.open_hosts_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.open_hosts_btn.clicked.connect(self._on_open_hosts)

        self.restart_spotify_btn = QPushButton("Перезапустить Spotify")
        self.restart_spotify_btn.setObjectName("SecondaryButton")
        self.restart_spotify_btn.setMinimumHeight(38)
        self.restart_spotify_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.restart_spotify_btn.clicked.connect(self._on_restart_spotify)

        actions_layout.addWidget(self.apply_btn, 3)
        actions_layout.addWidget(self.clear_btn, 2)
        actions_layout.addWidget(self.open_hosts_btn, 1)
        actions_layout.addWidget(self.restart_spotify_btn, 2)
        root.addWidget(actions_card)

        # 5. Compact Collapsible Activity Log Strip
        log_card = QFrame()
        log_card.setObjectName("SurfaceCard")
        log_layout = QVBoxLayout(log_card)
        log_layout.setContentsMargins(14, 8, 14, 8)
        log_layout.setSpacing(6)

        log_header = QHBoxLayout()
        log_title = QLabel("Журнал событий")
        log_title.setObjectName("SectionLabel")

        self.toggle_log_btn = QPushButton("Развернуть")
        self.toggle_log_btn.setObjectName("LinkButton")
        self.toggle_log_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        self.toggle_log_btn.clicked.connect(self._on_toggle_log_size)

        clear_log_btn = QPushButton("Очистить")
        clear_log_btn.setObjectName("LinkButton")
        clear_log_btn.setCursor(Qt.CursorShape.PointingHandCursor)
        clear_log_btn.clicked.connect(self._on_clear_log)

        log_header.addWidget(log_title)
        log_header.addStretch(1)
        log_header.addWidget(self.toggle_log_btn)
        log_header.addWidget(clear_log_btn)

        self.log_view = QPlainTextEdit()
        self.log_view.setObjectName("LogBox")
        self.log_view.setReadOnly(True)
        self.log_view.setFixedHeight(74)
        self.log_view.setFont(QFont("Consolas", 9))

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
                font-family: "Segoe UI Variable", "Segoe UI", Arial, sans-serif;
                font-size: 13px;
            }}
            QFrame#SurfaceCard {{
                background-color: {p["bg_card"]};
                border: 1px solid {p["border"]};
                border-radius: 14px;
            }}
            QFrame#SegmentContainer {{
                background-color: {p["bg_card"]};
                border: 1px solid {p["border"]};
                border-radius: 11px;
            }}
            QPushButton#SegmentButton {{
                background-color: transparent;
                color: {p["text_secondary"]};
                border: none;
                border-radius: 8px;
                padding: 7px 16px;
                font-size: 12px;
                font-weight: 600;
            }}
            QPushButton#SegmentButton:hover {{
                color: {p["text_primary"]};
            }}
            QPushButton#SegmentButton:checked {{
                background-color: {p["bg_hover"]};
                color: {p["text_primary"]};
            }}
            QLabel#AppTitle {{
                color: {p["text_primary"]};
                font-size: 17px;
                font-weight: 700;
                letter-spacing: -0.2px;
            }}
            QLabel#VersionPill {{
                background-color: {p["bg_elevated"]};
                color: {p["text_secondary"]};
                border: 1px solid {p["border"]};
                border-radius: 8px;
                padding: 1px 7px;
                font-size: 11px;
                font-weight: 600;
            }}
            QLabel#AppSubtitle {{
                color: {p["text_secondary"]};
                font-size: 12px;
            }}
            QLabel#SectionLabel {{
                color: {p["text_secondary"]};
                font-size: 11px;
                font-weight: 700;
                text-transform: uppercase;
                letter-spacing: 0.5px;
            }}
            QLabel#MutedText {{
                color: {p["text_secondary"]};
                font-size: 12px;
            }}
            QLabel#DimHint {{
                color: {p["text_muted"]};
                font-size: 12px;
            }}
            QLabel#StatusPillActive {{
                background-color: rgba(29, 185, 84, 0.13);
                color: {p["status_green"]};
                border: 1px solid rgba(29, 185, 84, 0.35);
                border-radius: 14px;
                padding: 5px 12px;
                font-size: 12px;
                font-weight: 600;
            }}
            QLabel#StatusPillWarn {{
                background-color: rgba(245, 155, 35, 0.13);
                color: {p["status_yellow"]};
                border: 1px solid rgba(245, 155, 35, 0.35);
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
                background-color: rgba(29, 185, 84, 0.12);
                color: {p["status_green"]};
                border: 1px solid rgba(29, 185, 84, 0.32);
                border-radius: 14px;
                padding: 5px 12px;
                font-size: 12px;
                font-weight: 600;
            }}
            QPushButton#AdminPillWarn {{
                background-color: rgba(245, 155, 35, 0.12);
                color: {p["status_yellow"]};
                border: 1px solid rgba(245, 155, 35, 0.35);
                border-radius: 14px;
                padding: 5px 12px;
                font-size: 12px;
                font-weight: 600;
            }}
            QPushButton#AdminPillWarn:hover {{
                background-color: rgba(245, 155, 35, 0.22);
            }}
            QPushButton#PrimaryButton {{
                background-color: {p["accent"]};
                color: #05130A;
                border: none;
                border-radius: 11px;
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
                background-color: #1D1D24;
                color: {p["text_muted"]};
            }}
            QPushButton#SecondaryButton {{
                background-color: {p["bg_elevated"]};
                color: {p["text_primary"]};
                border: 1px solid {p["border_strong"]};
                border-radius: 11px;
                padding: 7px 14px;
                font-size: 12px;
                font-weight: 600;
            }}
            QPushButton#SecondaryButton:hover {{
                background-color: {p["bg_hover"]};
                border-color: #444454;
            }}
            QPushButton#SecondaryButton:disabled {{
                color: {p["text_muted"]};
                border-color: {p["border"]};
            }}
            QPushButton#GhostButton {{
                background-color: transparent;
                color: {p["text_secondary"]};
                border: 1px solid {p["border"]};
                border-radius: 10px;
                padding: 6px 12px;
                font-size: 12px;
            }}
            QPushButton#GhostButton:hover {{
                color: {p["text_primary"]};
                background-color: {p["bg_elevated"]};
            }}
            QPushButton#DangerOutlineButton {{
                background-color: rgba(233, 20, 41, 0.08);
                color: #FF6E7A;
                border: 1px solid rgba(233, 20, 41, 0.35);
                border-radius: 11px;
                padding: 8px 14px;
                font-size: 12px;
                font-weight: 600;
            }}
            QPushButton#DangerOutlineButton:hover {{
                background-color: rgba(233, 20, 41, 0.18);
                border-color: {p["status_red"]};
                color: #FFFFFF;
            }}
            QPushButton#DangerOutlineButton:disabled {{
                background-color: transparent;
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
            QLineEdit#DarkInput {{
                background-color: {p["bg_elevated"]};
                color: {p["text_primary"]};
                border: 1px solid {p["border_strong"]};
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
                border-radius: 2px;
            }}
            QProgressBar#SpotifyProgress::chunk {{
                background-color: {p["accent"]};
                border-radius: 2px;
            }}
            QTableWidget#ResultsTable {{
                background-color: transparent;
                color: {p["text_primary"]};
                border: none;
                outline: 0;
                selection-background-color: rgba(29, 185, 84, 0.14);
                selection-color: {p["text_primary"]};
            }}
            QTableWidget#ResultsTable::item {{
                padding: 6px 12px;
                border-top: none;
                border-left: none;
                border-right: none;
                border-bottom: 1px solid #1B1B22;
            }}
            QTableWidget#ResultsTable::item:selected {{
                background-color: rgba(29, 185, 84, 0.15);
                border-top: none;
                border-left: none;
                border-right: none;
            }}
            QHeaderView::section {{
                background-color: {p["bg_elevated"]};
                color: {p["text_muted"]};
                border: none;
                border-bottom: 1px solid {p["border"]};
                padding: 8px 12px;
                font-size: 11px;
                font-weight: 700;
                letter-spacing: 0.5px;
            }}
            QScrollArea#DomainScroll {{
                background-color: transparent;
                border: none;
            }}
            QWidget#DomainListContainer {{
                background-color: transparent;
            }}
            QCheckBox {{
                color: {p["text_primary"]};
                spacing: 9px;
                font-size: 13px;
            }}
            QCheckBox::indicator {{
                width: 17px;
                height: 17px;
                border-radius: 5px;
                border: 1px solid #3C3C4A;
                background-color: {p["bg_elevated"]};
            }}
            QCheckBox::indicator:checked {{
                background-color: {p["accent"]};
                border-color: {p["accent"]};
            }}
            QPlainTextEdit#LogBox {{
                background-color: #0D0D10;
                color: {p["text_secondary"]};
                border: 1px solid #1B1B22;
                border-radius: 9px;
                padding: 6px 8px;
            }}
            QScrollBar:vertical {{
                background: transparent;
                width: 7px;
                margin: 2px;
            }}
            QScrollBar::handle:vertical {{
                background: #2C2C36;
                border-radius: 3px;
                min-height: 24px;
            }}
            QScrollBar::handle:vertical:hover {{
                background: #424252;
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
                border: 1px solid {p["border_strong"]};
                border-radius: 8px;
                padding: 6px 16px;
                min-width: 76px;
            }}
            QMessageBox QPushButton:hover {{
                background-color: {p["bg_hover"]};
            }}
            """
        )

    @Slot(int)
    def _on_switch_view(self, index: int) -> None:
        self.stack.setCurrentIndex(index)

    @Slot()
    def _on_toggle_log_size(self) -> None:
        self._log_expanded = not self._log_expanded
        self.log_view.setFixedHeight(160 if self._log_expanded else 74)
        self.toggle_log_btn.setText("Свернуть" if self._log_expanded else "Развернуть")

    @Slot()
    def _on_clear_log(self) -> None:
        self.log_view.clear()

    @Slot(str)
    def _append_log(self, message: str) -> None:
        ts = datetime.now().strftime("%H:%M:%S")
        self.log_view.appendPlainText(f"[{ts}] {message}")

    def _animate_progress(self, target_val: int) -> None:
        if self.progress_bar.maximum() == 0:
            return
        if self._progress_anim is not None:
            self._progress_anim.stop()
        anim = QPropertyAnimation(self.progress_bar, b"value", self)
        anim.setDuration(160)
        anim.setStartValue(self.progress_bar.value())
        anim.setEndValue(target_val)
        anim.setEasingCurve(QEasingCurve.Type.OutCubic)
        self._progress_anim = anim
        anim.start()

    def _refresh_hosts_status(self) -> None:
        status = inspect_hosts(known_domains=self._domains_map.keys())
        if status.active_ip:
            self.hosts_badge.setText(f"● {status.active_ip} ({len(status.block_domains)})")
            self.hosts_badge.setObjectName("StatusPillActive")
        elif status.external_spotify_lines:
            self.hosts_badge.setText(f"● Найдены сторонние записи ({len(status.external_spotify_lines)})")
            self.hosts_badge.setObjectName("StatusPillWarn")
        else:
            self.hosts_badge.setText("○ Записи Spotify не найдены")
            self.hosts_badge.setObjectName("StatusPillNeutral")
        self.hosts_badge.style().unpolish(self.hosts_badge)
        self.hosts_badge.style().polish(self.hosts_badge)

    def _rebuild_domains_list(self) -> None:
        while self._domain_list_layout.count():
            item = self._domain_list_layout.takeAt(0)
            widget = item.widget()
            if widget is not None:
                widget.deleteLater()

        for domain, enabled in self._domains_map.items():
            row = QFrame()
            row.setStyleSheet(
                f"QFrame {{ background-color: {PALETTE['bg_elevated']}; "
                f"border: 1px solid {PALETTE['border']}; border-radius: 9px; }}"
            )
            row_layout = QHBoxLayout(row)
            row_layout.setContentsMargins(12, 7, 12, 7)

            cb = QCheckBox(domain)
            cb.setChecked(enabled)
            cb.stateChanged.connect(lambda state, d=domain: self._on_domain_toggled(d, state))
            row_layout.addWidget(cb, 1)

            if domain in self._custom_domains:
                tag = QLabel("Пользовательский")
                tag.setStyleSheet(f"color: {PALETTE['accent']}; font-size: 11px; border: none;")
                del_btn = QPushButton("Удалить")
                del_btn.setObjectName("LinkButton")
                del_btn.setCursor(Qt.CursorShape.PointingHandCursor)
                del_btn.clicked.connect(lambda _=False, d=domain: self._on_remove_custom_domain(d))
                row_layout.addWidget(tag)
                row_layout.addWidget(del_btn)
            else:
                tag = QLabel("Базовый")
                tag.setStyleSheet(f"color: {PALETTE['text_muted']}; font-size: 11px; border: none;")
                row_layout.addWidget(tag)

            self._domain_list_layout.addWidget(row)

        self._domain_list_layout.addStretch(1)
        self._update_domain_tab_title()

    def _update_domain_tab_title(self) -> None:
        active = sum(1 for v in self._domains_map.values() if v)
        total = len(self._domains_map)
        self.tab_domains_btn.setText(f"Домены Spotify · {active}/{total}")

    def _persist_domains(self) -> None:
        save_domain_settings(self._domains_map, self._custom_domains)
        self._update_domain_tab_title()

    def _on_domain_toggled(self, domain: str, state: int) -> None:
        self._domains_map[domain] = state == Qt.CheckState.Checked.value
        self._persist_domains()

    @Slot()
    def _on_add_domain(self) -> None:
        raw = self.domain_input.text().strip().lower()
        if not raw:
            return
        if not DOMAIN_REGEX.match(raw):
            self.toast.show_toast(f"Некорректный домен: {raw}", success=False)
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
        self.toast.show_toast(f"Домен {raw} добавлен", success=True)

    def _on_remove_custom_domain(self, domain: str) -> None:
        self._domains_map.pop(domain, None)
        if domain in self._custom_domains:
            self._custom_domains.remove(domain)
        self._persist_domains()
        self._rebuild_domains_list()
        self._append_log(f"Удалён пользовательский домен: {domain}")

    @Slot()
    def _on_enable_all_domains(self) -> None:
        for d in self._domains_map:
            self._domains_map[d] = True
        self._persist_domains()
        self._rebuild_domains_list()

    @Slot()
    def _on_reset_domains(self) -> None:
        self._domains_map = {d: True for d in DEFAULT_SPOTIFY_DOMAINS}
        self._custom_domains = []
        self._persist_domains()
        self._rebuild_domains_list()
        self._append_log("Список доменов сброшен по умолчанию (16 доменов).")
        self.toast.show_toast("Список доменов сброшен по умолчанию", success=True)

    def _selected_domains(self) -> list[str]:
        return [d for d, enabled in self._domains_map.items() if enabled]

    def _set_scanning_ui(self, scanning: bool) -> None:
        self._is_scanning = scanning
        if scanning:
            self.scan_btn.setText("Остановить")
            self.manual_check_btn.setEnabled(False)
            self.manual_ip_input.setEnabled(False)
        else:
            self.scan_btn.setText("Найти и проверить IP")
            self.manual_check_btn.setEnabled(True)
            self.manual_ip_input.setEnabled(True)

    @Slot()
    def _on_scan_clicked(self) -> None:
        if self._is_scanning:
            if self._scan_worker is not None:
                self._scan_worker.stop()
            self.progress_label.setText("Остановка проверки...")
            return

        self.tab_results_btn.setChecked(True)
        self.stack.setCurrentIndex(0)
        self._results_by_ip.clear()
        self.results_table.setRowCount(0)
        self.apply_btn.setEnabled(False)
        self.progress_bar.setRange(0, 0)
        self._start_scan_worker(manual_ip=None)

    @Slot()
    def _on_check_manual_ip(self) -> None:
        if self._is_scanning:
            return
        ip = self.manual_ip_input.text().strip()
        if not is_valid_public_ipv4(ip):
            self.toast.show_toast("Введите корректный публичный IPv4-адрес (например: 188.130.251.99).", success=False)
            return
        self.tab_results_btn.setChecked(True)
        self.stack.setCurrentIndex(0)
        self.progress_bar.setRange(0, 1)
        self.progress_bar.setValue(0)
        self._start_scan_worker(manual_ip=ip)

    def _start_scan_worker(self, manual_ip: str | None) -> None:
        self._set_scanning_ui(True)
        thread = QThread(self)
        worker = ScanWorker(manual_ip=manual_ip)
        worker.moveToThread(thread)

        queued = Qt.ConnectionType.QueuedConnection
        thread.started.connect(worker.run)
        worker.log_message.connect(self._append_log, queued)
        worker.status_text.connect(self.progress_label.setText, queued)
        worker.candidates_ready.connect(self._on_candidates_ready, queued)
        worker.progress_updated.connect(self._on_scan_progress, queued)
        worker.finished.connect(self._on_scan_finished, queued)
        thread.finished.connect(worker.deleteLater)
        thread.finished.connect(thread.deleteLater)

        self._scan_thread = thread
        self._scan_worker = worker
        thread.start()

    @Slot(list)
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

    @Slot(int, int, object)
    def _on_scan_progress(self, done: int, total: int, result: IPCheckResult) -> None:
        self.progress_bar.setRange(0, max(1, total))
        self._animate_progress(done)
        self._results_by_ip[result.ip] = result
        self._render_results_table()

    @Slot(list, bool)
    def _on_scan_finished(self, results: list[IPCheckResult], stopped: bool) -> None:
        self._set_scanning_ui(False)
        if self._scan_thread is not None:
            self._scan_thread.quit()
            self._scan_thread = None
        self._scan_worker = None

        for res in results:
            self._results_by_ip[res.ip] = res
        self._render_results_table(auto_select_best=True)

        working = sorted(
            [r for r in self._results_by_ip.values() if r.status == CheckStatus.WORKING],
            key=lambda r: r.sort_key,
        )

        if stopped:
            self.progress_label.setText("Проверка остановлена пользователем")
            self._append_log("Проверка остановлена пользователем.")
        elif working:
            best = working[0]
            self.progress_label.setText(f"Готово · рабочих IP: {len(working)}, лучший: {best.ip} ({best.tcp_detail})")
            self._append_log(f"Проверка завершена. Рабочих IP: {len(working)}. Лучший: {best.ip} ({best.tcp_detail}).")
        else:
            self.progress_label.setText("Рабочих IP без геоблока не найдено")
            self._append_log("Рабочих IP без геоблока не найдено. Вставьте свежий IP вручную для проверки.")

    def _render_results_table(self, auto_select_best: bool = False) -> None:
        selected_ip = self._get_selected_ip()
        scroll_val = self.results_table.verticalScrollBar().value()
        items = sorted(self._results_by_ip.values(), key=lambda r: r.sort_key)

        mono_font = QFont("Consolas", 10)
        self.results_table.blockSignals(True)
        try:
            self.results_table.setRowCount(len(items))
            best_row_idx: int | None = None

            for row_idx, res in enumerate(items):
                short_src = res.source.replace("DoH Cloudflare", "CF").replace("DoH Google", "Google")
                ip_item = QTableWidgetItem(f"{res.ip}  ·  {short_src}")
                ip_item.setToolTip(f"{res.ip} ({res.source})")
                ip_item.setData(Qt.ItemDataRole.UserRole, res.ip)
                ip_item.setFont(mono_font)

                ping_item = QTableWidgetItem(res.tcp_detail)
                ping_item.setTextAlignment(Qt.AlignmentFlag.AlignCenter)
                ping_item.setFont(mono_font)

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
            self.results_table.verticalScrollBar().setValue(scroll_val)

        self._on_table_selection_changed()

    def _get_selected_ip(self) -> str | None:
        row = self.results_table.currentRow()
        if row < 0:
            return None
        item = self.results_table.item(row, 0)
        if item is None:
            return None
        return item.data(Qt.ItemDataRole.UserRole)

    @Slot()
    def _on_table_selection_changed(self) -> None:
        ip = self._get_selected_ip()
        self.apply_btn.setEnabled(bool(ip) and not self._is_busy_task)
        if ip:
            self.apply_btn.setText(f"Применить {ip} в hosts")
        else:
            self.apply_btn.setText("Применить выбранный IP в hosts")

    def _run_background_task(self, task_kind: str, fn: Callable[[], tuple[bool, str]]) -> None:
        if self._is_busy_task:
            return
        self._is_busy_task = True
        self.apply_btn.setEnabled(False)
        self.clear_btn.setEnabled(False)
        self.restart_spotify_btn.setEnabled(False)

        thread = QThread(self)
        worker = TaskWorker(task_kind, fn)
        worker.moveToThread(thread)

        queued = Qt.ConnectionType.QueuedConnection
        thread.started.connect(worker.run)
        worker.finished.connect(self._on_task_finished, queued)
        thread.finished.connect(worker.deleteLater)
        thread.finished.connect(thread.deleteLater)

        self._task_thread = thread
        self._task_worker = worker
        thread.start()

    @Slot(str, bool, str)
    def _on_task_finished(self, task_kind: str, ok: bool, msg: str) -> None:
        if self._task_thread is not None:
            self._task_thread.quit()
            self._task_thread = None
        self._task_worker = None
        self._is_busy_task = False

        self.clear_btn.setEnabled(True)
        self.restart_spotify_btn.setEnabled(True)
        self._on_table_selection_changed()

        if task_kind == "hosts":
            self._refresh_hosts_status()

        self._append_log(msg)
        self.toast.show_toast(msg, success=ok)

    @Slot()
    def _on_apply_hosts(self) -> None:
        ip = self._get_selected_ip()
        if not ip:
            return
        domains = self._selected_domains()
        if not domains:
            self.toast.show_toast("Выберите хотя бы один домен во вкладке «Домены Spotify».", success=False)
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
        self._run_background_task("hosts", job)

    @Slot()
    def _on_clear_hosts(self) -> None:
        def job() -> tuple[bool, str]:
            if is_admin():
                return clear_spotify_hosts()
            return run_elevated_hosts_action("clear")

        self._append_log("Очистка блока SPOTIFY-RPC-FIX из файла hosts...")
        self._run_background_task("hosts", job)

    @Slot()
    def _on_open_hosts(self) -> None:
        ok, msg = open_hosts_in_editor()
        self._append_log(msg)
        if not ok:
            self.toast.show_toast(msg, success=False)

    @Slot()
    def _on_restart_spotify(self) -> None:
        self._append_log("Перезапуск клиента Spotify...")
        self._run_background_task("spotify", restart_spotify)

    @Slot()
    def _on_relaunch_admin(self) -> None:
        if relaunch_as_admin():
            self.close()
        else:
            msg = "Перезапуск с правами администратора отменён пользователем."
            self._append_log(msg)
            self.toast.show_toast(msg, success=False)


def run_gui() -> int:
    """Create Qt application and start the main event loop."""
    try:
        ctypes.windll.shell32.SetCurrentProcessExplicitAppUserModelID("SpotifyDiscordRPCFix.App.1.1")
    except Exception:
        pass

    app = QApplication(sys.argv)
    app.setApplicationName(APP_NAME)
    app.setStyle("Fusion")

    window = SpotifyFixWindow()
    window.show()
    return app.exec()
