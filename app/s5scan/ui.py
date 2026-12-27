from __future__ import annotations

import csv
import json
import os
import re
import sys
import time
from datetime import datetime
from pathlib import Path
from string import Template

from PySide6.QtCore import (QAbstractTableModel, QModelIndex, QObject, QRunnable,
                            QSortFilterProxyModel, Qt, QThreadPool, QTimer, Signal)
from PySide6.QtGui import QColor, QFont, QIcon, QPainter, QShortcut, QKeySequence
from PySide6.QtWidgets import (QAbstractItemView, QApplication, QComboBox, QDialog,
                               QDialogButtonBox, QFileDialog, QFrame, QGridLayout,
                               QGroupBox, QHBoxLayout, QHeaderView, QLabel, QLineEdit,
                               QListWidget, QListWidgetItem, QMainWindow, QMenu,
                               QMessageBox, QPlainTextEdit, QProgressBar, QPushButton,
                               QSizePolicy, QSpinBox, QSplitter, QStyledItemDelegate,
                               QTableView, QVBoxLayout, QWidget)

from .engine import (EXAMPLE_URLS, STATE_INVALID, STATE_PENDING, STATE_SUSPECT,
                     STATE_VALID, EngineRunner, ProxyResult, ScanSession,
                     extract_proxies, extract_proxies_detailed, find_engine)
from .tester import validate_target

APP_NAME = "SOCKS5 代理扫描器"
APP_VERSION = "2.0"
CONFIG_DIR = Path(os.environ.get("APPDATA", Path.home())) / "Socks5ScannerV2"
SETTINGS_FILE = CONFIG_DIR / "settings.json"

PTYPE_MAP = {"SOCKS5": "socks5", "SOCKS4A": "socks4a", "HTTP": "http", "HTTPS": "https"}
STATE_TEXT = {STATE_VALID: "有效", STATE_SUSPECT: "可疑", STATE_INVALID: "失败", STATE_PENDING: "测试中"}
STATE_RANK = {STATE_VALID: 0, STATE_SUSPECT: 1, STATE_INVALID: 2, STATE_PENDING: 3}

PALETTES = {
    "dark": {
        "bg": "#0b1220", "panel": "#111a2b", "card": "#16213a", "input": "#0e1728",
        "border": "#243349", "text": "#e5edf9", "muted": "#8fa3bf", "alt": "#0e1728",
        "hover": "#1b2a45", "sel": "#1e3a8a", "accent": "#3b82f6", "accent2": "#2563eb",
        "success": "#22c55e", "warning": "#f59e0b", "danger": "#ef4444", "headerbg": "#0f1829",
    },
    "light": {
        "bg": "#eef2f7", "panel": "#ffffff", "card": "#ffffff", "input": "#f8fafc",
        "border": "#dbe3ee", "text": "#0f172a", "muted": "#64748b", "alt": "#f6f9fd",
        "hover": "#eef4ff", "sel": "#dbeafe", "accent": "#2563eb", "accent2": "#1d4ed8",
        "success": "#16a34a", "warning": "#d97706", "danger": "#dc2626", "headerbg": "#f8fafc",
    },
}

QSS_TEMPLATE = Template("""
* { outline: none; }
QMainWindow, QWidget#Root { background: $bg; }
QWidget { color: $text; }
QFrame#Header { background: $panel; border-bottom: 1px solid $border; }
QLabel#AppTitle { font-size: 20px; font-weight: 700; color: $text; }
QLabel#AppSub { font-size: 11px; color: $muted; }
QLabel#EngineChip { background: $card; border: 1px solid $border; border-radius: 10px;
    padding: 4px 10px; color: $muted; font-size: 11px; }
QGroupBox { background: $panel; border: 1px solid $border; border-radius: 12px;
    margin-top: 16px; padding: 14px 12px 12px 12px; font-weight: 600; }
QGroupBox::title { subcontrol-origin: margin; subcontrol-position: top left;
    left: 14px; top: 2px; padding: 0 4px; color: $muted; font-size: 11px; }
QPlainTextEdit, QLineEdit, QComboBox, QSpinBox {
    background: $input; border: 1px solid $border; border-radius: 8px;
    padding: 6px 8px; color: $text; selection-background-color: $accent2;
    selection-color: #ffffff;
}
QPlainTextEdit:focus, QLineEdit:focus, QComboBox:focus, QSpinBox:focus { border-color: $accent; }
QComboBox::drop-down { border: none; width: 24px; }
QComboBox::down-arrow { width: 0; height: 0; border-left: 4px solid transparent;
    border-right: 4px solid transparent; border-top: 5px solid $muted; margin-right: 8px; }
QComboBox QAbstractItemView { background: $panel; border: 1px solid $border;
    selection-background-color: $accent2; selection-color: #ffffff; padding: 4px; }
QSpinBox::up-button, QSpinBox::down-button { width: 16px; border: none; background: transparent; }
QPushButton { background: $card; border: 1px solid $border; border-radius: 8px;
    padding: 7px 14px; color: $text; }
QPushButton:hover { background: $hover; border-color: $accent; }
QPushButton:pressed { background: $sel; }
QPushButton:disabled { color: $muted; background: $card; border-color: $border; }
QPushButton#Primary { background: $accent2; border: none; color: #ffffff; font-weight: 600;
    padding: 9px 18px; }
QPushButton#Primary:hover { background: $accent; }
QPushButton#Primary:disabled { background: $border; color: $muted; }
QPushButton#Danger { background: transparent; border: 1px solid $danger; color: $danger;
    font-weight: 600; padding: 9px 18px; }
QPushButton#Danger:hover { background: rgba(239, 68, 68, 0.12); }
QPushButton#Danger:disabled { border-color: $border; color: $muted; }
QPushButton#Ghost { background: transparent; border: 1px solid $border; padding: 6px 12px; }
QPushButton#Ghost:hover { background: $hover; }
QFrame#StatCard { background: $card; border: 1px solid $border; border-radius: 12px; }
QLabel#StatCaption { color: $muted; font-size: 11px; }
QLabel#StatValue { font-size: 22px; font-weight: 700; }
QTableView { background: $panel; border: 1px solid $border; border-radius: 12px;
    gridline-color: transparent; alternate-background-color: $alt;
    selection-background-color: $sel; selection-color: $text; }
QTableView::item { border: none; padding: 2px 6px; }
QHeaderView::section { background: $headerbg; color: $muted; border: none;
    border-bottom: 1px solid $border; padding: 8px 6px; font-weight: 600; }
QTableCornerButton::section { background: $headerbg; border: none; }
QProgressBar { background: $input; border: 1px solid $border; border-radius: 6px;
    min-height: 10px; max-height: 10px; text-align: center; color: transparent; }
QProgressBar::chunk { background: $accent; border-radius: 5px; }
QLabel#ProgressCaption { color: $muted; font-size: 11px; }
QLabel#ProgressInfo { color: $accent; font-size: 10px; font-weight: 600; }
QScrollBar:vertical { width: 10px; background: transparent; margin: 2px; }
QScrollBar::handle:vertical { background: $border; border-radius: 5px; min-height: 28px; }
QScrollBar::handle:vertical:hover { background: $muted; }
QScrollBar::add-line:vertical, QScrollBar::sub-line:vertical { height: 0; }
QScrollBar:horizontal { height: 10px; background: transparent; margin: 2px; }
QScrollBar::handle:horizontal { background: $border; border-radius: 5px; min-width: 28px; }
QScrollBar::add-line:horizontal, QScrollBar::sub-line:horizontal { width: 0; }
QStatusBar { background: $panel; border-top: 1px solid $border; color: $muted; }
QStatusBar QLabel { color: $muted; padding: 2px 6px; font-size: 11px; }
QLabel#StatusHint { color: $accent; }
QSplitter::handle { background: transparent; width: 10px; }
QMenu { background: $panel; border: 1px solid $border; padding: 6px; }
QMenu::item { padding: 6px 24px 6px 12px; border-radius: 6px; }
QMenu::item:selected { background: $sel; }
QToolTip { background: $card; color: $text; border: 1px solid $border; padding: 4px; }
QDialog { background: $bg; }
QListWidget { background: $panel; border: 1px solid $border; border-radius: 10px; padding: 6px; }
QListWidget::item { padding: 6px 4px; border-radius: 6px; color: $text; }
QListWidget::item:hover { background: $hover; }
QListWidget::item:selected { background: $sel; color: $text; }
QListWidget::indicator { width: 16px; height: 16px; border: 1px solid $border;
    border-radius: 4px; background: $input; }
QListWidget::indicator:checked { background: $accent; border-color: $accent; }
""")


def resource_path(*parts: str) -> Path:
    base = Path(getattr(sys, "_MEIPASS", Path(__file__).resolve().parent.parent))
    return base.joinpath(*parts)


def load_settings() -> dict:
    try:
        with open(SETTINGS_FILE, "r", encoding="utf-8") as f:
            data = json.load(f)
            return data if isinstance(data, dict) else {}
    except Exception:
        return {}


def save_settings(data: dict) -> None:
    try:
        CONFIG_DIR.mkdir(parents=True, exist_ok=True)
        with open(SETTINGS_FILE, "w", encoding="utf-8") as f:
            json.dump(data, f, ensure_ascii=False, indent=2)
    except Exception:
        pass


def split_url_lines(text: str) -> list[str]:
    return [ln.strip() for ln in text.splitlines() if ln.strip() and not ln.strip().startswith("#")]


def format_speed(kbps: float) -> str:
    if kbps <= 0:
        return "-"
    return f"{kbps / 1024:.1f} MB/s" if kbps >= 1024 else f"{kbps:.0f} KB/s"


class SmartProxyEdit(QPlainTextEdit):
    """粘贴任意文本时自动提取 IP:端口，并规范为每行一个。"""
    smartImported = Signal(int, int, int)  # 识别数量, 新增数量, 非法数量

    def insertFromMimeData(self, source) -> None:
        text = source.text()
        if not text:
            return
        result = extract_proxies_detailed(text)
        if not result.proxies:
            self.smartImported.emit(0, 0, result.invalid)
            return
        merged = extract_proxies(self.toPlainText())
        added = 0
        for addr in result.proxies:
            if addr not in merged:
                merged.append(addr)
                added += 1
        self.setPlainText("\n".join(merged))
        self.smartImported.emit(len(result.proxies), added, result.invalid)


class UrlPickerDialog(QDialog):
    def __init__(self, current_text: str, parent=None):
        super().__init__(parent)
        self.setWindowTitle("选择测试 URL")
        self.setModal(True)
        self.resize(880, 560)
        current = split_url_lines(current_text)
        current_set = set(current)
        layout = QVBoxLayout(self)
        layout.setContentsMargins(18, 16, 18, 16)
        layout.setSpacing(10)
        hint = QLabel("勾选内置测试 URL；下方可继续输入其他 URL。取消勾选不会删除自定义内容。")
        hint.setStyleSheet("color: #8fa3bf; background: transparent;")
        layout.addWidget(hint)
        self.list_widget = QListWidget()
        self.list_widget.setFont(QFont("Consolas", 9))
        self.list_widget.setAlternatingRowColors(True)
        self.list_widget.setSelectionMode(QAbstractItemView.SelectionMode.SingleSelection)
        for i, url in enumerate(EXAMPLE_URLS, 1):
            item = QListWidgetItem(f"{i:02d}  {url}")
            item.setData(Qt.ItemDataRole.UserRole, url)
            item.setFlags(item.flags() | Qt.ItemFlag.ItemIsUserCheckable)
            item.setCheckState(Qt.CheckState.Checked if url in current_set else Qt.CheckState.Unchecked)
            item.setToolTip(url)
            self.list_widget.addItem(item)
        layout.addWidget(self.list_widget, 3)
        custom_title = QLabel("其他自定义 URL（每行一个，可留空）")
        custom_title.setStyleSheet("color: #8fa3bf; background: transparent;")
        layout.addWidget(custom_title)
        self.custom_text = QPlainTextEdit()
        self.custom_text.setFont(QFont("Consolas", 9))
        self.custom_text.setPlaceholderText("https://example.com/live/stream.m3u8")
        self.custom_text.setPlainText("\n".join(u for u in current if u not in EXAMPLE_URLS))
        layout.addWidget(self.custom_text, 2)
        btn_row = QHBoxLayout()
        btn_row.setSpacing(8)
        select_all = QPushButton("全选示例")
        select_all.clicked.connect(lambda: self._set_all(Qt.CheckState.Checked))
        select_none = QPushButton("全不选")
        select_none.clicked.connect(lambda: self._set_all(Qt.CheckState.Unchecked))
        reset = QPushButton("恢复默认")
        reset.clicked.connect(lambda: self._set_all(Qt.CheckState.Checked))
        btn_row.addWidget(select_all)
        btn_row.addWidget(select_none)
        btn_row.addWidget(reset)
        btn_row.addStretch(1)
        buttons = QDialogButtonBox(QDialogButtonBox.StandardButton.Ok | QDialogButtonBox.StandardButton.Cancel)
        ok_btn = buttons.button(QDialogButtonBox.StandardButton.Ok)
        cancel_btn = buttons.button(QDialogButtonBox.StandardButton.Cancel)
        ok_btn.setText("确定")
        ok_btn.setObjectName("Primary")
        cancel_btn.setText("取消")
        buttons.accepted.connect(self.accept)
        buttons.rejected.connect(self.reject)
        btn_row.addWidget(buttons)
        layout.addLayout(btn_row)

    def _set_all(self, state) -> None:
        for i in range(self.list_widget.count()):
            self.list_widget.item(i).setCheckState(state)

    def selected_urls(self) -> list[str]:
        urls: list[str] = []
        seen: set[str] = set()
        for i in range(self.list_widget.count()):
            item = self.list_widget.item(i)
            if item.checkState() == Qt.CheckState.Checked:
                url = item.data(Qt.ItemDataRole.UserRole)
                if url not in seen:
                    seen.add(url)
                    urls.append(url)
        for line in split_url_lines(self.custom_text.toPlainText()):
            if line not in seen:
                seen.add(line)
                urls.append(line)
        return urls


class StatusPillDelegate(QStyledItemDelegate):
    def __init__(self, parent=None):
        super().__init__(parent)
        self.dark = True

    def paint(self, painter: QPainter, option, index: QModelIndex) -> None:
        state = index.data(Qt.ItemDataRole.UserRole + 1)
        text = index.data(Qt.ItemDataRole.DisplayRole) or ""
        colors = {
            STATE_VALID: ("#22c55e", 38),
            STATE_SUSPECT: ("#f59e0b", 38),
            STATE_INVALID: ("#ef4444", 34),
            STATE_PENDING: ("#94a3b8", 38),
        }
        fg, alpha = colors.get(state, colors[STATE_PENDING])
        if not self.dark:
            text_color = {STATE_VALID: "#15803d", STATE_SUSPECT: "#b45309",
                          STATE_INVALID: "#b91c1c", STATE_PENDING: "#64748b"}.get(state, "#64748b")
        else:
            text_color = fg
        painter.save()
        painter.setRenderHint(QPainter.RenderHint.Antialiasing)
        rect = option.rect.adjusted(8, 6, -8, -6)
        fill = QColor(fg)
        fill.setAlpha(alpha)
        painter.setPen(Qt.PenStyle.NoPen)
        painter.setBrush(fill)
        painter.drawRoundedRect(rect, 9, 9)
        font = QFont(option.font)
        font.setPointSizeF(max(8.0, font.pointSizeF() - 0.5))
        font.setBold(True)
        painter.setFont(font)
        painter.setPen(QColor(text_color))
        painter.drawText(rect, Qt.AlignmentFlag.AlignCenter, text)
        painter.restore()


class ProxyTableModel(QAbstractTableModel):
    HEADERS = ["状态", "入口代理", "类型", "质量", "速度", "响应", "URL 通过", "出口 IP", "出口位置", "校验", "备注"]
    STATE_ROLE = Qt.ItemDataRole.UserRole + 1
    HEADER_TIPS = {
        3: "综合质量分（0-100）：URL 通过率 50% + 实测分片下载速度 35% + 响应时延 15%",
        4: "通过代理实际下载首个媒体分片的速度（KB/s）",
        5: "通过代理访问播放列表的耗时",
        7: "代理的实际出口 IP",
        8: "出口 IP 的归属地与运营商",
    }

    def __init__(self, parent=None):
        super().__init__(parent)
        self.rows: list[ProxyResult] = []
        self.index_by_addr: dict[str, int] = {}
        self.urls_count = 1
        self.scanning = False
        self.dark = True

    def rowCount(self, parent=QModelIndex()) -> int:
        return 0 if parent.isValid() else len(self.rows)

    def columnCount(self, parent=QModelIndex()) -> int:
        return 0 if parent.isValid() else len(self.HEADERS)

    def headerData(self, section, orientation, role=Qt.ItemDataRole.DisplayRole):
        if orientation == Qt.Orientation.Horizontal:
            if role == Qt.ItemDataRole.DisplayRole:
                return self.HEADERS[section]
            if role == Qt.ItemDataRole.ToolTipRole:
                return self.HEADER_TIPS.get(section)
        return None

    def flags(self, index):
        return Qt.ItemFlag.ItemIsEnabled | Qt.ItemFlag.ItemIsSelectable

    def _validation_text(self, row: ProxyResult) -> str:
        states = [row.url_validate.get(u, "skip") for u in row.url_ok]
        if not states:
            return "-"
        if "pending" in states:
            return "待校验"
        if "fail" in states:
            return "未通过"
        if "error" in states:
            return "异常"
        return "通过"

    def _note_text(self, row: ProxyResult) -> str:
        parts = []
        if row.url_fail:
            parts.append(f"{len(row.url_fail)} 个 URL 失败")
        if row.note:
            parts.append(row.note)
        return "；".join(parts)

    def data(self, index: QModelIndex, role=Qt.ItemDataRole.DisplayRole):
        if not index.isValid():
            return None
        row = self.rows[index.row()]
        col = index.column()
        ok_count = len([u for u in row.url_ok if row.url_validate.get(u) != "fail"])
        if role == Qt.ItemDataRole.DisplayRole:
            if col == 0:
                if row.state == STATE_PENDING:
                    if not self.scanning:
                        return "待测"
                    return "测试中" if (row.url_ok or row.url_fail) else "排队中"
                return STATE_TEXT.get(row.state, "待测")
            if col == 1:
                return row.addr
            if col == 2:
                return row.ptype
            if col == 3:
                return f"{row.quality:.0f}" if row.quality >= 0 else "-"
            if col == 4:
                return format_speed(row.speed_kbps)
            if col == 5:
                return f"{row.best_rtt:.0f} ms" if row.best_rtt else "-"
            if col == 6:
                return f"{ok_count}/{self.urls_count}"
            if col == 7:
                return row.exit_ip or "-"
            if col == 8:
                parts = [p for p in (row.location, row.isp) if p]
                return " · ".join(parts) if parts else "-"
            if col == 9:
                return self._validation_text(row)
            if col == 10:
                return self._note_text(row)
        elif role == Qt.ItemDataRole.UserRole:
            if col == 0:
                return STATE_RANK.get(row.state, 9)
            if col == 3:
                return row.quality
            if col == 4:
                return row.speed_kbps
            if col == 5:
                return row.best_rtt if row.best_rtt else 1e9
            if col == 6:
                return ok_count
            return self.data(index, Qt.ItemDataRole.DisplayRole) or ""
        elif role == Qt.ItemDataRole.ToolTipRole:
            if col == 1:
                return row.addr
            if col == 4 and row.speed_kbps:
                return f"实测首分片 {row.segment_bytes / 1048576.0:.2f} MB，速度 {format_speed(row.speed_kbps)}"
            if col == 7:
                return row.exit_ip or None
            if col == 8:
                tip = " ".join(p for p in (row.location, row.isp) if p)
                return tip or None
            if col == 10:
                return self._note_text(row) or None
        elif role == self.STATE_ROLE:
            return row.state
        elif role == Qt.ItemDataRole.TextAlignmentRole:
            if col in (0, 2, 3, 4, 5, 6, 9):
                return Qt.AlignmentFlag.AlignCenter
            return int(Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignVCenter)
        elif role == Qt.ItemDataRole.ForegroundRole:
            if col == 10:
                return QColor("#ef4444" if row.state == STATE_INVALID else "#f59e0b" if row.state == STATE_SUSPECT else ("#94a3b8" if self.dark else "#64748b"))
            if col == 3 and row.quality >= 0:
                if row.quality >= 80:
                    return QColor("#22c55e")
                if row.quality >= 60:
                    return QColor("#38bdf8")
                if row.quality >= 40:
                    return QColor("#f59e0b")
                return QColor("#ef4444")
            if col in (7, 8) and row.exit_ip:
                return QColor("#94a3b8" if self.dark else "#475569")
        return None

    def set_rows(self, rows: list[ProxyResult], urls_count: int) -> None:
        self.beginResetModel()
        self.rows = rows
        self.index_by_addr = {r.addr: i for i, r in enumerate(rows)}
        self.urls_count = max(1, urls_count)
        self.endResetModel()

    def upsert(self, row: ProxyResult) -> None:
        idx = self.index_by_addr.get(row.addr)
        if idx is None:
            self.beginInsertRows(QModelIndex(), len(self.rows), len(self.rows))
            self.index_by_addr[row.addr] = len(self.rows)
            self.rows.append(row)
            self.endInsertRows()
        else:
            self.rows[idx] = row
            self.dataChanged.emit(self.index(idx, 0), self.index(idx, len(self.HEADERS) - 1))

    def refresh_all(self) -> None:
        if self.rows:
            self.dataChanged.emit(self.index(0, 0), self.index(len(self.rows) - 1, len(self.HEADERS) - 1))


class RowFilterProxy(QSortFilterProxyModel):
    def __init__(self, parent=None):
        super().__init__(parent)
        self.state_filter = "all"
        self.search = ""
        self.setSortRole(Qt.ItemDataRole.UserRole)
        self.setDynamicSortFilter(True)

    def set_state_filter(self, value: str) -> None:
        self.state_filter = value
        self.invalidateFilter()

    def set_search(self, text: str) -> None:
        self.search = text.strip().lower()
        self.invalidateFilter()

    def filterAcceptsRow(self, source_row: int, source_parent: QModelIndex) -> bool:
        model: ProxyTableModel = self.sourceModel()
        if source_row >= len(model.rows):
            return False
        row = model.rows[source_row]
        if self.state_filter != "all" and row.state != self.state_filter:
            return False
        if not self.search:
            return True
        haystack = " ".join([row.addr, row.exit_ip, row.location, row.isp, row.note, row.ptype]).lower()
        return self.search in haystack

    def lessThan(self, left: QModelIndex, right: QModelIndex) -> bool:
        if left.column() == 0:
            model: ProxyTableModel = self.sourceModel()
            lrow = model.rows[left.row()]
            rrow = model.rows[right.row()]
            lkey = (STATE_RANK.get(lrow.state, 9), lrow.best_rtt or 1e9, -len(lrow.url_ok))
            rkey = (STATE_RANK.get(rrow.state, 9), rrow.best_rtt or 1e9, -len(rrow.url_ok))
            return lkey < rkey
        return super().lessThan(left, right)


class StatCard(QFrame):
    def __init__(self, caption: str, color: str, parent=None):
        super().__init__(parent)
        self.setObjectName("StatCard")
        self.setSizePolicy(QSizePolicy.Policy.Expanding, QSizePolicy.Policy.Fixed)
        layout = QVBoxLayout(self)
        layout.setContentsMargins(14, 10, 14, 10)
        layout.setSpacing(2)
        self.value = QLabel("0")
        self.value.setObjectName("StatValue")
        self.value.setStyleSheet(f"color: {color}; background: transparent; border: none;")
        caption_label = QLabel(caption)
        caption_label.setObjectName("StatCaption")
        caption_label.setStyleSheet("background: transparent; border: none;")
        layout.addWidget(self.value)
        layout.addWidget(caption_label)

    def set_value(self, text: str) -> None:
        self.value.setText(text)


class EngineBus(QObject):
    line = Signal(str)
    event = Signal(str, dict)
    finished = Signal(int, bool)


class ValidationBus(QObject):
    done = Signal(str, str, str, str, float, float, int)  # addr,url,state,note,rtt,speed,bytes


class ValidationTask(QRunnable):
    def __init__(self, bus: ValidationBus, ptype: str, addr: str, url: str, timeout: float, mode: str):
        super().__init__()
        self.bus = bus
        self.ptype = ptype
        self.addr = addr
        self.url = url
        self.timeout = timeout
        self.mode = mode

    def run(self) -> None:
        result = validate_target(self.ptype, self.addr, self.url, self.timeout, self.mode)
        self.bus.done.emit(self.addr, self.url, result.state, result.note,
                           result.rtt_ms, result.speed_kbps, result.segment_bytes)


class MainWindow(QMainWindow):
    def __init__(self, dark: bool = True, restore: bool = True):
        super().__init__()
        self._restore_enabled = restore
        self.settings = load_settings()
        self.dark = dark
        self.session: ScanSession | None = None
        self.runner: EngineRunner | None = None
        self.started_at = 0.0
        self.scanning = False
        self.stopping = False
        self.engine_path = find_engine(self.settings.get("engine_path"))
        self.validation_scheduled: set[tuple[str, str]] = set()
        self.validating = 0
        self.pool = QThreadPool.globalInstance()
        self.pool.setMaxThreadCount(24)
        self.engine_bus = EngineBus(self)
        self.engine_bus.line.connect(self.on_engine_line)
        self.engine_bus.event.connect(self.on_engine_event)
        self.engine_bus.finished.connect(self.on_engine_finished)
        self.validation_bus = ValidationBus(self)
        self.validation_bus.done.connect(self.on_validation_done)
        self._stats_timer = QTimer(self)
        self._stats_timer.setSingleShot(True)
        self._stats_timer.setInterval(150)
        self._stats_timer.timeout.connect(self.refresh_stats)
        self._clock_timer = QTimer(self)
        self._clock_timer.setInterval(1000)
        self._clock_timer.timeout.connect(self._tick_clock)
        self.setWindowTitle(f"{APP_NAME} v{APP_VERSION}")
        icon = resource_path("app", "assets", "icon.ico")
        if icon.exists():
            self.setWindowIcon(QIcon(str(icon)))
        self.build_ui()
        self.apply_theme(self.dark)
        if self._restore_enabled:
            self.restore_state()

    # ---------- UI ----------
    def build_ui(self) -> None:
        root = QWidget()
        root.setObjectName("Root")
        self.setCentralWidget(root)
        outer = QVBoxLayout(root)
        outer.setContentsMargins(0, 0, 0, 0)
        outer.setSpacing(0)

        header = QFrame()
        header.setObjectName("Header")
        header_layout = QHBoxLayout(header)
        header_layout.setContentsMargins(20, 12, 20, 12)
        header_layout.setSpacing(12)
        title_box = QVBoxLayout()
        title_box.setSpacing(0)
        title = QLabel(APP_NAME)
        title.setObjectName("AppTitle")
        subtitle = QLabel("proxy.exe 引擎 · 实测分片速度与质量排序 · 入口/出口可见 · 支持实际播放验证")
        subtitle.setObjectName("AppSub")
        title_box.addWidget(title)
        title_box.addWidget(subtitle)
        header_layout.addLayout(title_box)
        header_layout.addStretch(1)
        self.engine_chip = QLabel("引擎：检测中…")
        self.engine_chip.setObjectName("EngineChip")
        header_layout.addWidget(self.engine_chip)
        choose_engine = QPushButton("更换引擎")
        choose_engine.setObjectName("Ghost")
        choose_engine.clicked.connect(self.choose_engine)
        header_layout.addWidget(choose_engine)
        self.theme_button = QPushButton("浅色模式" if self.dark else "深色模式")
        self.theme_button.setObjectName("Ghost")
        self.theme_button.clicked.connect(self.toggle_theme)
        header_layout.addWidget(self.theme_button)
        outer.addWidget(header)

        body = QWidget()
        body_layout = QHBoxLayout(body)
        body_layout.setContentsMargins(16, 14, 16, 12)
        body_layout.setSpacing(0)
        self.splitter = QSplitter(Qt.Orientation.Horizontal)
        self.splitter.setChildrenCollapsible(False)
        body_layout.addWidget(self.splitter)
        outer.addWidget(body, 1)

        left = QWidget()
        left_layout = QVBoxLayout(left)
        left_layout.setContentsMargins(0, 0, 8, 0)
        left_layout.setSpacing(10)

        proxy_group = QGroupBox("代理列表（粘贴任意文本，自动提取 IP:端口）")
        proxy_layout = QVBoxLayout(proxy_group)
        proxy_layout.setSpacing(8)
        self.proxy_text = SmartProxyEdit()
        self.proxy_text.setPlaceholderText("可直接粘贴任意内容，例如：\n1.2.3.4:1080  5.6.7.8:7890\nsocks5://9.9.9.9:1080, 1.1.1.1 8080\n自动识别、去重并规范为每行一个")
        self.proxy_text.setFont(QFont("Consolas", 9))
        self.proxy_text.textChanged.connect(self.update_input_counts)
        self.proxy_text.smartImported.connect(self.on_proxies_imported)
        proxy_layout.addWidget(self.proxy_text, 1)
        proxy_btns = QHBoxLayout()
        proxy_btns.setSpacing(6)
        import_btn = QPushButton("导入文件")
        import_btn.clicked.connect(self.import_proxies)
        dedupe_btn = QPushButton("智能整理")
        dedupe_btn.setToolTip("重新识别当前文本中的所有 IP:端口，去掉重复与无效项")
        dedupe_btn.clicked.connect(self.dedupe_proxies)
        clear_btn = QPushButton("清空")
        clear_btn.clicked.connect(lambda: self.proxy_text.clear())
        self.proxy_count = QLabel("0 个")
        self.proxy_count.setStyleSheet("color: #8fa3bf; background: transparent;")
        proxy_btns.addWidget(import_btn)
        proxy_btns.addWidget(dedupe_btn)
        proxy_btns.addWidget(clear_btn)
        proxy_btns.addStretch(1)
        proxy_btns.addWidget(self.proxy_count)
        proxy_layout.addLayout(proxy_btns)
        left_layout.addWidget(proxy_group, 5)

        url_group = QGroupBox("测试 URL（勾选内置或自定义）")
        url_layout = QVBoxLayout(url_group)
        url_layout.setSpacing(8)
        self.url_text = QPlainTextEdit()
        self.url_text.setPlaceholderText("http://example.com/live/index.m3u8")
        self.url_text.setFont(QFont("Consolas", 9))
        self.url_text.textChanged.connect(self.update_input_counts)
        url_layout.addWidget(self.url_text, 1)
        url_btns = QHBoxLayout()
        url_btns.setSpacing(6)
        choose_urls_btn = QPushButton("选择 URL…")
        choose_urls_btn.setToolTip("弹出勾选窗口：可选择内置 URL，并保留自定义 URL")
        choose_urls_btn.clicked.connect(self.choose_urls)
        clear_urls = QPushButton("清空")
        clear_urls.clicked.connect(lambda: self.url_text.clear())
        self.url_count = QLabel("0 个")
        self.url_count.setStyleSheet("color: #8fa3bf; background: transparent;")
        url_btns.addWidget(choose_urls_btn)
        url_btns.addWidget(clear_urls)
        url_btns.addStretch(1)
        url_btns.addWidget(self.url_count)
        url_layout.addLayout(url_btns)
        left_layout.addWidget(url_group, 3)

        config_group = QGroupBox("扫描设置")
        cfg = QGridLayout(config_group)
        cfg.setHorizontalSpacing(10)
        cfg.setVerticalSpacing(8)
        cfg.setColumnStretch(1, 1)
        cfg.setColumnStretch(3, 1)

        self.ptype_combo = QComboBox()
        self.ptype_combo.addItems(list(PTYPE_MAP.keys()))
        self.threads_spin = QSpinBox()
        self.threads_spin.setRange(1, 500)
        self.threads_spin.setValue(50)
        self.timeout_spin = QSpinBox()
        self.timeout_spin.setRange(3, 120)
        self.timeout_spin.setValue(10)
        self.timeout_spin.setSuffix(" 秒")
        self.attempts_spin = QSpinBox()
        self.attempts_spin.setRange(1, 10)
        self.attempts_spin.setValue(2)
        self.attempts_spin.setSuffix(" 次")
        self.threshold_combo = QComboBox()
        self.threshold_combo.addItems(["任一 URL 通过", "全部 URL 通过", "至少 N 个通过"])
        self.at_least_spin = QSpinBox()
        self.at_least_spin.setRange(1, 99)
        self.at_least_spin.setValue(1)
        self.at_least_spin.setEnabled(False)
        self.threshold_combo.currentIndexChanged.connect(
            lambda i: self.at_least_spin.setEnabled(i == 2))
        self.validate_combo = QComboBox()
        self.validate_combo.addItems(["播放列表内容校验（推荐）", "仅状态码", "关闭校验"])
        cfg.addWidget(QLabel("代理类型"), 0, 0)
        cfg.addWidget(self.ptype_combo, 0, 1)
        cfg.addWidget(QLabel("并发线程"), 0, 2)
        cfg.addWidget(self.threads_spin, 0, 3)
        cfg.addWidget(QLabel("超时"), 1, 0)
        cfg.addWidget(self.timeout_spin, 1, 1)
        cfg.addWidget(QLabel("尝试次数"), 1, 2)
        cfg.addWidget(self.attempts_spin, 1, 3)
        cfg.addWidget(QLabel("通过条件"), 2, 0)
        threshold_row = QHBoxLayout()
        threshold_row.setSpacing(6)
        threshold_row.addWidget(self.threshold_combo, 1)
        threshold_row.addWidget(self.at_least_spin)
        cfg.addLayout(threshold_row, 2, 1, 1, 3)
        cfg.addWidget(QLabel("内容校验"), 3, 0)
        cfg.addWidget(self.validate_combo, 3, 1, 1, 3)
        left_layout.addWidget(config_group, 0)

        action_row = QHBoxLayout()
        action_row.setSpacing(10)
        self.start_btn = QPushButton("开始扫描")
        self.start_btn.setObjectName("Primary")
        self.start_btn.setMinimumHeight(38)
        self.start_btn.clicked.connect(self.start_scan)
        self.stop_btn = QPushButton("停止")
        self.stop_btn.setObjectName("Danger")
        self.stop_btn.setMinimumHeight(38)
        self.stop_btn.setEnabled(False)
        self.stop_btn.clicked.connect(self.stop_scan)
        action_row.addWidget(self.start_btn, 3)
        action_row.addWidget(self.stop_btn, 1)
        left_layout.addLayout(action_row)
        progress_row = QHBoxLayout()
        progress_row.setSpacing(6)
        progress_caption = QLabel("测试进度")
        progress_caption.setObjectName("ProgressCaption")
        self.progress_label = QLabel("已测 0/0 · 等待开始")
        self.progress_label.setObjectName("ProgressInfo")
        progress_row.addWidget(progress_caption)
        progress_row.addStretch(1)
        progress_row.addWidget(self.progress_label)
        left_layout.addLayout(progress_row)
        self.progress = QProgressBar()
        self.progress.setRange(0, 100)
        self.progress.setValue(0)
        left_layout.addWidget(self.progress)
        left.setMinimumWidth(380)
        left.setMaximumWidth(520)

        right = QWidget()
        right_layout = QVBoxLayout(right)
        right_layout.setContentsMargins(8, 0, 0, 0)
        right_layout.setSpacing(10)
        stats_row = QHBoxLayout()
        stats_row.setSpacing(10)
        self.card_total = StatCard("总代理数", "#8fa3bf")
        self.card_tested = StatCard("已测数量", "#60a5fa")
        self.card_valid = StatCard("有效代理", "#22c55e")
        self.card_suspect = StatCard("可疑/校验未过", "#f59e0b")
        self.card_invalid = StatCard("失效代理", "#ef4444")
        self.card_speed = StatCard("平均分片速度", "#38bdf8")
        self.card_speed.setToolTip("有效代理实测首分片下载速度的平均值")
        for card in (self.card_total, self.card_tested, self.card_valid,
                     self.card_suspect, self.card_invalid, self.card_speed):
            stats_row.addWidget(card)
        right_layout.addLayout(stats_row)

        toolbar = QHBoxLayout()
        toolbar.setSpacing(8)
        self.search_box = QLineEdit()
        self.search_box.setPlaceholderText("搜索代理 / 出口 IP / 归属地 / 运营商")
        self.search_box.setClearButtonEnabled(True)
        self.filter_combo = QComboBox()
        self.filter_combo.addItem("全部状态", "all")
        self.filter_combo.addItem("仅有效", STATE_VALID)
        self.filter_combo.addItem("仅可疑", STATE_SUSPECT)
        self.filter_combo.addItem("仅失败", STATE_INVALID)
        self.filter_combo.addItem("仅待测", STATE_PENDING)
        self.play_btn = QPushButton("播放选中代理")
        self.play_btn.setToolTip("通过选中的代理实时播放 m3u8，用实际播放效果验证质量")
        self.play_btn.clicked.connect(self.play_selected)
        copy_btn = QPushButton("复制有效代理")
        copy_btn.clicked.connect(self.copy_valid)
        self.export_btn = QPushButton("导出结果")
        export_menu = QMenu(self.export_btn)
        export_menu.addAction("导出为 TXT", lambda: self.export_results("txt"))
        export_menu.addAction("导出为 CSV（Excel）", lambda: self.export_results("csv"))
        self.export_btn.setMenu(export_menu)
        toolbar.addWidget(self.search_box, 1)
        toolbar.addWidget(self.filter_combo)
        toolbar.addWidget(self.play_btn)
        toolbar.addWidget(copy_btn)
        toolbar.addWidget(self.export_btn)
        right_layout.addLayout(toolbar)

        self.model = ProxyTableModel(self)
        self.proxy_model = RowFilterProxy(self)
        self.proxy_model.setSourceModel(self.model)
        self.table = QTableView()
        self.table.setModel(self.proxy_model)
        self.table.setSortingEnabled(True)
        self.proxy_model.sort(-1)
        self.table.setSelectionBehavior(QAbstractItemView.SelectionBehavior.SelectRows)
        self.table.setSelectionMode(QAbstractItemView.SelectionMode.ExtendedSelection)
        self.table.setEditTriggers(QAbstractItemView.EditTrigger.NoEditTriggers)
        self.table.setAlternatingRowColors(True)
        self.table.setShowGrid(False)
        self.table.verticalHeader().setVisible(False)
        self.table.verticalHeader().setDefaultSectionSize(34)
        self.table.horizontalHeader().setHighlightSections(False)
        self.table.horizontalHeader().setStretchLastSection(True)
        self.table.horizontalHeader().setSortIndicatorShown(True)
        widths = {0: 62, 1: 130, 2: 86, 3: 56, 4: 84, 5: 64, 6: 66, 7: 106, 8: 128, 9: 56}
        for col, width in widths.items():
            self.table.setColumnWidth(col, width)
        self.table.horizontalHeader().setSectionResizeMode(10, QHeaderView.ResizeMode.Stretch)
        self.table.setItemDelegateForColumn(0, StatusPillDelegate(self.table))
        self.table.doubleClicked.connect(lambda _: self.play_selected())
        self.table.setContextMenuPolicy(Qt.ContextMenuPolicy.CustomContextMenu)
        self.table.customContextMenuRequested.connect(self.show_table_menu)
        right_layout.addWidget(self.table, 1)

        log_group = QGroupBox("运行日志")
        log_layout = QVBoxLayout(log_group)
        log_layout.setContentsMargins(8, 18, 8, 8)
        self.log_text = QPlainTextEdit()
        self.log_text.setReadOnly(True)
        self.log_text.setFont(QFont("Consolas", 8))
        self.log_text.setMaximumBlockCount(3000)
        self.log_text.setPlaceholderText("扫描输出将显示在这里")
        log_layout.addWidget(self.log_text)
        log_group.setMaximumHeight(190)
        right_layout.addWidget(log_group)

        self.splitter.addWidget(left)
        self.splitter.addWidget(right)
        self.splitter.setStretchFactor(0, 0)
        self.splitter.setStretchFactor(1, 1)
        self.splitter.setSizes([400, 1000])

        status = self.statusBar()
        self.status_engine = QLabel("引擎：检测中…")
        self.status_hint = QLabel("")
        self.status_hint.setObjectName("StatusHint")
        self.status_progress = QLabel("进度 0/0")
        self.status_state = QLabel("状态：就绪")
        self.status_clock = QLabel("用时 00:00")
        status.addWidget(self.status_engine)
        status.addWidget(self.status_hint, 1)
        status.addPermanentWidget(self.status_progress)
        status.addPermanentWidget(self.status_state)
        status.addPermanentWidget(self.status_clock)
        self._hint_timer = QTimer(self)
        self._hint_timer.setSingleShot(True)
        self._hint_timer.timeout.connect(lambda: self.status_hint.setText(""))
        self.search_box.textChanged.connect(lambda t: self.proxy_model.set_search(t))
        self.filter_combo.currentIndexChanged.connect(
            lambda i: self.proxy_model.set_state_filter(self.filter_combo.itemData(i)))
        QShortcut(QKeySequence("Ctrl+Return"), self, self.start_scan)
        QShortcut(QKeySequence("Esc"), self, self.stop_scan)
        self.update_engine_label()
        self.update_input_counts()

    def apply_theme(self, dark: bool) -> None:
        self.dark = dark
        QApplication.instance().setStyleSheet(QSS_TEMPLATE.substitute(PALETTES["dark" if dark else "light"]))
        self.theme_button.setText("浅色模式" if dark else "深色模式")
        self.model.dark = dark
        delegate = self.table.itemDelegateForColumn(0)
        if isinstance(delegate, StatusPillDelegate):
            delegate.dark = dark
        self.model.refresh_all()
        self.table.viewport().update()

    def toggle_theme(self) -> None:
        self.apply_theme(not self.dark)
        self.settings["theme"] = "dark" if self.dark else "light"

    def restore_state(self) -> None:
        s = self.settings
        self.proxy_text.setPlainText(s.get("proxy_text", ""))
        self.url_text.setPlainText(s.get("url_text", ""))
        if not self.url_text.toPlainText().strip():
            self.url_text.setPlainText("\n".join(EXAMPLE_URLS))
        try:
            self.resize(int(s.get("width", 1380)), int(s.get("height", 880)))
            if s.get("x") is not None:
                self.move(int(s["x"]), int(s["y"]))
        except Exception:
            self.resize(1400, 880)
        theme = s.get("theme")
        if theme in ("dark", "light"):
            self.apply_theme(theme == "dark")
        self.threads_spin.setValue(int(s.get("threads", 50)))
        self.timeout_spin.setValue(int(s.get("timeout", 10)))
        self.attempts_spin.setValue(int(s.get("attempts", 2)))
        ptype = s.get("ptype", "SOCKS5")
        if ptype in PTYPE_MAP:
            self.ptype_combo.setCurrentText(ptype)
        threshold = s.get("threshold", 0)
        self.threshold_combo.setCurrentIndex(int(threshold) if threshold in (0, 1, 2) else 0)
        self.at_least_spin.setValue(int(s.get("at_least", 1)))
        validate_mode = int(s.get("validate_mode", 0))
        self.validate_combo.setCurrentIndex(validate_mode if validate_mode in (0, 1, 2) else 0)
        self.update_input_counts()

    def persist_settings(self) -> None:
        coords = self.geometry()
        self.settings.update({
            "proxy_text": self.proxy_text.toPlainText()[-300000:],
            "url_text": self.url_text.toPlainText()[-200000:],
            "threads": self.threads_spin.value(),
            "timeout": self.timeout_spin.value(),
            "attempts": self.attempts_spin.value(),
            "ptype": self.ptype_combo.currentText(),
            "threshold": self.threshold_combo.currentIndex(),
            "at_least": self.at_least_spin.value(),
            "validate_mode": self.validate_combo.currentIndex(),
            "theme": "dark" if self.dark else "light",
            "engine_path": self.engine_path or "",
            "width": coords.width(), "height": coords.height(),
            "x": coords.x(), "y": coords.y(),
        })
        save_settings(self.settings)

    # ---------- helpers ----------
    def update_engine_label(self) -> None:
        if self.engine_path:
            p = Path(self.engine_path)
            if getattr(sys, "_MEIPASS", None) and str(p).startswith(str(Path(sys._MEIPASS))):
                text = "引擎：内置 proxy.exe"
            else:
                text = f"引擎：{p.name}"
            self.engine_chip.setText(text)
            self.engine_chip.setToolTip(str(p))
            self.status_engine.setText(f"引擎：{p}")
        else:
            self.engine_chip.setText("引擎：未找到 proxy.exe")
            self.status_engine.setText("引擎：未找到，请点击“更换引擎”指定")

    def choose_engine(self) -> None:
        path, _ = QFileDialog.getOpenFileName(self, "选择 proxy.exe", str(Path(self.engine_path or "").parent),
                                              "可执行文件 (*.exe);;所有文件 (*.*)")
        if path:
            self.engine_path = path
            self.settings["engine_path"] = path
            save_settings(self.settings)
            self.update_engine_label()
            self.log(f"已切换引擎：{path}")

    def update_input_counts(self) -> None:
        proxies = extract_proxies(self.proxy_text.toPlainText())
        urls = split_url_lines(self.url_text.toPlainText())
        self.proxy_count.setText(f"{len(proxies)} 个")
        self.url_count.setText(f"{len(urls)} 个")

    def on_proxies_imported(self, found: int, added: int, invalid: int) -> None:
        if not found:
            self.notify("未识别到 IP:端口：支持 IP:端口、IP 空格 端口、socks5:// 前缀等格式", 6000)
            return
        total = len(extract_proxies(self.proxy_text.toPlainText()))
        msg = f"智能识别 {found} 个地址，新增 {added} 个"
        if invalid:
            msg += f"，忽略 {invalid} 个非法端口"
        self.log(msg + f"，当前共 {total} 个")
        self.notify(msg, 4000)

    def import_proxies(self) -> None:
        path, _ = QFileDialog.getOpenFileName(self, "导入代理列表", "", "文本/CSV (*.txt *.csv);;所有文件 (*.*)")
        if not path:
            return
        text = ""
        for enc in ("utf-8-sig", "gbk", "latin1"):
            try:
                text = Path(path).read_text(encoding=enc)
                break
            except Exception:
                continue
        result = extract_proxies_detailed(text)
        if not result.proxies:
            QMessageBox.warning(self, "导入失败", "文件中没有找到 IP:端口 格式的代理")
            return
        self.proxy_text.setPlainText("\n".join(result.proxies))
        msg = f"已从文件导入 {len(result.proxies)} 个代理（自动去重）"
        if result.invalid:
            msg += f"，忽略 {result.invalid} 个非法端口"
        self.log(msg)

    def dedupe_proxies(self) -> None:
        result = extract_proxies_detailed(self.proxy_text.toPlainText())
        if not result.proxies:
            QMessageBox.information(self, "智能整理", "当前文本中没有识别到 IP:端口")
            return
        self.proxy_text.setPlainText("\n".join(result.proxies))
        msg = f"智能整理完成：识别 {len(result.proxies)} 个代理"
        if result.duplicates:
            msg += f"，去重 {result.duplicates} 个"
        if result.invalid:
            msg += f"，忽略 {result.invalid} 个非法项"
        self.log(msg)

    def choose_urls(self) -> None:
        dialog = UrlPickerDialog(self.url_text.toPlainText(), self)
        if dialog.exec() != QDialog.DialogCode.Accepted:
            return
        urls = dialog.selected_urls()
        self.url_text.setPlainText("\n".join(urls))
        builtin = len([u for u in urls if u in EXAMPLE_URLS])
        self.log(f"测试 URL 已更新：内置 {builtin} 个，自定义 {len(urls) - builtin} 个")
        if not urls:
            self.notify("当前没有选择任何测试 URL", 4000)

    def notify(self, text: str, msec: int = 5000) -> None:
        self.status_hint.setText(text)
        self._hint_timer.start(msec)

    def log(self, message: str) -> None:
        stamp = datetime.now().strftime("%H:%M:%S")
        self.log_text.appendPlainText(f"[{stamp}] {message}")

    def on_engine_line(self, line: str) -> None:
        self.log_text.appendPlainText(line)

    # ---------- scan ----------
    def start_scan(self) -> None:
        if self.scanning:
            return
        extraction = extract_proxies_detailed(self.proxy_text.toPlainText())
        proxies = extraction.proxies
        urls = split_url_lines(self.url_text.toPlainText())
        if not proxies:
            QMessageBox.warning(self, "无法开始", "请先填入代理列表（IP:端口，可粘贴任意文本自动识别）")
            return
        if not urls:
            QMessageBox.warning(self, "无法开始", "请先勾选或输入至少一个测试 URL")
            return
        if extraction.duplicates or extraction.invalid:
            self.log(f"输入整理：识别 {len(proxies)} 个唯一代理，忽略重复 {extraction.duplicates} 个、"
                     f"非法项 {extraction.invalid} 个")
        if not self.engine_path or not Path(self.engine_path).is_file():
            self.choose_engine()
            if not self.engine_path or not Path(self.engine_path).is_file():
                QMessageBox.critical(self, "缺少引擎", "未找到 proxy.exe，无法开始扫描")
                return
        ptype_label = self.ptype_combo.currentText()
        ptype = PTYPE_MAP[ptype_label]
        threshold = ["any", "all", "at_least"][self.threshold_combo.currentIndex()]
        at_least = self.at_least_spin.value() if threshold == "at_least" else 1
        vmode = ["playlist", "status", "off"][self.validate_combo.currentIndex()]
        self.session = ScanSession(proxies, urls, ptype, threshold, at_least, vmode)
        self.validation_scheduled.clear()
        self.validating = 0
        self.stopping = False
        for addr in proxies:
            self.session.rows[addr] = ProxyResult(addr=addr, ptype=ptype_label)
        self.model.scanning = True
        self.model.set_rows(list(self.session.rows.values()), len(urls))
        self.model.scanning = True
        self.proxy_model.sort(-1)
        self.search_box.clear()
        self.filter_combo.setCurrentIndex(0)
        self.log_text.clear()
        self.started_at = time.monotonic()
        self.progress.setRange(0, max(1, len(proxies)))
        self.progress.setValue(0)
        self._update_progress()
        self.scanning = True
        self.set_controls_enabled(False)
        self.status_state.setText("状态：扫描中…")
        self._clock_timer.start()
        self.log(f"开始扫描：{len(proxies)} 个代理 × {len(urls)} 个 URL，类型 {ptype_label}，"
                 f"并发 {self.threads_spin.value()}，超时 {self.timeout_spin.value()} 秒，"
                 f"尝试 {self.attempts_spin.value()} 次，通过条件 {self.threshold_combo.currentText()}")
        options = {
            "ptype": ptype,
            "timeout": self.timeout_spin.value(),
            "attempts": self.attempts_spin.value(),
            "threads": self.threads_spin.value(),
        }
        self.runner = EngineRunner(self.engine_path, proxies, urls, options,
                                   lambda kind, data: self.engine_bus.event.emit(kind, data),
                                   lambda line: self.engine_bus.line.emit(line),
                                   lambda code, stopped: self.engine_bus.finished.emit(code, stopped))
        self.runner.start()

    def set_controls_enabled(self, enabled: bool) -> None:
        for w in (self.start_btn, self.proxy_text, self.url_text, self.ptype_combo,
                  self.threads_spin, self.timeout_spin, self.attempts_spin,
                  self.threshold_combo, self.at_least_spin, self.validate_combo):
            w.setEnabled(enabled)
        self.stop_btn.setEnabled(not enabled)

    def stop_scan(self) -> None:
        if not self.scanning or self.stopping:
            return
        self.stopping = True
        self.status_state.setText("状态：正在停止…")
        self.log("正在停止扫描…")
        if self.runner:
            self.runner.stop()

    def on_engine_event(self, kind: str, data: dict) -> None:
        if not self.session:
            return
        if kind == "success":
            row = self.session.on_success(data)
            self.model.upsert(row)
            url = data.get("url") or ""
            if url and self.session.needs_validation(row, url):
                self.schedule_validation(row, url)
        elif kind == "failure":
            row = self.session.on_failure(data)
            self.model.upsert(row)
        self._stats_timer.start()
        self._update_progress()

    def schedule_validation(self, row: ProxyResult, url: str) -> None:
        if self.stopping:
            return
        key = (row.addr, url)
        if key in self.validation_scheduled:
            return
        self.validation_scheduled.add(key)
        mode = "playlist" if self.session.validate_mode == "playlist" else "status"
        task = ValidationTask(self.validation_bus, PTYPE_MAP.get(row.ptype.upper(), self.session.ptype),
                              row.addr, url, float(self.timeout_spin.value()), mode)
        self.validating += 1
        self.pool.start(task)

    def on_validation_done(self, addr: str, url: str, state: str, note: str, rtt: float,
                           speed_kbps: float, segment_bytes: int) -> None:
        self.validating = max(0, self.validating - 1)
        if not self.session:
            return
        row = self.session.on_validation(addr, url, state, note, rtt, speed_kbps, segment_bytes)
        if row:
            self.model.upsert(row)
        self._stats_timer.start()

    def on_engine_finished(self, code: int, stopped: bool) -> None:
        self.scanning = False
        self.stopping = False
        self._clock_timer.stop()
        if self.session:
            if self.validating:
                self.log(f"引擎已结束，仍有 {self.validating} 个 URL 校验任务在后台完成…")
            self.session.finalize(stopped)
            self.model.scanning = False
            self.model.refresh_all()
            counts = self.session.counts()
            self.progress.setValue(min(self.progress.maximum(), counts["tested"]))
            self.refresh_stats()
            self.apply_quality_sort()
            summary = (f"扫描完成：有效 {counts['valid']}，可疑 {counts['suspect']}，"
                       f"失败 {counts['invalid']}，已测 {counts['tested']}/{counts['total']}，"
                       f"平均分片速度 {format_speed(counts['avg_speed'])}")
            if stopped:
                summary = "扫描已停止：" + summary
            self.log(summary)
            top = sorted((r for r in self.session.rows.values() if r.state == STATE_VALID),
                         key=lambda r: r.quality, reverse=True)[:3]
            if top:
                self.log("质量前三：" + "；".join(
                    f"{r.addr}（{r.quality:.0f} 分，{format_speed(r.speed_kbps)}）" for r in top))
            self.status_state.setText("状态：" + ("已停止" if stopped else "就绪"))
        self.set_controls_enabled(True)
        if self.session:
            self._apply_progress_final()

    def _apply_progress_final(self) -> None:
        self._update_progress()

    def _update_progress(self) -> None:
        if not self.session:
            self.progress_label.setText("已测 0/0 · 等待开始")
            self.status_progress.setText("进度 0/0")
            return
        rows = list(self.session.rows.values())
        total = len(self.session.proxies) or len(rows) or 1
        counts = self.session.counts()
        done = min(counts["tested"], total)
        active = sum(1 for r in rows
                     if r.state == STATE_PENDING and (r.url_ok or r.url_fail))
        parts = [f"已测 {done}/{total}"]
        if active:
            parts.append(f"进行中 {active}")
        if self.validating:
            parts.append(f"校验中 {self.validating}")
        if done >= total and total > 0:
            parts.append("完成" if not (self.scanning or self.validating or active) else "收尾中")
        self.progress_label.setText(" · ".join(parts))
        self.progress.setRange(0, max(1, total))
        self.progress.setValue(min(total, done))
        self.progress.setFormat(f"{done}/{total}")
        self.status_progress.setText(f"进度 {done}/{total}")

    def _tick_clock(self) -> None:
        elapsed = int(time.monotonic() - self.started_at) if self.started_at else 0
        self.status_clock.setText(f"用时 {elapsed // 60:02d}:{elapsed % 60:02d}")

    def refresh_stats(self) -> None:
        if not self.session:
            return
        c = self.session.counts()
        self.card_total.set_value(str(c["total"]))
        self.card_tested.set_value(str(c["tested"]))
        self.card_valid.set_value(str(c["valid"]))
        self.card_suspect.set_value(str(c["suspect"]))
        self.card_invalid.set_value(str(c["invalid"]))
        speed = c["avg_speed"]
        if speed >= 1024:
            self.card_speed.set_value(f"{speed / 1024:.1f} MB/s")
        else:
            self.card_speed.set_value(f"{speed:.0f} KB/s" if speed else "-")
        self.card_valid.setToolTip(f"平均质量分：{c['avg_quality']:.0f}" if c["avg_quality"] else "平均质量分：-")
        self._update_progress()

    # ---------- results ----------
    def apply_quality_sort(self) -> None:
        self.table.sortByColumn(3, Qt.SortOrder.DescendingOrder)
        self.notify("已按质量分排序：URL 通过率 + 实测分片速度 + 时延，点击表头可切换", 7000)

    def selected_row(self):
        indexes = self.table.selectionModel().selectedRows()
        if not indexes:
            return None
        return self.model.rows[self.proxy_model.mapToSource(indexes[0]).row()]

    def show_table_menu(self, pos) -> None:
        index = self.table.indexAt(pos)
        if not index.isValid():
            return
        if not self.table.selectionModel().isSelected(index):
            self.table.selectRow(index.row())
        menu = QMenu(self)
        act_play = menu.addAction("播放测试（通过此代理）")
        menu.addSeparator()
        act_addr = menu.addAction("复制入口代理地址")
        act_row = menu.addAction("复制整行信息")
        chosen = menu.exec(self.table.viewport().mapToGlobal(pos))
        if chosen == act_play:
            self.play_selected()
        elif chosen == act_addr:
            self.copy_selected(True)
        elif chosen == act_row:
            self.copy_selected(False)

    def play_selected(self) -> None:
        row = self.selected_row()
        if row is None:
            QMessageBox.information(self, "播放测试", "请先在结果列表中选择一个代理（可双击该行）")
            return
        try:
            from .player import MULTIMEDIA_AVAILABLE, MULTIMEDIA_ERROR, PlaybackDialog
        except Exception as exc:
            QMessageBox.critical(self, "播放不可用", f"播放组件加载失败：{exc}")
            return
        if not MULTIMEDIA_AVAILABLE:
            QMessageBox.information(
                self, "播放不可用",
                "当前环境缺少 QtMultimedia 多媒体组件，无法播放视频。\n"
                f"详细信息：{MULTIMEDIA_ERROR}")
            return
        urls = split_url_lines(self.url_text.toPlainText())
        passed = [u for u in row.url_ok if row.url_validate.get(u) in ("pass", "skip")]
        if passed:
            url = min(passed, key=lambda u: row.url_ok.get(u, 1e9))
        elif row.last_url:
            url = row.last_url
        elif urls:
            url = urls[0]
        else:
            QMessageBox.information(self, "播放测试", "没有可用的播放 URL，请先选择测试 URL")
            return
        exit_text = " ".join(p for p in (row.exit_ip, row.location, row.isp) if p)
        ptype = PTYPE_MAP.get(row.ptype.upper())
        if not ptype and self.session:
            ptype = self.session.ptype
        ptype = ptype or "socks5"
        dialog = PlaybackDialog(self, ptype, row.addr, url, exit_text,
                                float(self.timeout_spin.value()))
        dialog.setAttribute(Qt.WidgetAttribute.WA_DeleteOnClose)
        dialog.show()
        self.log(f"打开播放测试：{row.addr}（出口 {exit_text or '未知'}）→ {url}")
        self.notify("播放窗口已打开：窗口内显示实时下载速度和分片情况", 5000)

    def copy_valid(self) -> None:
        if not self.session:
            return
        addrs = [r.addr for r in self.session.rows.values() if r.state == STATE_VALID]
        if not addrs:
            self.notify("没有有效代理可复制", 3000)
            return
        QApplication.clipboard().setText("\n".join(addrs))
        self.log(f"已复制 {len(addrs)} 个有效代理到剪贴板")

    def copy_selected(self, only_addr: bool = False) -> None:
        indexes = self.table.selectionModel().selectedRows()
        if not indexes:
            return
        lines = []
        for idx in indexes:
            row = self.model.rows[self.proxy_model.mapToSource(idx).row()]
            if only_addr:
                lines.append(row.addr)
            else:
                exit_text = " ".join(p for p in (row.exit_ip, row.location, row.isp) if p)
                lines.append(f"{row.addr}\t{STATE_TEXT.get(row.state, '')}\t质量 {row.quality:.0f}\t"
                             f"{format_speed(row.speed_kbps)}\t响应 {row.best_rtt:.0f}ms\t出口 {exit_text or '-'}")
        QApplication.clipboard().setText("\n".join(lines))
        self.log(f"已复制 {len(lines)} 行")

    def export_results(self, fmt: str) -> None:
        if not self.session or not self.session.rows:
            QMessageBox.information(self, "提示", "暂无结果可导出")
            return
        default_name = f"socks5_result_{datetime.now().strftime('%Y%m%d_%H%M%S')}.{fmt}"
        path, _ = QFileDialog.getSaveFileName(self, "导出结果", str(Path.home() / "Desktop" / default_name),
                                              "TXT (*.txt)" if fmt == "txt" else "CSV (*.csv)")
        if not path:
            return
        rows = list(self.session.rows.values())
        try:
            if fmt == "csv":
                with open(path, "w", encoding="utf-8-sig", newline="") as f:
                    writer = csv.writer(f)
                    writer.writerow(["状态", "入口代理", "类型", "质量分", "分片速度(KB/s)", "响应(ms)",
                                     "成功URL数", "失败URL数", "出口IP", "出口归属地", "出口运营商",
                                     "内容校验", "备注", "代理地址"])
                    for r in rows:
                        writer.writerow([STATE_TEXT.get(r.state, ""), r.addr, r.ptype,
                                         f"{r.quality:.0f}" if r.quality >= 0 else "",
                                         f"{r.speed_kbps:.0f}" if r.speed_kbps else "",
                                         f"{r.best_rtt:.0f}" if r.best_rtt else "", len(r.url_ok),
                                         len(r.url_fail), r.exit_ip, r.location, r.isp,
                                         self.model._validation_text(r), self.model._note_text(r),
                                         r.addr])
            else:
                counts = self.session.counts()
                with open(path, "w", encoding="utf-8") as f:
                    f.write(f"# {APP_NAME} v{APP_VERSION} 扫描结果\n")
                    f.write(f"# 生成时间: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}\n")
                    f.write(f"# 总代理 {counts['total']} / 已测 {counts['tested']} / 有效 {counts['valid']} / "
                            f"可疑 {counts['suspect']} / 失败 {counts['invalid']} / "
                            f"平均分片速度 {format_speed(counts['avg_speed'])}\n\n")
                    for title, state in (("有效代理", STATE_VALID), ("可疑代理", STATE_SUSPECT),
                                         ("失效代理", STATE_INVALID), ("待测代理", STATE_PENDING)):
                        subset = [r for r in rows if r.state == state]
                        if not subset:
                            continue
                        f.write(f"## {title}（{len(subset)}）\n")
                        for r in subset:
                            f.write(f"{r.addr} | {r.ptype} | 质量 {r.quality:.0f} | "
                                    f"速度 {format_speed(r.speed_kbps)} | 响应 {r.best_rtt:.0f}ms | "
                                    f"出口 {r.exit_ip or '-'} | {r.location or '-'} {r.isp or '-'} | "
                                    f"URL {len(r.url_ok)}/{len(self.session.urls)} | {self.model._note_text(r)} | "
                                    f"{r.addr}\n")
                        f.write("\n")
            self.log(f"结果已导出：{path}")
        except Exception as exc:
            QMessageBox.critical(self, "导出失败", str(exc))

    def closeEvent(self, event) -> None:
        try:
            if self._restore_enabled:
                self.persist_settings()
        finally:
            if self.runner:
                self.runner.stop()
            self._stats_timer.stop()
            self._clock_timer.stop()
            event.accept()

    # ---------- demo / selftest ----------
    def populate_demo(self) -> None:
        demo = [
            ("45.77.12.34:1080", "SOCKS5", STATE_VALID, 38, "45.77.12.34", "中国香港", "HKT", 10, 10, 2350, 94),
            ("103.24.55.81:7891", "SOCKS5", STATE_VALID, 64, "103.24.55.81", "日本 东京", "NTT", 9, 9, 1620, 86),
            ("81.68.112.9:1080", "SOCKS5", STATE_VALID, 89, "81.68.112.9", "中国 上海", "腾讯云", 8, 8, 910, 78),
            ("154.85.11.62:3128", "SOCKS4A", STATE_VALID, 125, "154.85.11.62", "美国 洛杉矶", "Zenlayer", 6, 6, 540, 66),
            ("27.124.93.10:1088", "SOCKS5", STATE_SUSPECT, 214, "27.124.93.10", "中国 广东", "电信", 4, 2, 180, 33),
            ("192.168.31.1:1080", "SOCKS5", STATE_INVALID, 0, "", "", "", 0, 0, 0, 0),
            ("118.193.45.77:1081", "SOCKS5", STATE_INVALID, 0, "", "", "", 0, 0, 0, 0),
            ("92.118.90.12:9050", "HTTP", STATE_INVALID, 0, "", "", "", 0, 0, 0, 0),
            ("61.135.169.125:8080", "SOCKS5", STATE_PENDING, 0, "", "", "", 0, 0, 0, -1),
        ]
        urls = len(EXAMPLE_URLS)
        rows = []
        for addr, ptype, state, rtt, ip, loc, isp, ok_total, pass_count, speed, quality in demo:
            row = ProxyResult(addr=addr, ptype=ptype, state=state, best_rtt=rtt,
                              exit_ip=ip, location=loc, isp=isp,
                              speed_kbps=float(speed), quality=float(quality))
            if speed:
                row.speed_values = [float(speed)]
            if ok_total:
                row.url_ok = {f"url{i}": rtt for i in range(ok_total)}
                for i, u in enumerate(row.url_ok):
                    row.url_validate[u] = "pass" if i < pass_count else "fail"
            if state == STATE_INVALID:
                row.note = "目标 URL 均不可达"
                row.url_fail = {"url0": 2}
            elif state == STATE_SUSPECT:
                row.note = "部分 URL 校验未通过"
            elif state == STATE_PENDING:
                row.url_validate = {"url0": "pending"}
            rows.append(row)
        self.session = ScanSession([r.addr for r in rows], list(EXAMPLE_URLS),
                                   "socks5", "any", 1, "playlist")
        self.session.rows = {r.addr: r for r in rows}
        self.model.set_rows(rows, urls)
        self.model.scanning = True
        self.proxy_text.setPlainText("\n".join(r.addr for r in rows))
        self.url_text.setPlainText("\n".join(EXAMPLE_URLS))
        self.refresh_stats()
        self.status_state.setText("状态：扫描中…")
        self.apply_quality_sort()
        self.log("演示数据已加载")


def run(argv: list[str]) -> int:
    dark = True
    if "--light" in argv:
        dark = False
    if "--dark" in argv:
        dark = True
    selftest_dir = None
    if "--selftest" in argv:
        idx = argv.index("--selftest")
        if idx + 1 < len(argv) and not argv[idx + 1].startswith("--"):
            selftest_dir = Path(argv[idx + 1])
    app = QApplication(argv)
    app.setApplicationName(APP_NAME)
    app.setFont(QFont("Microsoft YaHei UI", 10))
    win = MainWindow(dark=dark, restore=selftest_dir is None)
    win.resize(1400, 880)
    win.show()
    if selftest_dir is not None:
        win.populate_demo()
        def grab_and_quit():
            selftest_dir.mkdir(parents=True, exist_ok=True)
            target = selftest_dir / ("ui_dark.png" if win.dark else "ui_light.png")
            win.grab().save(str(target))
            from .player import MULTIMEDIA_AVAILABLE, MULTIMEDIA_ERROR
            info = selftest_dir / "selftest.txt"
            info.write_text(
                f"frozen={getattr(sys, 'frozen', False)}\n"
                f"multimedia={MULTIMEDIA_AVAILABLE}\n"
                f"multimedia_error={MULTIMEDIA_ERROR}\n"
                f"engine={find_engine()}\n",
                encoding="utf-8")
            print(str(target))
            app.quit()
        QTimer.singleShot(1200, grab_and_quit)
    return app.exec()
