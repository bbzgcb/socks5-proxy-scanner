"""实际播放窗口：本地 HLS 中继经代理拉流，QMediaPlayer 解码播放。"""
from __future__ import annotations

from PySide6.QtCore import Qt, QTimer, QUrl
from PySide6.QtGui import QFont
from PySide6.QtWidgets import (QDialog, QHBoxLayout, QLabel, QPushButton, QSlider,
                               QVBoxLayout)

MULTIMEDIA_AVAILABLE = False
MULTIMEDIA_ERROR = ""
try:
    from PySide6.QtMultimedia import QAudioOutput, QMediaMetaData, QMediaPlayer
    from PySide6.QtMultimediaWidgets import QVideoWidget
    MULTIMEDIA_AVAILABLE = True
except Exception as exc:  # pragma: no cover - depends on Qt build
    MULTIMEDIA_ERROR = str(exc)

from .relay import HlsRelay


def _fmt_speed(kbps: float) -> str:
    if kbps <= 0:
        return "-"
    return f"{kbps / 1024:.1f} MB/s" if kbps >= 1024 else f"{kbps:.0f} KB/s"


def _fmt_ms(ms: int) -> str:
    if ms <= 0:
        return "00:00"
    seconds = ms // 1000
    return f"{seconds // 60:02d}:{seconds % 60:02d}"


class PlaybackDialog(QDialog):
    def __init__(self, parent, ptype: str, proxy_addr: str, url: str,
                 exit_text: str = "", timeout: float = 12.0):
        super().__init__(parent)
        if not MULTIMEDIA_AVAILABLE:
            raise RuntimeError(MULTIMEDIA_ERROR or "当前环境缺少 QtMultimedia")
        self.ptype = ptype
        self.proxy_addr = proxy_addr
        self.play_url = url
        self.timeout = timeout
        self.relay: HlsRelay | None = None
        self._drag_pos = -1
        self.setWindowTitle(f"实际播放测试 - {proxy_addr}")
        self.resize(980, 620)
        self.setModal(False)

        layout = QVBoxLayout(self)
        layout.setContentsMargins(12, 10, 12, 10)
        layout.setSpacing(8)
        info = QLabel(f"入口  {proxy_addr}  [{ptype.upper()}]    出口  {exit_text or '-'}")
        info.setStyleSheet("color: #8fa3bf; background: transparent;")
        info.setTextInteractionFlags(Qt.TextInteractionFlag.TextSelectableByMouse)
        layout.addWidget(info)
        url_label = QLabel(url)
        url_label.setStyleSheet("color: #64748b; background: transparent; font-size: 11px;")
        url_label.setToolTip(url)
        layout.addWidget(url_label)

        self.video = QVideoWidget()
        self.video.setStyleSheet("background: #000000; border-radius: 10px;")
        self.video.setMinimumHeight(320)
        layout.addWidget(self.video, 1)

        self.status_label = QLabel("正在通过代理连接…")
        self.status_label.setStyleSheet("color: #f59e0b; background: transparent;")
        layout.addWidget(self.status_label)

        controls = QHBoxLayout()
        controls.setSpacing(8)
        self.play_btn = QPushButton("暂停")
        self.play_btn.clicked.connect(self.toggle_pause)
        stop_btn = QPushButton("停止")
        stop_btn.clicked.connect(self.stop_play)
        reconnect_btn = QPushButton("重新连接")
        reconnect_btn.clicked.connect(self.restart)
        self.seek = QSlider(Qt.Orientation.Horizontal)
        self.seek.setRange(0, 0)
        self.seek.sliderPressed.connect(self._seek_start)
        self.seek.sliderReleased.connect(self._seek_end)
        self.time_label = QLabel("00:00 / --:--")
        self.time_label.setStyleSheet("color: #8fa3bf; background: transparent;")
        self.mute_btn = QPushButton("静音")
        self.mute_btn.setCheckable(True)
        self.mute_btn.clicked.connect(self.toggle_mute)
        self.volume = QSlider(Qt.Orientation.Horizontal)
        self.volume.setRange(0, 100)
        self.volume.setValue(80)
        self.volume.setFixedWidth(90)
        self.volume.valueChanged.connect(self._volume_changed)
        fullscreen_btn = QPushButton("全屏")
        fullscreen_btn.clicked.connect(self.toggle_fullscreen)
        close_btn = QPushButton("关闭")
        close_btn.clicked.connect(self.close)
        controls.addWidget(self.play_btn)
        controls.addWidget(stop_btn)
        controls.addWidget(reconnect_btn)
        controls.addWidget(self.seek, 1)
        controls.addWidget(self.time_label)
        controls.addWidget(self.mute_btn)
        controls.addWidget(self.volume)
        controls.addWidget(fullscreen_btn)
        controls.addWidget(close_btn)
        layout.addLayout(controls)

        self.quality_label = QLabel("实测速度 -    已下载 -    分片 0    失败 0")
        self.quality_label.setStyleSheet("color: #38bdf8; background: transparent;")
        layout.addWidget(self.quality_label)

        self.player = QMediaPlayer(self)
        self.audio = QAudioOutput(self)
        self.audio.setVolume(0.8)
        self.player.setAudioOutput(self.audio)
        self.player.setVideoOutput(self.video)
        self.player.errorOccurred.connect(self._on_error)
        self.player.mediaStatusChanged.connect(self._on_media_status)
        self.player.playbackStateChanged.connect(self._on_playback_state)
        self.player.positionChanged.connect(self._on_position)
        self.player.durationChanged.connect(self._on_duration)
        self.player.metaDataChanged.connect(self._on_metadata)

        self.stats_timer = QTimer(self)
        self.stats_timer.setInterval(1000)
        self.stats_timer.timeout.connect(self.update_stats)
        self._start_stream()

    def _start_stream(self) -> None:
        self.status_label.setText("正在通过代理连接…")
        self.status_label.setStyleSheet("color: #f59e0b; background: transparent;")
        try:
            self.relay = HlsRelay(self.ptype, self.proxy_addr, self.play_url, self.timeout)
            local_url = self.relay.start()
        except Exception as exc:
            self.status_label.setText(f"中继启动失败：{exc}")
            self.status_label.setStyleSheet("color: #ef4444; background: transparent;")
            return
        self.player.setSource(QUrl(local_url))
        self.player.play()
        self.stats_timer.start()

    def restart(self) -> None:
        self.player.stop()
        self.player.setSource(QUrl())
        self.stats_timer.stop()
        if self.relay:
            self.relay.stop()
            self.relay = None
        self.seek.setRange(0, 0)
        self.time_label.setText("00:00 / --:--")
        self._start_stream()

    def stop_play(self) -> None:
        self.player.stop()
        self.status_label.setText("已停止（可点击“重新连接”继续）")

    def toggle_pause(self) -> None:
        if self.player.playbackState() == QMediaPlayer.PlaybackState.PlayingState:
            self.player.pause()
        else:
            self.player.play()

    def toggle_mute(self) -> None:
        muted = self.mute_btn.isChecked()
        self.audio.setMuted(muted)
        self.mute_btn.setText("取消静音" if muted else "静音")

    def _volume_changed(self, value: int) -> None:
        self.audio.setVolume(value / 100.0)
        if value > 0 and self.audio.isMuted():
            self.audio.setMuted(False)
            self.mute_btn.setChecked(False)
            self.mute_btn.setText("静音")

    def _seek_start(self) -> None:
        self._drag_pos = -1

    def _seek_end(self) -> None:
        if self.seek.maximum() > 0:
            self.player.setPosition(self.seek.value())

    def _on_position(self, position: int) -> None:
        if not self.seek.isSliderDown() and self.seek.maximum() > 0:
            self.seek.setValue(position)
        duration = self.player.duration()
        self.time_label.setText(f"{_fmt_ms(position)} / {_fmt_ms(duration) if duration > 0 else '直播'}")

    def _on_duration(self, duration: int) -> None:
        if duration > 0:
            self.seek.setRange(0, duration)
        else:
            self.seek.setRange(0, 0)

    def _on_playback_state(self, state) -> None:
        playing = state == QMediaPlayer.PlaybackState.PlayingState
        self.play_btn.setText("暂停" if playing else "播放")

    def _on_media_status(self, status) -> None:
        mapping = {
            QMediaPlayer.MediaStatus.NoMedia: "无媒体",
            QMediaPlayer.MediaStatus.LoadingMedia: "正在加载播放列表…",
            QMediaPlayer.MediaStatus.LoadedMedia: "已加载，等待画面…",
            QMediaPlayer.MediaStatus.BufferingMedia: "缓冲中…",
            QMediaPlayer.MediaStatus.BufferedMedia: "播放中",
            QMediaPlayer.MediaStatus.StalledMedia: "网络卡顿，正在缓冲…",
            QMediaPlayer.MediaStatus.EndOfMedia: "播放结束",
            QMediaPlayer.MediaStatus.InvalidMedia: "媒体无效，无法播放",
        }
        text = mapping.get(status, "")
        if text:
            self.status_label.setText(text)
            color = "#ef4444" if status == QMediaPlayer.MediaStatus.InvalidMedia else (
                "#f59e0b" if status in (QMediaPlayer.MediaStatus.StalledMedia,
                                         QMediaPlayer.MediaStatus.BufferingMedia) else "#8fa3bf")
            self.status_label.setStyleSheet(f"color: {color}; background: transparent;")

    def _on_error(self, error, error_string: str) -> None:
        if not error_string:
            error_string = "播放器错误"
        self.status_label.setText(f"播放失败：{error_string}")
        self.status_label.setStyleSheet("color: #ef4444; background: transparent;")

    def _on_metadata(self) -> None:
        meta = self.player.metaData()
        size = meta.value(QMediaMetaData.Key.Resolution)
        if size and size.isValid():
            self.setWindowTitle(f"实际播放测试 - {self.proxy_addr} - {size.width()}x{size.height()}")

    def update_stats(self) -> None:
        if not self.relay:
            return
        s = self.relay.stats.snapshot()
        mb = s["total_bytes"] / 1048576.0
        self.quality_label.setText(
            f"实测速度 {_fmt_speed(s['media_kbps'])}    已下载 {mb:.1f} MB    "
            f"分片 {s['media_requests']}    失败 {s['failures']}")

    def toggle_fullscreen(self) -> None:
        if self.isFullScreen():
            self.showNormal()
        else:
            self.showFullScreen()

    def keyPressEvent(self, event) -> None:
        if event.key() == Qt.Key.Key_Escape and self.isFullScreen():
            self.showNormal()
            return
        super().keyPressEvent(event)

    def closeEvent(self, event) -> None:
        self.stats_timer.stop()
        try:
            self.player.stop()
            self.player.setSource(QUrl())
        except Exception:
            pass
        if self.relay:
            self.relay.stop()
            self.relay = None
        event.accept()
