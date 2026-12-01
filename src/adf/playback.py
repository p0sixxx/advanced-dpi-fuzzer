"""Measure actual YouTube player startup and playback in a local browser.

The HTTP probes in :mod:`adf.probe` cannot determine whether a browser can start
and sustain a video. This module opens the regular YouTube watch page in an isolated
Chrome/Edge profile and measures the HTML5 player's progress over Chrome DevTools.
It uses only the Python standard library.
"""

from __future__ import annotations

import base64
import argparse
import hashlib
import http.server
import json
import os
import secrets
import shutil
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
import urllib.request
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, Mapping, Optional


DEFAULT_VIDEO_ID = "M7lc1UVf-VE"  # YouTube's public IFrame Player API demo video
DEFAULT_DURATION_S = 15
DEFAULT_STARTUP_TIMEOUT_S = 30

_WATCH_SAMPLE = r"""(() => {
  const player = document.querySelector('#movie_player');
  const video = player ? player.querySelector('video.html5-main-video') :
    (location.hostname === '127.0.0.1' ? document.querySelector('video') : null);
  const quality = video && video.getVideoPlaybackQuality ? video.getVideoPlaybackQuality() : null;
  const error = document.querySelector('.ytp-error-content-wrap, ytd-player-error-message-renderer');
  const visibleError = error && error.getBoundingClientRect().width > 0 && error.getBoundingClientRect().height > 0;
  const consent = location.hostname === 'consent.youtube.com' || location.hostname === 'consent.google.com';
  return {video: !!video, ad: !!(player && player.classList.contains('ad-showing')),
    time: video ? video.currentTime : null, paused: video ? video.paused : null,
    ready: video ? video.readyState : null, network: video ? video.networkState : null,
    ended: video ? video.ended : false,
    error: video && video.error ? video.error.code : null,
    page_error: visibleError ? error.innerText.trim().slice(0, 250) : '', consent,
    frames: quality ? quality.totalVideoFrames - quality.droppedVideoFrames : null,
    total_frames: quality ? quality.totalVideoFrames : null, dropped_frames: quality ? quality.droppedVideoFrames : null};
})()"""

_SELF_TEST_PAGE = b"""<!doctype html><meta charset=utf-8><title>Playback self-test</title>
<canvas width=320 height=180></canvas><video autoplay muted playsinline></video><script>
const canvas = document.querySelector('canvas'), video = document.querySelector('video');
const ctx = canvas.getContext('2d');
function draw() { ctx.fillStyle = '#236'; ctx.fillRect(0,0,320,180); ctx.fillStyle = '#fff';
ctx.fillRect(Math.floor(performance.now()/20)%280,70,40,40); }
draw(); setInterval(draw,33); video.srcObject = canvas.captureStream(30); video.play();
</script>"""

_WATCH_PLAY_POINT = r"""(() => {
  const player = document.querySelector('#movie_player');
  const video = player?.querySelector('video.html5-main-video');
  if (!video?.paused || player.classList.contains('ad-showing')) return null;
  for (const selector of ['button.ytp-large-play-button', 'button.ytp-play-button']) {
    const button = player.querySelector(selector);
    if (!button) continue;
    const r = button.getBoundingClientRect(), x = r.x + r.width/2, y = r.y + r.height/2;
    if (r.width && r.height && button.contains(document.elementFromPoint(x,y))) return {x,y};
  }
  const r = video.getBoundingClientRect(), x = r.x + r.width/2, y = r.y + r.height/2;
  const hit = document.elementFromPoint(x,y);
  if (r.width && r.height && (hit === video || hit?.classList.contains('html5-video-container'))) return {x,y};
  return null;
})()"""


class _WatchMetrics:
    def __init__(self, duration: int, startup_timeout: int):
        self.duration = duration
        self.startup_timeout = startup_timeout
        self.ready_at = None
        self.first_at = None
        self.last_time = None
        self.last_frames = None
        self.last_progress_at = None
        self.progress = 0.0
        self.stall_at = None
        self.events = 0
        self.buffer_ms = 0
        self.max_buffer_ms = 0
        self.last_sample = {}
        self.saw_ad = False
        self.play_requested = False
        self.saw_unpaused = False

    def _close_stall(self, now: float) -> None:
        if self.stall_at is not None:
            ms = round((now - self.stall_at) * 1000)
            self.events += 1
            self.buffer_ms += ms
            self.max_buffer_ms = max(self.max_buffer_ms, ms)
            self.stall_at = None

    def feed(self, sample: Dict[str, Any], now: float) -> Optional[str]:
        if sample:
            self.last_sample = sample
        if sample.get('consent'):
            return 'consent_required'
        if sample.get('page_error') or sample.get('error'):
            return 'player_error'
        if sample.get('ad'):
            self.saw_ad = True
            self._close_stall(now)
            self.last_time = None
            self.last_frames = None
            self.last_progress_at = None
            if self.first_at is None and now >= self.startup_timeout:
                return 'ad_timeout'
            if now >= self.startup_timeout + self.duration + 15:
                return 'ad_timeout'
            return None
        if sample.get('video'):
            if sample.get('paused') is False:
                self.saw_unpaused = True
            if self.ready_at is None:
                self.ready_at = now
            current = sample.get('time')
            frames = sample.get('frames')
            if isinstance(current, (float, int)):
                if self.last_time is None and self.first_at is not None and self.last_progress_at is None:
                    self.last_progress_at = now
                if self.last_time is not None:
                    delta = current - self.last_time
                    frames_advance = (frames is None or self.last_frames is None or frames > self.last_frames)
                    if 0.03 < delta <= 2 and frames_advance and not sample.get('paused'):
                        if self.first_at is None:
                            self.first_at = now
                        self.progress += delta
                        self.last_progress_at = now
                        self._close_stall(now)
                    elif delta < 0 or delta > 2:
                        self._close_stall(now)
                        self.last_progress_at = now
                    elif (self.first_at is not None and self.last_progress_at is not None
                          and now - self.last_progress_at >= 1 and self.stall_at is None):
                        self.stall_at = self.last_progress_at
                self.last_time = current
                self.last_frames = frames
            if self.progress >= self.duration:
                return 'played'
            if sample.get('ended') and self.first_at is not None:
                return 'ended_early'
        elif self.first_at is not None and self.last_progress_at is not None:
            if now - self.last_progress_at >= 1 and self.stall_at is None:
                self.stall_at = self.last_progress_at
            self.last_time = None
            self.last_frames = None
        if self.first_at is None and now >= self.startup_timeout:
            if self.ready_at is None:
                return 'player_not_found'
            if not self.saw_unpaused and self.last_sample.get('paused') is True:
                return 'play_request_unconfirmed' if self.play_requested else 'play_not_requested'
            return 'startup_timeout'
        if now >= self.startup_timeout + self.duration + 15:
            return 'playback_timeout'
        return None

    def result(self, verdict: str, now: float, video_id: str) -> Dict[str, Any]:
        self._close_stall(now)
        sample = self.last_sample
        return {'verdict': verdict, 'video_id': video_id, 'mode': 'watch',
                'startup_ms': None if self.first_at is None else round(self.first_at * 1000),
                'player_ready_ms': None if self.ready_at is None else round(self.ready_at * 1000),
                'playback_seconds': round(self.progress, 1), 'requested_playback_seconds': self.duration,
                'buffering_events': self.events, 'buffering_ms': self.buffer_ms,
                'max_buffering_ms': self.max_buffer_ms, 'player_error': sample.get('error'),
                'ready_state': sample.get('ready'), 'network_state': sample.get('network'), 'paused': sample.get('paused'),
                'decoded_frames': sample.get('total_frames', sample.get('frames')),
                'presented_frames': sample.get('frames'), 'dropped_frames': sample.get('dropped_frames'),
                'play_requested': self.play_requested, 'saw_unpaused': self.saw_unpaused, 'saw_ad': self.saw_ad,
                'detail': sample.get('page_error', '')}


class PlaybackError(RuntimeError):
    """The browser or player could not complete a playback measurement."""


def find_browser(requested: Optional[str] = None) -> str:
    """Return an installed Chrome/Edge executable, preferring the requested one."""
    if requested:
        found = shutil.which(requested)
        if found:
            return found
        if Path(requested).is_file():
            return str(Path(requested).resolve())
        raise PlaybackError(f"browser executable not found: {requested}")

    candidates = [
        "chrome", "google-chrome", "chromium", "chromium-browser", "msedge", "microsoft-edge",
    ]
    if os.name == "nt":
        roots = [Path(os.environ.get(k, "")) for k in ("PROGRAMFILES", "PROGRAMFILES(X86)", "LOCALAPPDATA")]
        candidates = []
        for root in roots:
            if not str(root):
                continue
            candidates.extend(str(p) for p in (
                root / "Google/Chrome/Application/chrome.exe",
                root / "Microsoft/Edge/Application/msedge.exe",
            ))
    for name in candidates:
        found = shutil.which(name)
        if found:
            return found
        if Path(name).is_file():
            return str(Path(name).resolve())
    raise PlaybackError("Google Chrome or Microsoft Edge is required for a real YouTube playback test")


def _player_page(video_id: str, duration_s: int, startup_timeout_s: int) -> bytes:
    config = json.dumps({"videoId": video_id, "duration": duration_s,
                         "startupTimeout": startup_timeout_s}, separators=(",", ":"))
    html = r"""<!doctype html>
<html><head><meta charset="utf-8"><title>ADF YouTube playback test</title>
<style>html,body{margin:0;background:#111;color:#fff;font:16px sans-serif}#player{width:800px;height:450px}</style>
</head><body><div id="player"></div><pre id="status">Starting YouTube player…</pre>
<script>
const cfg = __ADF_CONFIG__;
const startedAt = performance.now();
window.__adfPlaybackPromise = new Promise(resolve => {
  let done = false, player = null, firstProgressAt = null, firstMediaTime = null;
  let apiReadyAt = null, playerReadyAt = null, firstPlayingAt = null, lastState = null;
  let bufferingStart = null, progressStallStart = null, lastProgressAt = null, lastVideoTime = null;
  let bufferingEvents = 0, bufferingMs = 0, maxBufferingMs = 0, autoplayBlocked = false, errorCode = null;
  function closeBuffering(now) {
    if (bufferingStart === null) return;
    const ms = Math.max(0, now - bufferingStart);
    bufferingMs += ms;
    maxBufferingMs = Math.max(maxBufferingMs, ms);
    bufferingStart = null;
  }
  function closeProgressStall(now) {
    if (progressStallStart === null) return;
    const ms = Math.max(0, now - progressStallStart);
    bufferingMs += ms;
    maxBufferingMs = Math.max(maxBufferingMs, ms);
    bufferingEvents++;
    progressStallStart = null;
  }
  function finish(verdict, detail = "") {
    if (done) return;
    done = true;
    const now = performance.now();
    closeBuffering(now);
    closeProgressStall(now);
    clearInterval(poll);
    clearTimeout(startupTimer);
    clearTimeout(window.__adfFinishTimeout);
    const mediaTime = player ? Number(player.getCurrentTime() || 0) : 0;
    const result = {
      verdict, video_id: cfg.videoId, startup_ms: firstProgressAt === null ? null : Math.round(firstProgressAt - startedAt),
      api_ready_ms: apiReadyAt === null ? null : Math.round(apiReadyAt - startedAt),
      player_ready_ms: playerReadyAt === null ? null : Math.round(playerReadyAt - startedAt),
      first_playing_state_ms: firstPlayingAt === null ? null : Math.round(firstPlayingAt - startedAt),
      last_player_state: lastState,
      playback_seconds: firstMediaTime === null ? 0 : Math.max(0, Math.round((mediaTime - firstMediaTime) * 10) / 10),
      requested_playback_seconds: cfg.duration, buffering_events: bufferingEvents,
      buffering_ms: Math.round(bufferingMs), max_buffering_ms: Math.round(maxBufferingMs),
      player_error: errorCode, autoplay_blocked: autoplayBlocked, detail
    };
    document.getElementById("status").textContent = JSON.stringify(result);
    resolve(result);
  }
  const poll = setInterval(() => {
    if (done || !player) return;
    const now = performance.now(), state = player.getPlayerState(), mediaTime = Number(player.getCurrentTime() || 0);
    lastState = state;
    if (state === 1) {
      if (lastVideoTime === null) { lastProgressAt = now; lastVideoTime = mediaTime; }
      if (mediaTime > lastVideoTime + 0.08) {
        if (firstProgressAt === null) { firstProgressAt = now; firstMediaTime = lastVideoTime; }
        lastVideoTime = mediaTime;
        lastProgressAt = now;
        closeProgressStall(now);
      } else if (firstProgressAt !== null && lastProgressAt !== null && now - lastProgressAt >= 2000 && progressStallStart === null) {
        progressStallStart = lastProgressAt;
      }
      closeBuffering(now);
      if (firstMediaTime !== null && mediaTime - firstMediaTime >= cfg.duration) finish("played");
    } else if (state === 3 && firstProgressAt !== null && bufferingStart === null) {
      closeProgressStall(now);
      bufferingStart = now;
      bufferingEvents++;
    }
  }, 250);
  const startupTimer = setTimeout(() => {
    if (firstProgressAt === null) finish(autoplayBlocked ? "autoplay_blocked" : "startup_timeout");
  }, cfg.startupTimeout * 1000);
  window.__adfFinishTimeout = setTimeout(() => finish(firstProgressAt === null ? "startup_timeout" : "playback_timeout"),
    (cfg.startupTimeout + cfg.duration + 15) * 1000);
  window.__adfOnAPIReady = () => { apiReadyAt = performance.now(); };
  window.__adfOnReady = event => { playerReadyAt = performance.now(); player = event.target; player.mute(); player.playVideo(); };
  window.__adfOnState = event => {
    lastState = event.data;
    if (event.data === 1 && firstPlayingAt === null) firstPlayingAt = performance.now();
    if (event.data === 1 && lastVideoTime === null) { lastVideoTime = Number(event.target.getCurrentTime() || 0); lastProgressAt = performance.now(); }
    if (event.data === 3 && firstProgressAt !== null && bufferingStart === null) { closeProgressStall(performance.now()); bufferingStart = performance.now(); bufferingEvents++; }
    if (event.data === 1) { closeBuffering(performance.now()); lastProgressAt = performance.now(); }
    if (event.data === 0 && firstProgressAt !== null) finish("ended_early", "video ended before the requested interval");
  };
  window.__adfOnError = event => { errorCode = Number(event.data); finish("player_error", "YouTube player error " + errorCode); };
  window.__adfOnAutoplayBlocked = () => { autoplayBlocked = true; };
  const tag = document.createElement("script");
  tag.src = "https://www.youtube.com/iframe_api";
  tag.onerror = () => finish("player_api_error", "could not load YouTube IFrame API");
  document.head.appendChild(tag);
});
function onYouTubeIframeAPIReady() {
  window.__adfOnAPIReady();
  new YT.Player("player", {width:"800", height:"450", videoId:cfg.videoId,
    playerVars:{autoplay:1,playsinline:1,controls:1,enablejsapi:1,origin:location.origin},
    events:{onReady:window.__adfOnReady,onStateChange:window.__adfOnState,onError:window.__adfOnError,
            onAutoplayBlocked:window.__adfOnAutoplayBlocked}});
}
</script></body></html>""".replace("__ADF_CONFIG__", config)
    return html.encode("utf-8")


class _CDPWebSocket:
    """Minimal RFC 6455 client for Chrome's local DevTools WebSocket endpoint."""

    def __init__(self, url: str, timeout: float):
        from urllib.parse import urlsplit

        parts = urlsplit(url)
        if parts.scheme != "ws" or parts.hostname not in ("127.0.0.1", "localhost", "::1"):
            raise PlaybackError("DevTools returned a non-local WebSocket endpoint")
        self.sock = socket.create_connection((parts.hostname, parts.port or 80), timeout=timeout)
        self.sock.settimeout(timeout)
        key = base64.b64encode(secrets.token_bytes(16)).decode("ascii")
        path = parts.path + (("?" + parts.query) if parts.query else "")
        request = (f"GET {path} HTTP/1.1\r\nHost: {parts.netloc}\r\nUpgrade: websocket\r\n"
                   f"Connection: Upgrade\r\nSec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n\r\n")
        self.sock.sendall(request.encode("ascii"))
        response = b""
        while b"\r\n\r\n" not in response:
            chunk = self.sock.recv(4096)
            if not chunk:
                raise PlaybackError("DevTools WebSocket closed during handshake")
            response += chunk
            if len(response) > 16384:
                raise PlaybackError("DevTools WebSocket handshake was too large")
        header, self._pending = response.split(b"\r\n\r\n", 1)
        headers = {}
        for line in header.decode("latin-1").split("\r\n")[1:]:
            name, _, value = line.partition(":")
            headers[name.lower()] = value.strip()
        expected = base64.b64encode(hashlib.sha1((key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode()).digest())
        if not header.startswith(b"HTTP/1.1 101") or headers.get("sec-websocket-accept", "").encode() != expected:
            raise PlaybackError("DevTools rejected the local WebSocket handshake")

    def _read_exact(self, size: int) -> bytes:
        out = bytearray()
        if self._pending:
            take = min(size, len(self._pending))
            out.extend(self._pending[:take])
            self._pending = self._pending[take:]
        while len(out) < size:
            data = self.sock.recv(size - len(out))
            if not data:
                raise PlaybackError("DevTools WebSocket closed unexpectedly")
            out.extend(data)
        return bytes(out)

    def _send_frame(self, opcode: int, data: bytes) -> None:
        first = bytes((0x80 | opcode,))
        mask = secrets.token_bytes(4)
        size = len(data)
        if size < 126:
            header = first + bytes((0x80 | size,))
        elif size <= 65535:
            header = first + bytes((0x80 | 126,)) + struct.pack("!H", size)
        else:
            header = first + bytes((0x80 | 127,)) + struct.pack("!Q", size)
        masked = bytes(value ^ mask[i % 4] for i, value in enumerate(data))
        self.sock.sendall(header + mask + masked)

    def send(self, value: Mapping[str, Any]) -> None:
        self._send_frame(1, json.dumps(value, separators=(",", ":")).encode("utf-8"))

    def receive_text(self) -> str:
        fragments = bytearray()
        while True:
            b1, b2 = self._read_exact(2)
            opcode, length = b1 & 0x0F, b2 & 0x7F
            if length == 126:
                length = struct.unpack("!H", self._read_exact(2))[0]
            elif length == 127:
                length = struct.unpack("!Q", self._read_exact(8))[0]
            mask = self._read_exact(4) if b2 & 0x80 else b""
            payload = self._read_exact(length)
            if mask:
                payload = bytes(value ^ mask[i % 4] for i, value in enumerate(payload))
            if opcode == 8:
                raise PlaybackError("DevTools WebSocket closed")
            if opcode == 9:
                self._send_frame(10, payload)
                continue
            if opcode == 1:
                fragments = bytearray(payload)
            elif opcode == 0:
                fragments.extend(payload)
            elif opcode == 10:
                continue
            if opcode in (1, 0) and b1 & 0x80:
                return fragments.decode("utf-8")

    def command(self, command_id: int, method: str, params: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        self.send({"id": command_id, "method": method, "params": params or {}})
        while True:
            message = json.loads(self.receive_text())
            if message.get("id") != command_id:
                continue
            if "error" in message:
                raise PlaybackError(f"Chrome DevTools {method}: {message['error'].get('message', 'failed')}")
            return message.get("result", {})

    def close(self) -> None:
        try:
            self._send_frame(8, b"")
        except OSError:
            pass
        self.sock.close()


@dataclass(frozen=True)
class PlaybackSettings:
    video_id: str = DEFAULT_VIDEO_ID
    duration_s: int = DEFAULT_DURATION_S
    startup_timeout_s: int = DEFAULT_STARTUP_TIMEOUT_S
    browser: Optional[str] = None
    headless: bool = False
    mode: str = 'watch'


def _measure_watch(ws: _CDPWebSocket, settings: PlaybackSettings, url: str) -> Dict[str, Any]:
    metrics = _WatchMetrics(settings.duration_s, settings.startup_timeout_s)
    ws.command(2, 'Page.enable')
    start = time.monotonic()
    navigation = ws.command(3, 'Page.navigate', {'url': url})
    if navigation.get('errorText'):
        return dict(metrics.result('navigation_error', time.monotonic() - start, settings.video_id),
                    detail=navigation['errorText'])
    command_id = 4
    while True:
        now = time.monotonic() - start
        try:
            response = ws.command(command_id, 'Runtime.evaluate', {'expression': _WATCH_SAMPLE, 'returnByValue': True})
            sample = response.get('result', {}).get('value') or {}
        except PlaybackError as exc:
            if 'context' not in str(exc).lower():
                raise
            sample = {}
        command_id += 1
        now = time.monotonic() - start
        verdict = metrics.feed(sample, now)
        if verdict:
            return metrics.result(verdict, now, settings.video_id)
        if (not metrics.play_requested and metrics.first_at is None and sample.get('video') and sample.get('paused')
                and now >= 2 and not sample.get('ad')):
            try:
                click = ws.command(command_id, 'Runtime.evaluate', {
                    'expression': _WATCH_PLAY_POINT, 'returnByValue': True})
            except PlaybackError as exc:
                if 'context' not in str(exc).lower():
                    raise
                click = {}
            command_id += 1
            point = click.get('result', {}).get('value')
            if isinstance(point, dict):
                for event in ('mousePressed', 'mouseReleased'):
                    ws.command(command_id, 'Input.dispatchMouseEvent', dict(point, type=event, button='left', clickCount=1))
                    command_id += 1
                metrics.play_requested = True
        time.sleep(.25)


def measure_youtube_playback(settings: PlaybackSettings = PlaybackSettings()) -> Dict[str, Any]:
    """Play a real YouTube video and report startup and buffering metrics."""
    if not (6 <= settings.duration_s <= 120):
        raise ValueError("duration_s must be between 6 and 120 seconds")
    if not (5 <= settings.startup_timeout_s <= 120):
        raise ValueError("startup_timeout_s must be between 5 and 120 seconds")
    if len(settings.video_id) != 11 or any(ch not in "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-" for ch in settings.video_id):
        raise ValueError("video_id must be an 11-character YouTube video ID")
    if settings.mode not in ('watch', 'embed', 'self_test'):
        raise ValueError('invalid playback mode')

    browser = find_browser(settings.browser)
    page = (_SELF_TEST_PAGE if settings.mode == 'self_test' else
            _player_page(settings.video_id, settings.duration_s, settings.startup_timeout_s))

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self) -> None:  # noqa: N802
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Cache-Control", "no-store")
            self.send_header("Content-Length", str(len(page)))
            self.end_headers()
            self.wfile.write(page)

        def log_message(self, *args: Any) -> None:
            pass

    class LocalServer(http.server.ThreadingHTTPServer):
        def handle_error(self, request: Any, client_address: Any) -> None:
            if isinstance(sys.exc_info()[1], (BrokenPipeError, ConnectionResetError)):
                return
            super().handle_error(request, client_address)

    server = LocalServer(("127.0.0.1", 0), Handler)
    server_thread = threading.Thread(target=server.serve_forever, daemon=True)
    server_thread.start()
    profile = Path(tempfile.mkdtemp(prefix="adf-youtube-playback-"))
    devtools_ws: Optional[_CDPWebSocket] = None
    process: Optional[subprocess.Popen[Any]] = None
    started = time.monotonic()
    try:
        port_file = profile / "DevToolsActivePort"
        args = [browser, "--remote-debugging-port=0", "--remote-debugging-address=127.0.0.1",
                f"--user-data-dir={profile}", "--no-first-run", "--no-default-browser-check",
                "--disable-background-mode", "--autoplay-policy=no-user-gesture-required",
                "--mute-audio", "--window-size=1000,700"]
        if settings.headless:
            args.append("--headless=new")
        target_url = 'about:blank' if settings.mode != 'embed' else f"http://127.0.0.1:{server.server_port}/"
        args.append(target_url)
        process = subprocess.Popen(args, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                   stderr=subprocess.DEVNULL)
        deadline = time.monotonic() + 20
        port = None
        while time.monotonic() < deadline:
            if process.poll() is not None:
                raise PlaybackError(f"browser exited during startup (code {process.returncode})")
            if port_file.exists():
                lines = port_file.read_text(encoding="utf-8").splitlines()
                if lines and lines[0].isdigit():
                    port = int(lines[0])
                    break
            time.sleep(0.1)
        if port is None:
            raise PlaybackError("browser did not expose its local DevTools endpoint")

        ws_url = None
        deadline = time.monotonic() + 15
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        while time.monotonic() < deadline and ws_url is None:
            try:
                with opener.open(f"http://127.0.0.1:{port}/json/list", timeout=2) as response:
                    pages = json.loads(response.read().decode("utf-8"))
            except OSError:
                time.sleep(0.1)
                continue
            for item in pages:
                if item.get("type") == "page" and item.get("url") == target_url:
                    ws_url = item.get("webSocketDebuggerUrl")
                    break
            if ws_url is None:
                time.sleep(0.1)
        if ws_url is None:
            raise PlaybackError("browser page did not open")

        devtools_ws = _CDPWebSocket(ws_url, timeout=settings.startup_timeout_s + settings.duration_s + 45)
        devtools_ws.command(1, "Runtime.enable")
        if settings.mode != 'embed':
            url = (f'http://127.0.0.1:{server.server_port}/' if settings.mode == 'self_test' else
                   f'https://www.youtube.com/watch?v={settings.video_id}')
            value = _measure_watch(devtools_ws, settings, url)
            if settings.mode == 'self_test':
                value.update(mode='self_test', video_id=None)
            value.update(browser=Path(browser).name, elapsed_s=round(time.monotonic() - started, 1), real_browser=True)
            return value
        result = {}
        for attempt in range(10):
            try:
                result = devtools_ws.command(2 + attempt, "Runtime.evaluate", {
                    "expression": "new Promise(resolve => { const until = performance.now() + 5000; const wait = () => { if(window.__adfPlaybackPromise) resolve(window.__adfPlaybackPromise); else if(performance.now() > until) resolve(null); else setTimeout(wait, 50); }; wait(); })",
                    "awaitPromise": True,
                    "returnByValue": True,
                    "userGesture": True,
                })
                break
            except PlaybackError as exc:
                if "context" not in str(exc).lower() or attempt == 9:
                    raise
                time.sleep(0.2)
        remote = result.get("result", {})
        if remote.get("type") == "undefined":
            raise PlaybackError("player did not expose its playback result")
        value = remote.get("value")
        if not isinstance(value, dict):
            details = result.get("exceptionDetails", {}).get("text")
            raise PlaybackError(details or "player returned no playback result")
        value["browser"] = Path(browser).name
        value["elapsed_s"] = round(time.monotonic() - started, 1)
        value["real_browser"] = True
        value["mode"] = 'embed'
        return value
    except (OSError, urllib.error.URLError, socket.timeout, json.JSONDecodeError) as exc:
        raise PlaybackError(f"could not control browser playback: {exc}") from exc
    finally:
        if devtools_ws:
            devtools_ws.close()
        if process and process.poll() is None:
            process.terminate()
            try:
                process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait(timeout=5)
        server.shutdown()
        server.server_close()
        server_thread.join(timeout=2)
        shutil.rmtree(profile, ignore_errors=True)


def main(argv: Optional[list[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Measure real YouTube playback on the current browser connection")
    parser.add_argument("--video-id", default=DEFAULT_VIDEO_ID)
    parser.add_argument("--duration", type=int, default=DEFAULT_DURATION_S, help="seconds of progressing video")
    parser.add_argument("--startup-timeout", type=int, default=DEFAULT_STARTUP_TIMEOUT_S)
    parser.add_argument("--browser", help="path to Chrome or Edge")
    parser.add_argument("--headless", action="store_true", help="run without opening a browser window")
    modes = parser.add_mutually_exclusive_group()
    modes.add_argument("--embed", action="store_true", help="use the embedded player instead of the ordinary watch page")
    modes.add_argument("--self-test", action="store_true", help="check the browser measurement using a local animated video without network access")
    args = parser.parse_args(argv)
    try:
        result = measure_youtube_playback(PlaybackSettings(args.video_id, args.duration, args.startup_timeout,
                                                            args.browser, args.headless,
                                                            'self_test' if args.self_test else 'embed' if args.embed else 'watch'))
    except (PlaybackError, ValueError) as exc:
        print(f"Playback test could not run: {exc}", file=sys.stderr)
        return 2
    print(json.dumps(result, ensure_ascii=False, indent=2))
    return 0 if result.get("verdict") == "played" else 1


if __name__ == "__main__":
    raise SystemExit(main())
