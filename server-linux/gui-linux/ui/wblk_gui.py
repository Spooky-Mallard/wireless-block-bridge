#!/usr/bin/env python3
"""Wireless Block Bridge (WBLK v1) — Native GTK4 + Libadwaita Desktop Console."""

from __future__ import annotations

import json
import os
import re
import shutil
import signal
import subprocess
import sys
import threading
import time
from collections import deque
from datetime import datetime
from pathlib import Path
from typing import Any

import gi

gi.require_version("Gtk", "4.0")
gi.require_version("Adw", "1")
from gi.repository import Adw, Gdk, Gio, GLib, GObject, Gtk, Pango  # noqa: E402

APP_ID = "dev.spookymallard.WirelessBlockBridge"
PREFS_PATH = Path.home() / ".config" / "wblk" / "gui_state.ini"

METRICS_RE = re.compile(
    r"^\[WBLK\]\s+Read:\s+([\d.]+)\s+MB/s\s+\|\s+Write:\s+([\d.]+)\s+MB/s\s+\|\s+"
    r"NACK Retx:\s+(\d+)\s+\(\s*([\d.]+)%\)\s+\|\s+Ring Miss:\s+(\d+)\s+\|\s+"
    r"Auth/Replay Drop:\s+(\d+)/(\d+)\s+\|\s+Sessions:\s+(\d+)\s+\|\s+KeyFP:\s+(\S+)"
)
SESSION_RE = re.compile(
    r"^\[WBLK\]\s+Session established with\s+(\S+)\s+->\s+drive_id=(\d+)\s+\((.+?)\)\s+KeyFP=(\S+)"
)


def find_helper_bin() -> str | None:
    exe_dir = Path(sys.argv[0]).resolve().parent
    here = Path(__file__).resolve().parent
    candidates = [
        exe_dir / "wblk-gui-helper",
        here.parent / "target" / "release" / "wblk-gui-helper",
        here.parent / "target" / "debug" / "wblk-gui-helper",
        Path("/usr/local/bin/wblk-gui-helper"),
        Path("/usr/bin/wblk-gui-helper"),
    ]
    for c in candidates:
        if c.is_file() and os.access(c, os.X_OK):
            return str(c)
    return shutil.which("wblk-gui-helper")


def find_css_path() -> Path | None:
    here = Path(__file__).resolve().parent
    candidates = [
        here.parent / "assets" / "style.css",
        here.parent / "share" / "wireless-block-bridge" / "style.css",
        Path("/usr/local/share/wireless-block-bridge/style.css"),
    ]
    for c in candidates:
        if c.is_file():
            return c
    return None


def find_icon_path() -> Path | None:
    here = Path(__file__).resolve().parent
    candidates = [
        here.parent / "assets" / "wireless-block-bridge.svg",
        here.parent.parent / "share" / "icons" / "hicolor" / "scalable" / "apps" / "wireless-block-bridge.svg",
        Path("/usr/share/icons/hicolor/scalable/apps/wireless-block-bridge.svg"),
        Path("/usr/share/icons/hicolor/256x256/apps/wireless-block-bridge.png"),
    ]
    for c in candidates:
        if c.is_file():
            return c
    return None


def run_helper_json(args: list[str]) -> Any:
    helper = find_helper_bin()
    if not helper:
        raise RuntimeError("wblk-gui-helper binary not found")
    proc = subprocess.run([helper, *args], capture_output=True, text=True, check=False)
    if proc.returncode != 0:
        err = proc.stderr.strip() or proc.stdout.strip() or f"exit {proc.returncode}"
        raise RuntimeError(err)
    return json.loads(proc.stdout)


def format_bytes(num_bytes: int) -> str:
    gib = 1024 ** 3
    mib = 1024 ** 2
    if num_bytes >= gib:
        return f"{num_bytes / gib:.2f} GiB"
    if num_bytes >= mib:
        return f"{num_bytes / mib:.1f} MiB"
    return f"{num_bytes} B"


def load_prefs() -> dict[str, str]:
    prefs = {
        "initialized": "false",
        "last_role": "host",
        "remote_endpoint": "192.168.100.118:9876",
        "host_port": "9876",
        "host_mode": "share",
    }
    if PREFS_PATH.is_file():
        for line in PREFS_PATH.read_text(encoding="utf-8", errors="ignore").splitlines():
            if "=" in line:
                k, v = line.split("=", 1)
                k, v = k.strip(), v.strip()
                if k in prefs and v:
                    prefs[k] = v
    if prefs["host_mode"] not in ("share", "devices", "image"):
        prefs["host_mode"] = "share"
    return prefs


def save_prefs(prefs: dict[str, str]) -> None:
    PREFS_PATH.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    body = "".join(f"{k}={v}\n" for k, v in prefs.items())
    PREFS_PATH.write_text(body, encoding="utf-8")
    try:
        os.chmod(PREFS_PATH, 0o600)
    except OSError:
        pass


def make_pill(text: str, tone: str = "muted") -> Gtk.Label:
    lbl = Gtk.Label(label=f"●  {text}")
    lbl.add_css_class("wblk-pill")
    lbl.add_css_class(f"pill-{tone}")
    lbl.set_valign(Gtk.Align.CENTER)
    lbl.set_halign(Gtk.Align.START)
    return lbl


def set_pill(lbl: Gtk.Label, text: str, tone: str) -> None:
    lbl.set_label(f"●  {text}")
    for cls in ("pill-success", "pill-warning", "pill-danger", "pill-accent", "pill-muted"):
        lbl.remove_css_class(cls)
    lbl.add_css_class(f"pill-{tone}")


def make_metric_tile(title: str, value: str, tone_cls: str = "") -> tuple[Gtk.Box, Gtk.Label, Gtk.Label]:
    box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=2)
    box.add_css_class("wblk-elevated")
    box.set_hexpand(True)
    box.set_valign(Gtk.Align.START)

    cap = Gtk.Label(label=title.upper(), xalign=0.0)
    cap.add_css_class("wblk-caption")

    val = Gtk.Label(label=value, xalign=0.0)
    val.add_css_class("mono")
    val.add_css_class("wblk-metric")
    if tone_cls:
        val.add_css_class(tone_cls)

    sub = Gtk.Label(label="", xalign=0.0)
    sub.add_css_class("mono")
    sub.add_css_class("wblk-secondary")
    sub.set_ellipsize(Pango.EllipsizeMode.END)
    sub.set_visible(False)

    box.append(cap)
    box.append(val)
    box.append(sub)
    return box, val, sub


def clear_container(box: Gtk.Widget) -> None:
    while True:
        child = box.get_first_child()
        if child is None:
            break
        box.remove(child)


def make_page_scroll() -> tuple[Gtk.ScrolledWindow, Gtk.Box]:
    scroll = Gtk.ScrolledWindow()
    scroll.set_policy(Gtk.PolicyType.NEVER, Gtk.PolicyType.AUTOMATIC)

    clamp = Adw.Clamp(maximum_size=1080, tightening_threshold=720)
    page = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=10)
    page.set_margin_start(16)
    page.set_margin_end(16)
    page.set_margin_top(14)
    page.set_margin_bottom(18)
    page.set_valign(Gtk.Align.START)

    clamp.set_child(page)
    scroll.set_child(clamp)
    return scroll, page


def make_wrapping_lbl(text: str, css_class: str) -> Gtk.Label:
    lbl = Gtk.Label(label=text, xalign=0.0, wrap=True)
    lbl.set_wrap_mode(Pango.WrapMode.WORD_CHAR)
    lbl.add_css_class(css_class)
    return lbl


class WblkWindow(Adw.ApplicationWindow):
    def __init__(self, app: Adw.Application, initial_info: dict[str, Any]):
        super().__init__(application=app, title="Wireless Block Bridge")
        self.set_default_size(1060, 700)
        self.set_size_request(540, 460)
        self.connect("close-request", self.on_close_request)

        self.info = initial_info
        self.prefs = load_prefs()
        self.lan_ip: str = initial_info.get("lan_ip", "127.0.0.1")
        self.server_bin: str | None = initial_info.get("wblk_server_bin")
        self.setup_net_script: str | None = initial_info.get("setup_net_script")
        self.launch_file_share_script: str | None = initial_info.get("launch_file_share_script")
        self.identity_key_path: str = initial_info.get("identity_key_path", "")
        self.server_pubkey_b64: str = initial_info.get("pubkey_b64", "")
        self.net_buffers: dict[str, Any] = initial_info.get("net_buffers", {})
        self.local_drives: list[dict[str, Any]] = initial_info.get("drives", [])
        self.known_servers: list[dict[str, str]] = initial_info.get("known_servers", [])

        self.selected_drives: dict[str, bool] = {
            d["path"]: bool(d.get("default_selected", False)) for d in self.local_drives
        }

        self.server_proc: subprocess.Popen[str] | None = None
        self.server_used_pkexec = False
        self.remote_probe: dict[str, Any] | None = None
        self.bench_window_blocks = 64
        self.bench_transfer_mib = 16
        self.host_mode = self.prefs.get("host_mode", "share")
        self.log_entries: deque[tuple[str, str, str, str]] = deque(maxlen=1500)
        self.log_filter_src = "All"

        self.toast_overlay = Adw.ToastOverlay()
        self.set_content(self.toast_overlay)

        toolbar_view = Adw.ToolbarView()
        self.toast_overlay.set_child(toolbar_view)

        header = Adw.HeaderBar()
        self.sidebar_toggle = Gtk.ToggleButton(icon_name="sidebar-show-symbolic")
        self.sidebar_toggle.set_tooltip_text("Toggle Sidebar")
        header.pack_start(self.sidebar_toggle)

        header.set_title_widget(Gtk.Label(label="Wireless Block Bridge"))
        self.header_pill = make_pill("STANDBY", "muted")
        header.pack_end(self.header_pill)
        toolbar_view.add_top_bar(header)

        self.split_view = Adw.OverlaySplitView()
        self.split_view.add_css_class("wblk-canvas")
        self.split_view.set_min_sidebar_width(210)
        self.split_view.set_max_sidebar_width(236)
        self.split_view.set_sidebar_width_fraction(0.24)
        self.split_view.set_enable_hide_gesture(True)
        self.split_view.set_enable_show_gesture(True)
        self.sidebar_toggle.bind_property(
            "active",
            self.split_view,
            "show-sidebar",
            GObject.BindingFlags.BIDIRECTIONAL | GObject.BindingFlags.SYNC_CREATE,
        )
        toolbar_view.set_content(self.split_view)

        # Collapse sidebar automatically on narrower windows (< 820sp)
        bp = Adw.Breakpoint.new(Adw.BreakpointCondition.parse("max-width: 820sp"))
        bp.add_setter(self.split_view, "collapsed", True)
        self.add_breakpoint(bp)

        self.stack = Gtk.Stack()
        self.stack.set_transition_type(Gtk.StackTransitionType.CROSSFADE)
        self.stack.set_transition_duration(120)
        self.stack.set_hexpand(True)
        self.stack.set_vexpand(True)

        sidebar = self._build_sidebar()
        self.split_view.set_sidebar(sidebar)
        self.split_view.set_content(self.stack)

        self.stack.add_named(self._build_drives_page(), "drives")
        self.stack.add_named(self._build_host_page(), "host")
        self.stack.add_named(self._build_benchmark_page(), "benchmark")
        self.stack.add_named(self._build_security_page(), "security")
        self.stack.add_named(self._build_logs_page(), "logs")

        self._refresh_local_drive_cards()
        self._refresh_known_servers_list()
        self._update_net_status_ui()

        start_tab = "drives" if self.prefs["last_role"] == "client" else "host"
        self._select_tab(start_tab)

        self._append_log("System", "info", f"Detected LAN IPv4: {self.lan_ip} ({len(self.local_drives)} drives scanned)")
        if self.server_bin:
            self._append_log("System", "info", f"Using wblk-server: {self.server_bin}")
        else:
            self._append_log("System", "warn", "wblk-server binary not found")

        key_ctrl = Gtk.ShortcutController()
        key_ctrl.set_scope(Gtk.ShortcutScope.MANAGED)
        key_ctrl.add_shortcut(
            Gtk.Shortcut.new(
                Gtk.ShortcutTrigger.parse_string("<Control><Shift>N"),
                Gtk.CallbackAction.new(lambda *_: self.open_setup_wizard() or True),
            )
        )
        self.add_controller(key_ctrl)

        if self.prefs.get("initialized") != "true" and not self.known_servers:
            GLib.idle_add(self.open_setup_wizard)

    # ------------------------------------------------------------------ Sidebar
    def _build_sidebar(self) -> Gtk.Box:
        sb = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=8)
        sb.add_css_class("wblk-sidebar")

        inner = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=8)
        inner.set_margin_start(12)
        inner.set_margin_end(12)
        inner.set_margin_top(14)
        inner.set_margin_bottom(14)
        inner.set_vexpand(True)
        sb.append(inner)

        brand = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=10)
        icon_path = find_icon_path()
        if icon_path:
            img = Gtk.Image.new_from_file(str(icon_path))
            img.set_pixel_size(30)
        else:
            img = Gtk.Image.new_from_icon_name("drive-harddisk-symbolic")
            img.set_pixel_size(28)
        brand.append(img)

        titles = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=1)
        t1 = Gtk.Label(label="Wireless Block", xalign=0.0)
        t1.add_css_class("wblk-subhead")
        t2 = Gtk.Label(label="WBLK v1 • Linux", xalign=0.0)
        t2.add_css_class("mono")
        t2.add_css_class("wblk-caption")
        t2.add_css_class("accent")
        titles.append(t1)
        titles.append(t2)
        brand.append(titles)
        inner.append(brand)

        sec_lbl = Gtk.Label(label="CONSOLE", xalign=0.0)
        sec_lbl.add_css_class("wblk-caption")
        sec_lbl.set_margin_top(8)
        inner.append(sec_lbl)

        self.nav_list = Gtk.ListBox()
        self.nav_list.add_css_class("wblk-nav-list")
        self.nav_list.set_selection_mode(Gtk.SelectionMode.SINGLE)
        self.nav_rows: dict[str, Gtk.ListBoxRow] = {}

        tabs = [
            ("drives", "Drives", "drive-harddisk-symbolic"),
            ("host", "Host Server", "network-server-symbolic"),
            ("benchmark", "Benchmark / Telemetry", "utilities-system-monitor-symbolic"),
            ("security", "Security & Trust", "security-high-symbolic"),
            ("logs", "Activity & Logs", "utilities-terminal-symbolic"),
        ]
        for key, title, icon_name in tabs:
            row = Gtk.ListBoxRow()
            row._tab_key = key  # type: ignore[attr-defined]
            hbox = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=9)
            ico = Gtk.Image.new_from_icon_name(icon_name)
            ico.set_pixel_size(15)
            lbl = Gtk.Label(label=title, xalign=0.0)
            lbl.add_css_class("wblk-body")
            hbox.append(ico)
            hbox.append(lbl)
            row.set_child(hbox)
            self.nav_list.append(row)
            self.nav_rows[key] = row

        self.nav_list.connect("row-selected", self._on_nav_selected)
        inner.append(self.nav_list)

        spacer = Gtk.Box()
        spacer.set_vexpand(True)
        inner.append(spacer)

        status_card = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=4)
        status_card.add_css_class("wblk-elevated")
        self.sidebar_pill = make_pill("STANDBY", "muted")
        self.sidebar_endpoint = Gtk.Label(label=f"LAN {self.lan_ip}", xalign=0.0)
        self.sidebar_endpoint.add_css_class("mono")
        self.sidebar_endpoint.add_css_class("wblk-secondary")
        self.sidebar_endpoint.set_ellipsize(Pango.EllipsizeMode.END)
        status_card.append(self.sidebar_pill)
        status_card.append(self.sidebar_endpoint)
        inner.append(status_card)

        setup_btn = Gtk.Button(label="Setup Connection...")
        setup_btn.add_css_class("wblk-btn-secondary")
        setup_btn.set_tooltip_text("Open Setup Wizard (Ctrl+Shift+N)")
        setup_btn.connect("clicked", lambda *_: self.open_setup_wizard())
        inner.append(setup_btn)

        return sb

    def _select_tab(self, key: str) -> None:
        if key in self.nav_rows:
            self.nav_list.select_row(self.nav_rows[key])
            self.stack.set_visible_child_name(key)

    def _on_nav_selected(self, _listbox: Gtk.ListBox, row: Gtk.ListBoxRow | None) -> None:
        if row is not None and hasattr(row, "_tab_key"):
            self.stack.set_visible_child_name(row._tab_key)  # type: ignore[attr-defined]
            if self.split_view.get_collapsed():
                self.split_view.set_show_sidebar(False)

    # ------------------------------------------------------------------ Host Page
    def _build_host_page(self) -> Gtk.ScrolledWindow:
        scroll, page = make_page_scroll()

        h1 = Gtk.Label(label="Host Server & Local Drives", xalign=0.0)
        h1.add_css_class("wblk-title")
        sub = make_wrapping_lbl(
            "Auto-mount any local or external USB drive in safe File Share (RW) mode, or expose raw block devices over encrypted UDP.",
            "wblk-subtitle",
        )
        page.append(h1)
        page.append(sub)

        # Endpoint Banner Card (wraps cleanly on narrow windows)
        self.host_banner_card = Gtk.Box(orientation=Gtk.Orientation.VERTICAL)
        self.host_banner_card.add_css_class("wblk-card")
        self.host_banner_card.set_valign(Gtk.Align.START)

        banner_wrap = Adw.WrapBox(child_spacing=12, line_spacing=8)
        left = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=2)
        left.set_hexpand(True)
        cap = Gtk.Label(label="LINUX HOST ENDPOINT", xalign=0.0)
        cap.add_css_class("wblk-caption")

        ep_wrap = Adw.WrapBox(child_spacing=10, line_spacing=6)
        self.host_ep_label = Gtk.Label(label=f"{self.lan_ip}:{self.prefs['host_port']}", xalign=0.0)
        self.host_ep_label.add_css_class("mono")
        self.host_ep_label.add_css_class("wblk-title")
        self.host_ep_label.set_selectable(True)
        self.host_status_pill = make_pill("STOPPED • AES-256-GCM", "muted")
        ep_wrap.append(self.host_ep_label)
        ep_wrap.append(self.host_status_pill)
        left.append(cap)
        left.append(ep_wrap)
        banner_wrap.append(left)

        btn_group = Adw.WrapBox(child_spacing=8, line_spacing=6)
        btn_group.set_valign(Gtk.Align.CENTER)

        btn_scan = Gtk.Button(label="Scan Drives")
        btn_scan.add_css_class("wblk-btn-secondary")
        btn_scan.connect("clicked", lambda *_: self.action_rescan_drives())

        btn_copy_cmd = Gtk.Button(label="Copy Client Cmd")
        btn_copy_cmd.add_css_class("wblk-btn-secondary")
        btn_copy_cmd.connect("clicked", lambda *_: self.action_copy_client_cmd())

        self.host_toggle_btn = Gtk.Button(label="Start Server")
        self.host_toggle_btn.add_css_class("wblk-btn-primary")
        self.host_toggle_btn.connect("clicked", lambda *_: self.action_toggle_server())

        btn_group.append(btn_scan)
        btn_group.append(btn_copy_cmd)
        btn_group.append(self.host_toggle_btn)
        banner_wrap.append(btn_group)

        self.host_banner_card.append(banner_wrap)
        page.append(self.host_banner_card)

        # Config & Network Card
        cfg_card = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=10)
        cfg_card.add_css_class("wblk-card")
        cfg_card.set_valign(Gtk.Align.START)

        cfg_wrap = Adw.WrapBox(child_spacing=16, line_spacing=8)

        col_port = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=3)
        lbl_port = Gtk.Label(label="UDP PORT", xalign=0.0)
        lbl_port.add_css_class("wblk-caption")
        self.host_port_entry = Gtk.Entry()
        self.host_port_entry.add_css_class("wblk-entry")
        self.host_port_entry.add_css_class("mono")
        self.host_port_entry.set_text(self.prefs["host_port"])
        self.host_port_entry.set_width_chars(6)
        self.host_port_entry.connect("changed", lambda *_: self._on_port_changed())
        col_port.append(lbl_port)
        col_port.append(self.host_port_entry)
        cfg_wrap.append(col_port)

        col_mode = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=3)
        lbl_mode = Gtk.Label(label="EXPORT TARGET", xalign=0.0)
        lbl_mode.add_css_class("wblk-caption")
        mode_seg = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL)
        mode_seg.add_css_class("linked")
        self.mode_btn_share = Gtk.ToggleButton(label="File Share")
        self.mode_btn_share.add_css_class("wblk-seg-btn")
        self.mode_btn_devs = Gtk.ToggleButton(label="Raw Block")
        self.mode_btn_devs.add_css_class("wblk-seg-btn")
        self.mode_btn_devs.set_group(self.mode_btn_share)
        self.mode_btn_img = Gtk.ToggleButton(label="Test Image")
        self.mode_btn_img.add_css_class("wblk-seg-btn")
        self.mode_btn_img.set_group(self.mode_btn_share)

        self.mode_btn_share.set_active(self.host_mode == "share")
        self.mode_btn_devs.set_active(self.host_mode == "devices")
        self.mode_btn_img.set_active(self.host_mode == "image")

        self.mode_btn_share.connect("toggled", lambda b: self._set_host_mode("share") if b.get_active() else None)
        self.mode_btn_devs.connect("toggled", lambda b: self._set_host_mode("devices") if b.get_active() else None)
        self.mode_btn_img.connect("toggled", lambda b: self._set_host_mode("image") if b.get_active() else None)
        mode_seg.append(self.mode_btn_share)
        mode_seg.append(self.mode_btn_devs)
        mode_seg.append(self.mode_btn_img)
        col_mode.append(lbl_mode)
        col_mode.append(mode_seg)
        cfg_wrap.append(col_mode)

        col_ro = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=3)
        lbl_ro = Gtk.Label(label="ACCESS", xalign=0.0)
        lbl_ro.add_css_class("wblk-caption")
        ro_box = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=6)
        ro_box.set_valign(Gtk.Align.CENTER)
        self.host_ro_switch = Gtk.Switch()
        self.host_ro_switch.set_active(self.host_mode != "share")
        self.host_ro_switch.set_valign(Gtk.Align.CENTER)
        self.host_ro_switch.connect("notify::active", lambda *_: self._refresh_local_drive_cards())
        ro_txt = Gtk.Label(label="Read-Only")
        ro_txt.add_css_class("wblk-body")
        ro_box.append(self.host_ro_switch)
        ro_box.append(ro_txt)
        col_ro.append(lbl_ro)
        col_ro.append(ro_box)
        cfg_wrap.append(col_ro)

        col_net = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=3)
        lbl_net = Gtk.Label(label="UDP BUFFERS", xalign=0.0)
        lbl_net.add_css_class("wblk-caption")
        net_row = Adw.WrapBox(child_spacing=6, line_spacing=4)
        self.net_buf_pill = make_pill("Checking...", "muted")
        self.net_tune_btn = Gtk.Button(label="Tune 16 MB")
        self.net_tune_btn.add_css_class("wblk-btn-secondary")
        self.net_tune_btn.connect("clicked", lambda *_: self.action_tune_net_buffers())
        btn_net_chk = Gtk.Button(label="Check Net")
        btn_net_chk.add_css_class("wblk-btn-secondary")
        btn_net_chk.connect("clicked", lambda *_: self.action_check_net_buffers())
        net_row.append(self.net_buf_pill)
        net_row.append(self.net_tune_btn)
        net_row.append(btn_net_chk)
        col_net.append(lbl_net)
        col_net.append(net_row)
        cfg_wrap.append(col_net)
        cfg_card.append(cfg_wrap)

        self.img_config_box = Adw.WrapBox(child_spacing=12, line_spacing=6)
        self.img_config_box.set_visible(False)
        img_col1 = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=3)
        img_col1.set_hexpand(True)
        lbl_ip = Gtk.Label(label="SPARSE IMAGE PATH (ROOTLESS)", xalign=0.0)
        lbl_ip.add_css_class("wblk-caption")
        self.test_img_entry = Gtk.Entry()
        self.test_img_entry.add_css_class("wblk-entry")
        self.test_img_entry.add_css_class("mono")
        self.test_img_entry.set_text(str(Path.home() / ".local" / "share" / "wblk" / "test-1gb.img"))
        self.test_img_entry.set_width_chars(30)
        img_col1.append(lbl_ip)
        img_col1.append(self.test_img_entry)

        img_col2 = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=3)
        lbl_sz = Gtk.Label(label="SIZE (MIB)", xalign=0.0)
        lbl_sz.add_css_class("wblk-caption")
        self.test_img_size_entry = Gtk.Entry()
        self.test_img_size_entry.add_css_class("wblk-entry")
        self.test_img_size_entry.add_css_class("mono")
        self.test_img_size_entry.set_text("1024")
        self.test_img_size_entry.set_width_chars(7)
        img_col2.append(lbl_sz)
        img_col2.append(self.test_img_size_entry)

        self.img_config_box.append(img_col1)
        self.img_config_box.append(img_col2)
        cfg_card.append(self.img_config_box)
        page.append(cfg_card)

        # Live telemetry card (responsive 2..4 column FlowBox)
        self.host_live_card = Gtk.Box(orientation=Gtk.Orientation.VERTICAL)
        self.host_live_card.add_css_class("wblk-card-accent")
        self.host_live_card.set_visible(False)
        self.host_live_card.set_valign(Gtk.Align.START)

        live_flow = Gtk.FlowBox()
        live_flow.set_selection_mode(Gtk.SelectionMode.NONE)
        live_flow.set_homogeneous(True)
        live_flow.set_min_children_per_line(2)
        live_flow.set_max_children_per_line(4)
        live_flow.set_column_spacing(8)
        live_flow.set_row_spacing(8)

        t1, self.hl_read_val, _ = make_metric_tile("READ SPEED", "0.00 MB/s", "accent")
        t2, self.hl_write_val, _ = make_metric_tile("WRITE SPEED", "0.00 MB/s", "success")
        t3, self.hl_nack_val, _ = make_metric_tile("NACK RETX", "0 (0.00%)", "")
        t4, self.hl_sess_val, self.hl_sess_sub = make_metric_tile("SESSIONS", "0", "success")
        for tile in (t1, t2, t3, t4):
            live_flow.append(tile)
            fc = tile.get_parent()
            if fc:
                fc.set_focusable(False)
        self.host_live_card.append(live_flow)
        page.append(self.host_live_card)

        # Drives inventory header (wraps cleanly on narrow windows)
        inv_hdr = Adw.WrapBox(child_spacing=10, line_spacing=6)
        inv_left = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
        inv_left.set_hexpand(True)
        inv_lbl = Gtk.Label(label="Local Drives (MountGuard)", xalign=0.0)
        inv_lbl.add_css_class("wblk-subhead")
        self.inv_count_lbl = Gtk.Label(label="", xalign=0.0)
        self.inv_count_lbl.add_css_class("wblk-secondary")
        inv_left.append(inv_lbl)
        inv_left.append(self.inv_count_lbl)

        self.show_small_chk = Gtk.CheckButton(label="Show < 1 GiB partitions")
        self.show_small_chk.connect("toggled", lambda *_: self._refresh_local_drive_cards())
        inv_hdr.append(inv_left)
        inv_hdr.append(self.show_small_chk)
        page.append(inv_hdr)

        self.local_drives_flow = Gtk.FlowBox()
        self.local_drives_flow.set_selection_mode(Gtk.SelectionMode.NONE)
        self.local_drives_flow.set_homogeneous(True)
        self.local_drives_flow.set_min_children_per_line(1)
        self.local_drives_flow.set_max_children_per_line(2)
        self.local_drives_flow.set_column_spacing(10)
        self.local_drives_flow.set_row_spacing(10)
        self.local_drives_flow.set_valign(Gtk.Align.START)
        page.append(self.local_drives_flow)

        return scroll

    def _set_host_mode(self, mode: str) -> None:
        self.host_mode = mode
        self.img_config_box.set_visible(mode == "image")
        self._refresh_local_drive_cards()

    def _on_port_changed(self) -> None:
        port = self.host_port_entry.get_text().strip() or "9876"
        self.host_ep_label.set_label(f"{self.lan_ip}:{port}")

    @staticmethod
    def _drive_allowed_for_mode(d: dict[str, Any], mode: str) -> bool:
        if mode == "share":
            return bool(d.get("share_safe", False))
        return d.get("protected_reason") is None

    def _refresh_local_drive_cards(self) -> None:
        clear_container(self.local_drives_flow)
        show_small = self.show_small_chk.get_active()
        ro_active = self.host_ro_switch.get_active()
        is_running = self.server_proc is not None
        is_share = self.host_mode == "share"

        sel_count = sum(
            1
            for d in self.local_drives
            if self.selected_drives.get(d["path"], False) and self._drive_allowed_for_mode(d, self.host_mode)
        )
        self.inv_count_lbl.set_label(f"({sel_count} selected)")

        for d in self.local_drives:
            path = d["path"]
            selected = self.selected_drives.get(path, False)
            if not show_small and d["size_bytes"] < 1024 ** 3 and not selected:
                continue

            is_allowed = self._drive_allowed_for_mode(d, self.host_mode)
            fstype = d.get("fstype") or ""
            existing_mp = d.get("mountpoint") or ""

            card = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=6)
            card.add_css_class("wblk-card-accent" if (is_allowed and selected) else "wblk-card")
            card.set_valign(Gtk.Align.START)

            row1 = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
            name = Gtk.Label(label=d["label"], xalign=0.0)
            name.add_css_class("wblk-subhead")
            name.set_hexpand(True)
            name.set_ellipsize(Pango.EllipsizeMode.END)
            if is_allowed:
                if is_share:
                    pill = make_pill("MOUNTED" if existing_mp else "FILE-SHARE", "success" if existing_mp else "accent")
                else:
                    pill = make_pill("SAFE", "success")
            else:
                pill = make_pill("PROTECTED", "danger")
            row1.append(name)
            row1.append(pill)
            card.append(row1)

            row2 = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=6)
            p_lbl = Gtk.Label(label=path, xalign=0.0)
            p_lbl.add_css_class("mono")
            p_lbl.add_css_class("wblk-body")
            p_lbl.add_css_class("accent")
            p_lbl.set_ellipsize(Pango.EllipsizeMode.END)
            dot1 = Gtk.Label(label="•")
            dot1.add_css_class("wblk-secondary")
            sz_lbl = Gtk.Label(label=format_bytes(int(d["size_bytes"])))
            sz_lbl.add_css_class("mono")
            sz_lbl.add_css_class("wblk-body")
            row2.append(p_lbl)
            row2.append(dot1)
            row2.append(sz_lbl)
            if fstype:
                dot2 = Gtk.Label(label="•")
                dot2.add_css_class("wblk-secondary")
                fs_lbl = Gtk.Label(label=fstype)
                fs_lbl.add_css_class("mono")
                fs_lbl.add_css_class("wblk-secondary")
                row2.append(dot2)
                row2.append(fs_lbl)
            dot3 = Gtk.Label(label="•")
            dot3.add_css_class("wblk-secondary")
            kind_lbl = Gtk.Label(label="Part" if d.get("is_partition") else "Disk")
            kind_lbl.add_css_class("wblk-secondary")
            row2.append(dot3)
            row2.append(kind_lbl)
            card.append(row2)

            div = Gtk.Box()
            div.add_css_class("wblk-divider")
            card.append(div)

            row3 = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
            if not is_allowed:
                reason = d.get("protected_reason")
                if not reason:
                    reason = "no shareable filesystem" if (is_share and (not fstype or fstype.lower() == "swap")) else "protected"
                ref = Gtk.Label(label=f"Refused: {reason}", xalign=0.0)
                ref.add_css_class("wblk-secondary")
                ref.add_css_class("danger")
                ref.set_ellipsize(Pango.EllipsizeMode.END)
                ref.set_tooltip_text(str(reason))
                ref.set_hexpand(True)
                row3.append(ref)
            else:
                sw = Gtk.Switch()
                sw.set_active(selected)
                sw.set_sensitive(not is_running)
                sw.set_valign(Gtk.Align.CENTER)
                sw.connect("notify::active", self._on_drive_switch_toggled, path)
                lbl_text = f"Share ({existing_mp})" if (is_share and existing_mp) else "Export"
                lbl_inc = Gtk.Label(label=lbl_text, xalign=0.0)
                lbl_inc.add_css_class("wblk-body")
                lbl_inc.set_ellipsize(Pango.EllipsizeMode.END)
                lbl_inc.set_hexpand(True)

                mode_tag = "SHARE" if is_share else "RAW"
                acc_tag = "RO" if ro_active else "RW"
                mode_lbl = Gtk.Label(label=f"{mode_tag} • {acc_tag}")
                mode_lbl.add_css_class("mono")
                mode_lbl.add_css_class("wblk-subhead")
                mode_lbl.add_css_class("warning" if ro_active else "accent")

                row3.append(sw)
                row3.append(lbl_inc)
                row3.append(mode_lbl)
            card.append(row3)

            self.local_drives_flow.append(card)
            fb_child = card.get_parent()
            if fb_child is not None:
                fb_child.set_focusable(False)
                fb_child.set_valign(Gtk.Align.START)

    def _on_drive_switch_toggled(self, sw: Gtk.Switch, _pspec: Any, path: str) -> None:
        self.selected_drives[path] = sw.get_active()
        self._refresh_local_drive_cards()

    # ------------------------------------------------------------------ Remote Drives Page
    def _build_drives_page(self) -> Gtk.ScrolledWindow:
        scroll, page = make_page_scroll()

        h1 = Gtk.Label(label="Remote Drives (WBLK Client)", xalign=0.0)
        h1.add_css_class("wblk-title")
        sub = make_wrapping_lbl(
            "Connect to another WBLK host (such as your MacBook running wblk-server-mac) to inspect its drive catalog.",
            "wblk-subtitle",
        )
        page.append(h1)
        page.append(sub)

        bar_card = Gtk.Box(orientation=Gtk.Orientation.VERTICAL)
        bar_card.add_css_class("wblk-card")
        bar_card.set_valign(Gtk.Align.START)

        bar = Adw.WrapBox(child_spacing=10, line_spacing=8)
        ep_lbl = Gtk.Label(label="SERVER")
        ep_lbl.add_css_class("wblk-caption")
        self.remote_ep_entry = Gtk.Entry()
        self.remote_ep_entry.add_css_class("wblk-entry")
        self.remote_ep_entry.add_css_class("mono")
        self.remote_ep_entry.set_text(self.prefs["remote_endpoint"])
        self.remote_ep_entry.set_width_chars(20)

        tofu_wrap = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=6)
        self.remote_tofu_switch = Gtk.Switch()
        self.remote_tofu_switch.set_active(True)
        self.remote_tofu_switch.set_valign(Gtk.Align.CENTER)
        tofu_lbl = Gtk.Label(label="TOFU")
        tofu_lbl.add_css_class("wblk-body")
        tofu_wrap.append(self.remote_tofu_switch)
        tofu_wrap.append(tofu_lbl)

        self.remote_status_pill = make_pill("Offline", "muted")

        self.remote_scan_btn = Gtk.Button(label="Scan Drives")
        self.remote_scan_btn.add_css_class("wblk-btn-primary")
        self.remote_scan_btn.connect("clicked", lambda *_: self.action_scan_remote_drives(from_wizard=False))

        bar.append(ep_lbl)
        bar.append(self.remote_ep_entry)
        bar.append(tofu_wrap)
        bar.append(self.remote_status_pill)
        bar.append(self.remote_scan_btn)
        bar_card.append(bar)
        page.append(bar_card)

        self.remote_catalog_hdr = Adw.WrapBox(child_spacing=10, line_spacing=6)
        self.remote_catalog_hdr.set_visible(False)
        self.remote_catalog_lbl = Gtk.Label(label="", xalign=0.0)
        self.remote_catalog_lbl.add_css_class("wblk-subhead")
        self.remote_catalog_lbl.set_hexpand(True)
        btn_copy_rem_key = Gtk.Button(label="Copy Server Key")
        btn_copy_rem_key.add_css_class("wblk-btn-secondary")
        btn_copy_rem_key.connect("clicked", lambda *_: self._copy_remote_key())
        self.remote_catalog_hdr.append(self.remote_catalog_lbl)
        self.remote_catalog_hdr.append(btn_copy_rem_key)
        page.append(self.remote_catalog_hdr)

        self.remote_drives_flow = Gtk.FlowBox()
        self.remote_drives_flow.set_selection_mode(Gtk.SelectionMode.NONE)
        self.remote_drives_flow.set_homogeneous(True)
        self.remote_drives_flow.set_min_children_per_line(1)
        self.remote_drives_flow.set_max_children_per_line(2)
        self.remote_drives_flow.set_column_spacing(10)
        self.remote_drives_flow.set_row_spacing(10)
        self.remote_drives_flow.set_valign(Gtk.Align.START)
        page.append(self.remote_drives_flow)

        self.remote_empty_card = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=4)
        self.remote_empty_card.add_css_class("wblk-card")
        self.remote_empty_card.set_valign(Gtk.Align.START)
        e_title = Gtk.Label(label="No remote server connected yet", xalign=0.0)
        e_title.add_css_class("wblk-subhead")
        e_body = make_wrapping_lbl(
            "Enter a WBLK endpoint above and click Scan Drives, or switch to Host Server to share local drives.",
            "wblk-secondary",
        )
        self.remote_empty_card.append(e_title)
        self.remote_empty_card.append(e_body)
        page.append(self.remote_empty_card)

        return scroll

    # ------------------------------------------------------------------ Benchmark Page
    def _build_benchmark_page(self) -> Gtk.ScrolledWindow:
        scroll, page = make_page_scroll()

        h1 = Gtk.Label(label="Benchmark & Live Telemetry", xalign=0.0)
        h1.add_css_class("wblk-title")
        sub = make_wrapping_lbl(
            "Real-time server metrics plus direct encrypted UDP throughput and RTT analysis.",
            "wblk-subtitle",
        )
        page.append(h1)
        page.append(sub)

        tele_card = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=10)
        tele_card.add_css_class("wblk-card")
        tele_card.set_valign(Gtk.Align.START)
        thdr = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=10)
        tlbl = Gtk.Label(label="Live Server Telemetry", xalign=0.0)
        tlbl.add_css_class("wblk-subhead")
        tlbl.set_hexpand(True)
        self.tele_sess_pill = make_pill("Server Stopped", "muted")
        thdr.append(tlbl)
        thdr.append(self.tele_sess_pill)
        tele_card.append(thdr)

        grid = Gtk.FlowBox()
        grid.set_selection_mode(Gtk.SelectionMode.NONE)
        grid.set_homogeneous(True)
        grid.set_min_children_per_line(2)
        grid.set_max_children_per_line(4)
        grid.set_column_spacing(8)
        grid.set_row_spacing(8)

        c0, self.bm_read_val, _ = make_metric_tile("READ SPEED", "0.00 MB/s", "accent")
        self.bm_read_bar = Gtk.ProgressBar()
        self.bm_read_bar.add_css_class("wblk-bar")
        c0.append(self.bm_read_bar)

        c1, self.bm_write_val, _ = make_metric_tile("WRITE SPEED", "0.00 MB/s", "success")
        self.bm_write_bar = Gtk.ProgressBar()
        self.bm_write_bar.add_css_class("wblk-bar")
        self.bm_write_bar.add_css_class("wblk-bar-green")
        c1.append(self.bm_write_bar)

        c2, self.bm_nack_val, self.bm_nack_sub = make_metric_tile("NACK RETX", "0 (0.00%)", "")
        self.bm_nack_sub.set_label("Ring Miss: 0")
        self.bm_nack_sub.set_visible(True)

        c3, self.bm_sec_val, self.bm_sec_sub = make_metric_tile("AUTH / REPLAY", "0 / 0", "success")
        self.bm_sec_sub.set_label("KeyFP: none")
        self.bm_sec_sub.set_visible(True)

        for col in (c0, c1, c2, c3):
            grid.append(col)
            fc = col.get_parent()
            if fc:
                fc.set_focusable(False)
        tele_card.append(grid)
        page.append(tele_card)

        run_card = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=10)
        run_card.add_css_class("wblk-card")
        run_card.set_valign(Gtk.Align.START)
        r_title = Gtk.Label(label="Encrypted UDP Benchmark Runner", xalign=0.0)
        r_title.add_css_class("wblk-subhead")
        run_card.append(r_title)

        row_cfg = Adw.WrapBox(child_spacing=14, line_spacing=8)

        c_ep = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=3)
        l_ep = Gtk.Label(label="ENDPOINT", xalign=0.0)
        l_ep.add_css_class("wblk-caption")
        self.bench_ep_entry = Gtk.Entry()
        self.bench_ep_entry.add_css_class("wblk-entry")
        self.bench_ep_entry.add_css_class("mono")
        self.bench_ep_entry.set_text(self.prefs["remote_endpoint"])
        self.bench_ep_entry.set_width_chars(19)
        c_ep.append(l_ep)
        c_ep.append(self.bench_ep_entry)
        row_cfg.append(c_ep)

        c_drv = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=3)
        l_drv = Gtk.Label(label="DRIVE", xalign=0.0)
        l_drv.add_css_class("wblk-caption")
        self.bench_drive_model = Gtk.StringList.new(["Drive #0"])
        self.bench_drive_dd = Gtk.DropDown(model=self.bench_drive_model)
        c_drv.append(l_drv)
        c_drv.append(self.bench_drive_dd)
        row_cfg.append(c_drv)

        c_win = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=3)
        l_win = Gtk.Label(label="WINDOW", xalign=0.0)
        l_win.add_css_class("wblk-caption")
        win_seg = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL)
        win_seg.add_css_class("linked")
        first_w: Gtk.ToggleButton | None = None
        for w in (16, 32, 64, 128):
            btn = Gtk.ToggleButton(label=str(w))
            btn.add_css_class("wblk-seg-btn")
            if first_w is None:
                first_w = btn
            else:
                btn.set_group(first_w)
            if w == 64:
                btn.set_active(True)
            btn.connect("toggled", lambda b, val=w: setattr(self, "bench_window_blocks", val) if b.get_active() else None)
            win_seg.append(btn)
        c_win.append(l_win)
        c_win.append(win_seg)
        row_cfg.append(c_win)

        c_mib = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=3)
        l_mib = Gtk.Label(label="SIZE", xalign=0.0)
        l_mib.add_css_class("wblk-caption")
        mib_seg = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL)
        mib_seg.add_css_class("linked")
        first_m: Gtk.ToggleButton | None = None
        for m in (8, 16, 32, 64):
            btn = Gtk.ToggleButton(label=f"{m}M")
            btn.add_css_class("wblk-seg-btn")
            if first_m is None:
                first_m = btn
            else:
                btn.set_group(first_m)
            if m == 16:
                btn.set_active(True)
            btn.connect("toggled", lambda b, val=m: setattr(self, "bench_transfer_mib", val) if b.get_active() else None)
            mib_seg.append(btn)
        c_mib.append(l_mib)
        c_mib.append(mib_seg)
        row_cfg.append(c_mib)
        run_card.append(row_cfg)

        div = Gtk.Box()
        div.add_css_class("wblk-divider")
        run_card.append(div)

        row_act = Adw.WrapBox(child_spacing=12, line_spacing=6)
        sw1 = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=6)
        self.bench_ro_sw = Gtk.Switch()
        self.bench_ro_sw.set_active(True)
        self.bench_ro_sw.set_valign(Gtk.Align.CENTER)
        l_bro = Gtk.Label(label="Read-Only")
        l_bro.add_css_class("wblk-body")
        sw1.append(self.bench_ro_sw)
        sw1.append(l_bro)

        sw2 = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=6)
        self.bench_ra_sw = Gtk.Switch()
        self.bench_ra_sw.set_active(True)
        self.bench_ra_sw.set_valign(Gtk.Align.CENTER)
        l_bra = Gtk.Label(label="32-Blk Read-Ahead")
        l_bra.add_css_class("wblk-body")
        sw2.append(self.bench_ra_sw)
        sw2.append(l_bra)

        self.bench_status_lbl = Gtk.Label(label="Ready", xalign=0.0)
        self.bench_status_lbl.add_css_class("mono")
        self.bench_status_lbl.add_css_class("wblk-secondary")
        self.bench_status_lbl.set_hexpand(True)
        self.bench_status_lbl.set_ellipsize(Pango.EllipsizeMode.END)

        self.bench_run_btn = Gtk.Button(label="Run Benchmark")
        self.bench_run_btn.add_css_class("wblk-btn-primary")
        self.bench_run_btn.connect("clicked", lambda *_: self.action_run_benchmark())

        row_act.append(sw1)
        row_act.append(sw2)
        row_act.append(self.bench_status_lbl)
        row_act.append(self.bench_run_btn)
        run_card.append(row_act)
        page.append(run_card)

        self.bench_results_box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=8)
        page.append(self.bench_results_box)

        return scroll

    # ------------------------------------------------------------------ Security Page
    def _build_security_page(self) -> Gtk.ScrolledWindow:
        scroll, page = make_page_scroll()

        h1 = Gtk.Label(label="Security & Trust", xalign=0.0)
        h1.add_css_class("wblk-title")
        sub = make_wrapping_lbl(
            "WBLK v1 cryptographic identity, AES-256-GCM parameters, and ~/.config/wblk/known_servers.",
            "wblk-subtitle",
        )
        page.append(h1)
        page.append(sub)

        c_card = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=8)
        c_card.add_css_class("wblk-card")
        c_card.set_valign(Gtk.Align.START)
        ct = Gtk.Label(label="Immutable Cipher Profile", xalign=0.0)
        ct.add_css_class("wblk-subhead")
        c_card.append(ct)
        pills = Adw.WrapBox(child_spacing=6, line_spacing=6)
        for text in (
            "X25519 ECDH",
            "Ed25519 Pinning",
            "HKDF-SHA256",
            "AES-256-GCM (24B AAD)",
            "256-Pkt Anti-Replay",
        ):
            pills.append(make_pill(text, "accent"))
        c_card.append(pills)
        page.append(c_card)

        id_card = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=8)
        id_card.add_css_class("wblk-card")
        id_card.set_valign(Gtk.Align.START)
        idt = Gtk.Label(label="Server Identity (Ed25519)", xalign=0.0)
        idt.add_css_class("wblk-subhead")
        id_path = Gtk.Label(label=f"Key File: {self.identity_key_path}", xalign=0.0)
        id_path.add_css_class("mono")
        id_path.add_css_class("wblk-secondary")
        id_path.set_ellipsize(Pango.EllipsizeMode.MIDDLE)
        id_card.append(idt)
        id_card.append(id_path)

        pk_row = Adw.WrapBox(child_spacing=10, line_spacing=6)
        pk_pre = Gtk.Label(label="Pin PubKey:")
        pk_pre.add_css_class("wblk-body")
        pk_val = Gtk.Label(label=self.server_pubkey_b64, xalign=0.0)
        pk_val.add_css_class("mono")
        pk_val.add_css_class("wblk-body")
        pk_val.add_css_class("success")
        pk_val.set_selectable(True)
        btn_cpk = Gtk.Button(label="Copy PubKey")
        btn_cpk.add_css_class("wblk-btn-primary")
        btn_cpk.connect("clicked", lambda *_: self._copy_and_toast(self.server_pubkey_b64, "Copied Ed25519 Pin PubKey"))
        pk_row.append(pk_pre)
        pk_row.append(pk_val)
        pk_row.append(btn_cpk)
        id_card.append(pk_row)

        cmd_box = Adw.WrapBox(child_spacing=10, line_spacing=6)
        cmd_box.add_css_class("wblk-elevated")
        self.sec_cmd_lbl = Gtk.Label(
            label=f"wblk-mount --server {self.lan_ip}:{self.prefs['host_port']} --server-pubkey '{self.server_pubkey_b64}'",
            xalign=0.0,
        )
        self.sec_cmd_lbl.add_css_class("mono")
        self.sec_cmd_lbl.add_css_class("wblk-secondary")
        self.sec_cmd_lbl.set_selectable(True)
        self.sec_cmd_lbl.set_ellipsize(Pango.EllipsizeMode.MIDDLE)
        self.sec_cmd_lbl.set_hexpand(True)
        btn_ccmd = Gtk.Button(label="Copy Client Cmd")
        btn_ccmd.add_css_class("wblk-btn-secondary")
        btn_ccmd.connect("clicked", lambda *_: self.action_copy_client_cmd())
        cmd_box.append(self.sec_cmd_lbl)
        cmd_box.append(btn_ccmd)
        id_card.append(cmd_box)
        page.append(id_card)

        ks_card = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=10)
        ks_card.add_css_class("wblk-card")
        ks_card.set_valign(Gtk.Align.START)
        ks_hdr = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
        kst = Gtk.Label(label="Pinned Servers (~/.config/wblk/known_servers)", xalign=0.0)
        kst.add_css_class("wblk-subhead")
        kst.set_hexpand(True)
        kst.set_ellipsize(Pango.EllipsizeMode.END)
        btn_reload = Gtk.Button(label="Reload")
        btn_reload.add_css_class("wblk-btn-secondary")
        btn_reload.connect("clicked", lambda *_: self.action_reload_known_servers())
        ks_hdr.append(kst)
        ks_hdr.append(btn_reload)
        ks_card.append(ks_hdr)

        self.known_servers_box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=6)
        ks_card.append(self.known_servers_box)

        div = Gtk.Box()
        div.add_css_class("wblk-divider")
        ks_card.append(div)

        add_lbl = Gtk.Label(label="Add or Update Pinned Server", xalign=0.0)
        add_lbl.add_css_class("wblk-subhead")
        ks_card.append(add_lbl)

        add_row = Adw.WrapBox(child_spacing=8, line_spacing=6)
        self.pin_ep_entry = Gtk.Entry()
        self.pin_ep_entry.add_css_class("wblk-entry")
        self.pin_ep_entry.add_css_class("mono")
        self.pin_ep_entry.set_placeholder_text("192.168.100.50:9876")
        self.pin_ep_entry.set_width_chars(20)

        self.pin_pk_entry = Gtk.Entry()
        self.pin_pk_entry.add_css_class("wblk-entry")
        self.pin_pk_entry.add_css_class("mono")
        self.pin_pk_entry.set_placeholder_text("44-char base64 Ed25519 key")
        self.pin_pk_entry.set_width_chars(32)
        self.pin_pk_entry.set_hexpand(True)

        btn_pin = Gtk.Button(label="Pin Key")
        btn_pin.add_css_class("wblk-btn-primary")
        btn_pin.connect("clicked", lambda *_: self.action_pin_server())

        add_row.append(self.pin_ep_entry)
        add_row.append(self.pin_pk_entry)
        add_row.append(btn_pin)
        ks_card.append(add_row)
        page.append(ks_card)

        return scroll

    def _refresh_known_servers_list(self) -> None:
        clear_container(self.known_servers_box)
        if not self.known_servers:
            empty = Gtk.Label(label="No pinned remote endpoints yet.", xalign=0.0)
            empty.add_css_class("wblk-secondary")
            self.known_servers_box.append(empty)
            return

        for entry in self.known_servers:
            ep = entry["endpoint"]
            pk = entry["pubkey_b64"]
            row = Adw.WrapBox(child_spacing=10, line_spacing=6)
            row.add_css_class("wblk-elevated")

            ep_l = Gtk.Label(label=ep, xalign=0.0)
            ep_l.add_css_class("mono")
            ep_l.add_css_class("wblk-body")
            ep_l.add_css_class("accent")

            pk_l = Gtk.Label(label=pk, xalign=0.0)
            pk_l.add_css_class("mono")
            pk_l.add_css_class("wblk-secondary")
            pk_l.set_selectable(True)
            pk_l.set_hexpand(True)
            pk_l.set_ellipsize(Pango.EllipsizeMode.MIDDLE)

            btns = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=6)
            b_cp = Gtk.Button(label="Copy")
            b_cp.add_css_class("wblk-btn-secondary")
            b_cp.connect("clicked", lambda *_a, k=pk: self._copy_and_toast(k, "Copied key"))

            b_rm = Gtk.Button(label="Remove")
            b_rm.add_css_class("wblk-btn-danger")
            b_rm.connect("clicked", lambda *_a, e=ep: self.action_remove_known_server(e))
            btns.append(b_cp)
            btns.append(b_rm)

            row.append(ep_l)
            row.append(pk_l)
            row.append(btns)
            self.known_servers_box.append(row)

    # ------------------------------------------------------------------ Logs Page
    def _build_logs_page(self) -> Gtk.Box:
        page = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=10)
        page.set_margin_start(16)
        page.set_margin_end(16)
        page.set_margin_top(14)
        page.set_margin_bottom(16)

        h1 = Gtk.Label(label="Activity & Logs", xalign=0.0)
        h1.add_css_class("wblk-title")
        sub = make_wrapping_lbl("Real-time monospace event and daemon output stream.", "wblk-subtitle")
        page.append(h1)
        page.append(sub)

        bar_card = Gtk.Box(orientation=Gtk.Orientation.VERTICAL)
        bar_card.add_css_class("wblk-card")
        bar_card.set_valign(Gtk.Align.START)

        bar = Adw.WrapBox(child_spacing=10, line_spacing=8)
        self.log_search_entry = Gtk.SearchEntry()
        self.log_search_entry.add_css_class("wblk-entry")
        self.log_search_entry.set_placeholder_text("Filter logs...")
        self.log_search_entry.set_width_chars(18)
        self.log_search_entry.connect("search-changed", lambda *_: self._rerender_logs())
        bar.append(self.log_search_entry)

        src_seg = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL)
        src_seg.add_css_class("linked")
        first_s: Gtk.ToggleButton | None = None
        for s in ("All", "Server", "Client", "System"):
            b = Gtk.ToggleButton(label=s)
            b.add_css_class("wblk-seg-btn")
            if first_s is None:
                first_s = b
                b.set_active(True)
            else:
                b.set_group(first_s)
            b.connect("toggled", lambda btn, val=s: self._set_log_filter(val) if btn.get_active() else None)
            src_seg.append(b)
        bar.append(src_seg)

        self.log_autoscroll_chk = Gtk.CheckButton(label="Auto-scroll")
        self.log_autoscroll_chk.set_active(True)
        bar.append(self.log_autoscroll_chk)

        log_btns = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=6)
        btn_copy_all = Gtk.Button(label="Copy All")
        btn_copy_all.add_css_class("wblk-btn-secondary")
        btn_copy_all.connect("clicked", lambda *_: self.action_copy_logs())

        btn_clear = Gtk.Button(label="Clear")
        btn_clear.add_css_class("wblk-btn-danger")
        btn_clear.connect("clicked", lambda *_: self.action_clear_logs())
        log_btns.append(btn_copy_all)
        log_btns.append(btn_clear)
        bar.append(log_btns)

        bar_card.append(bar)
        page.append(bar_card)

        log_frame = Gtk.Box(orientation=Gtk.Orientation.VERTICAL)
        log_frame.add_css_class("wblk-card")
        log_frame.set_vexpand(True)

        self.log_scroll = Gtk.ScrolledWindow()
        self.log_scroll.set_vexpand(True)
        self.log_textview = Gtk.TextView()
        self.log_textview.add_css_class("wblk-logview")
        self.log_textview.set_editable(False)
        self.log_textview.set_cursor_visible(False)
        self.log_textview.set_wrap_mode(Gtk.WrapMode.WORD_CHAR)
        self.log_buf = self.log_textview.get_buffer()

        self.tag_ts = self.log_buf.create_tag("ts", foreground="#6E7681")
        self.tag_src = self.log_buf.create_tag("src", foreground="#38BDF8")
        self.tag_info = self.log_buf.create_tag("info", foreground="#F0F6FC")
        self.tag_warn = self.log_buf.create_tag("warn", foreground="#F0B429")
        self.tag_error = self.log_buf.create_tag("error", foreground="#F85149")
        self.tag_success = self.log_buf.create_tag("success", foreground="#3FB950")

        self.log_scroll.set_child(self.log_textview)
        log_frame.append(self.log_scroll)
        page.append(log_frame)
        return page

    def _set_log_filter(self, src: str) -> None:
        self.log_filter_src = src
        self._rerender_logs()

    def _append_log(self, source: str, level: str, message: str) -> None:
        ts = datetime.now().strftime("%H:%M:%S")
        self.log_entries.append((ts, source, level, message))
        if self._log_matches(source, message):
            self._insert_log_line(ts, source, level, message)

    def _log_matches(self, source: str, message: str) -> bool:
        if self.log_filter_src != "All" and source != self.log_filter_src:
            return False
        q = self.log_search_entry.get_text().strip().lower()
        if q and q not in message.lower() and q not in source.lower():
            return False
        return True

    def _insert_log_line(self, ts: str, source: str, level: str, message: str) -> None:
        end = self.log_buf.get_end_iter()
        self.log_buf.insert_with_tags(end, f"{ts}  ", self.tag_ts)
        end = self.log_buf.get_end_iter()
        self.log_buf.insert_with_tags(end, f"[{source:<6}] ", self.tag_src)
        end = self.log_buf.get_end_iter()
        tag = {
            "warn": self.tag_warn,
            "error": self.tag_error,
            "success": self.tag_success,
        }.get(level, self.tag_info)
        self.log_buf.insert_with_tags(end, f"{message}\n", tag)
        if self.log_autoscroll_chk.get_active():
            GLib.idle_add(self._scroll_logs_bottom)

    def _scroll_logs_bottom(self) -> bool:
        adj = self.log_scroll.get_vadjustment()
        adj.set_value(max(0.0, adj.get_upper() - adj.get_page_size()))
        return False

    def _rerender_logs(self) -> None:
        self.log_buf.set_text("")
        for ts, src, lvl, msg in self.log_entries:
            if self._log_matches(src, msg):
                self._insert_log_line(ts, src, lvl, msg)

    # ------------------------------------------------------------------ Actions
    def _show_toast(self, msg: str) -> None:
        self.toast_overlay.add_toast(Adw.Toast.new(msg))

    def _copy_and_toast(self, text: str, toast_msg: str) -> None:
        display = Gdk.Display.get_default()
        if display is not None:
            display.get_clipboard().set(text)
        self._show_toast(toast_msg)

    def action_copy_client_cmd(self) -> None:
        port = self.host_port_entry.get_text().strip() or "9876"
        cmd = f"wblk-mount --server {self.lan_ip}:{port} --server-pubkey '{self.server_pubkey_b64}'"
        self._copy_and_toast(cmd, "Copied client mount command")

    def action_copy_logs(self) -> None:
        txt = "".join(f"[{ts}] [{src}] {msg}\n" for ts, src, _l, msg in self.log_entries)
        self._copy_and_toast(txt, "Copied activity log")

    def action_clear_logs(self) -> None:
        self.log_entries.clear()
        self.log_buf.set_text("")

    def action_rescan_drives(self) -> None:
        def worker() -> None:
            try:
                drives = run_helper_json(["scan-drives"])
                GLib.idle_add(self._on_drives_rescanned, drives)
            except Exception as exc:
                GLib.idle_add(self._append_log, "System", "error", f"Drive scan failed: {exc}")

        threading.Thread(target=worker, daemon=True).start()

    def _on_drives_rescanned(self, drives: list[dict[str, Any]]) -> bool:
        self.local_drives = drives
        for d in drives:
            if d["path"] not in self.selected_drives:
                self.selected_drives[d["path"]] = bool(d.get("default_selected", False))
        self._refresh_local_drive_cards()
        self._append_log("System", "info", f"Rescanned {len(drives)} local block devices")
        return False

    def _update_net_status_ui(self) -> None:
        tuned = bool(self.net_buffers.get("tuned", False))
        rmem_mb = int(self.net_buffers.get("rmem_max", 0)) // (1024 * 1024)
        if tuned:
            set_pill(self.net_buf_pill, "16 MB OK", "success")
            self.net_tune_btn.set_visible(False)
        else:
            set_pill(self.net_buf_pill, f"{rmem_mb} MB", "warning")
            self.net_tune_btn.set_visible(True)

    def action_check_net_buffers(self) -> None:
        def worker() -> None:
            try:
                st = run_helper_json(["net-check"])
                GLib.idle_add(self._on_net_checked, st)
            except Exception as exc:
                GLib.idle_add(self._append_log, "System", "error", str(exc))

        threading.Thread(target=worker, daemon=True).start()

    def _on_net_checked(self, st: dict[str, Any]) -> bool:
        self.net_buffers = st
        self._update_net_status_ui()
        self._append_log(
            "System",
            "info",
            f"UDP sysctl: rmem_max={st['rmem_max']} wmem_max={st['wmem_max']} backlog={st['netdev_max_backlog']}",
        )
        return False

    def action_tune_net_buffers(self) -> None:
        if not self.setup_net_script:
            self._append_log("System", "error", "setup_net.sh not found")
            return
        script = self.setup_net_script

        def worker() -> None:
            GLib.idle_add(self._append_log, "System", "info", f"Running pkexec {script} --persist...")
            proc = subprocess.run(["pkexec", script, "--persist"], capture_output=True, text=True, check=False)
            for line in (proc.stdout + "\n" + proc.stderr).splitlines():
                if line.strip():
                    GLib.idle_add(
                        self._append_log,
                        "System",
                        "success" if proc.returncode == 0 else "error",
                        line.strip(),
                    )
            try:
                st = run_helper_json(["net-check"])
                GLib.idle_add(self._on_net_checked, st)
            except Exception:
                pass

        threading.Thread(target=worker, daemon=True).start()

    def action_toggle_server(self) -> None:
        if self.server_proc is not None:
            self._stop_server()
        else:
            self._start_server()

    def _start_server(self) -> None:
        if not self.server_bin:
            self._show_toast("wblk-server binary not found")
            return
        port = self.host_port_entry.get_text().strip() or "9876"
        ro = self.host_ro_switch.get_active()

        needs_root = False
        if self.host_mode == "share":
            if not self.launch_file_share_script:
                self._show_toast("launch_file_share.sh script not found")
                return
            selected_share_drives = [
                d
                for d in self.local_drives
                if self.selected_drives.get(d["path"], False) and d.get("share_safe", False)
            ]
            if not selected_share_drives:
                self._show_toast("Select at least one shareable drive")
                return
            devs = [d["path"] for d in selected_share_drives]
            args = [
                self.launch_file_share_script,
                "--server-bin",
                self.server_bin,
                "--bind",
                f"0.0.0.0:{port}",
                "--identity-key",
                self.identity_key_path,
                "--uid",
                str(os.getuid()),
                "--gid",
                str(os.getgid()),
                "--metrics-interval-ms",
                "1000",
                "--max-mbps",
                "240",
            ]
            if ro:
                args.append("--read-only")
            for p in devs:
                args.extend(["--device", p])
            req_mode = os.R_OK if ro else (os.R_OK | os.W_OK)
            all_mounted_accessible = all(
                bool(d.get("mountpoint"))
                and os.path.isdir(d["mountpoint"])
                and os.access(d["mountpoint"], req_mode)
                for d in selected_share_drives
            )
            needs_root = (os.geteuid() != 0) and (not all_mounted_accessible)
        else:
            args = [
                self.server_bin,
                "--bind",
                f"0.0.0.0:{port}",
                "--identity-key",
                self.identity_key_path,
                "--metrics-interval-ms",
                "1000",
                "--max-mbps",
                "240",
            ]
            if ro:
                args.append("--read-only")

            if self.host_mode == "devices":
                devs = [
                    d["path"]
                    for d in self.local_drives
                    if self.selected_drives.get(d["path"], False) and not d.get("protected_reason")
                ]
                if not devs:
                    self._show_toast("Select at least one safe unmounted drive")
                    return
                for p in devs:
                    args.extend(["--device", p])
                needs_root = os.geteuid() != 0
            else:
                img_path = self.test_img_entry.get_text().strip()
                sz = self.test_img_size_entry.get_text().strip() or "1024"
                args.extend(["--test-image", img_path, "--test-image-size-mb", sz])

        cmd = ["pkexec", *args] if needs_root else args
        self._append_log("Server", "info", f"Launching {' '.join(cmd)}")
        try:
            self.server_proc = subprocess.Popen(
                cmd,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
                bufsize=1,
            )
            self.server_used_pkexec = needs_root
        except Exception as exc:
            self._append_log("Server", "error", f"Failed to launch server: {exc}")
            self._show_toast(f"Launch failed: {exc}")
            return

        self.prefs["initialized"] = "true"
        self.prefs["last_role"] = "host"
        self.prefs["host_port"] = port
        self.prefs["host_mode"] = self.host_mode
        save_prefs(self.prefs)
        self._set_hosting_ui(True, port)

        proc = self.server_proc

        def reader() -> None:
            assert proc.stdout is not None
            for line in proc.stdout:
                txt = line.rstrip("\n")
                m = METRICS_RE.match(txt)
                if m:
                    GLib.idle_add(
                        self._on_metrics_parsed,
                        float(m.group(1)),
                        float(m.group(2)),
                        int(m.group(3)),
                        float(m.group(4)),
                        int(m.group(5)),
                        int(m.group(6)),
                        int(m.group(7)),
                        int(m.group(8)),
                        m.group(9),
                    )
                    continue
                sm = SESSION_RE.match(txt)
                if sm:
                    GLib.idle_add(self._on_session_connected, sm.group(1), sm.group(2), sm.group(3), sm.group(4))
                    GLib.idle_add(self._append_log, "Server", "success", txt)
                    continue
                lvl = "warn" if "[Hint]" in txt else "info"
                GLib.idle_add(self._append_log, "Server", lvl, txt)
            rc = proc.wait()
            GLib.idle_add(self._on_server_exited, rc)

        threading.Thread(target=reader, daemon=True).start()

    def _stop_server(self) -> None:
        proc = self.server_proc
        if proc is None:
            return
        pid = proc.pid
        used_pkexec = self.server_used_pkexec

        def stopper() -> None:
            try:
                os.kill(pid, signal.SIGTERM)
            except PermissionError:
                if used_pkexec:
                    subprocess.run(["pkexec", "kill", "-TERM", str(pid)], check=False)
            except ProcessLookupError:
                pass

        threading.Thread(target=stopper, daemon=True).start()

    def _set_hosting_ui(self, running: bool, port: str = "9876") -> None:
        if running:
            self.host_banner_card.remove_css_class("wblk-card")
            self.host_banner_card.add_css_class("wblk-card-accent")
            pill_label = "HOSTING • FILE-SHARE" if self.host_mode == "share" else "HOSTING • AES-256-GCM"
            set_pill(self.host_status_pill, pill_label, "success")
            set_pill(self.header_pill, f"HOSTING :{port}", "success")
            set_pill(self.sidebar_pill, "HOSTING ACTIVE", "success")
            self.sidebar_endpoint.set_label(f"{self.lan_ip}:{port}")
            self.host_toggle_btn.set_label("Stop Server")
            self.host_toggle_btn.remove_css_class("wblk-btn-primary")
            self.host_toggle_btn.add_css_class("wblk-btn-danger")
            self.host_live_card.set_visible(True)
            set_pill(self.tele_sess_pill, "Server Active", "success")
        else:
            self.host_banner_card.remove_css_class("wblk-card-accent")
            self.host_banner_card.add_css_class("wblk-card")
            set_pill(self.host_status_pill, "STOPPED • AES-256-GCM", "muted")
            set_pill(self.header_pill, "STANDBY", "muted")
            set_pill(self.sidebar_pill, "STANDBY", "muted")
            self.sidebar_endpoint.set_label(f"LAN {self.lan_ip}")
            self.host_toggle_btn.set_label("Start Server")
            self.host_toggle_btn.remove_css_class("wblk-btn-danger")
            self.host_toggle_btn.add_css_class("wblk-btn-primary")
            self.host_live_card.set_visible(False)
            set_pill(self.tele_sess_pill, "Server Stopped", "muted")

        for w in (
            self.host_port_entry,
            self.mode_btn_share,
            self.mode_btn_devs,
            self.mode_btn_img,
            self.host_ro_switch,
            self.test_img_entry,
            self.test_img_size_entry,
        ):
            w.set_sensitive(not running)
        self._refresh_local_drive_cards()

    def _on_metrics_parsed(
        self,
        read_mb: float,
        write_mb: float,
        nacks: int,
        nack_pct: float,
        ring_miss: int,
        auth_fail: int,
        replays: int,
        sessions: int,
        fp: str,
    ) -> bool:
        self.hl_read_val.set_label(f"{read_mb:.2f} MB/s")
        self.hl_write_val.set_label(f"{write_mb:.2f} MB/s")
        self.hl_nack_val.set_label(f"{nacks} ({nack_pct:.2f}%)")
        self.hl_sess_val.set_label(str(sessions))

        self.bm_read_val.set_label(f"{read_mb:.2f} MB/s")
        self.bm_read_bar.set_fraction(min(1.0, max(0.0, read_mb / 125.0)))
        self.bm_write_val.set_label(f"{write_mb:.2f} MB/s")
        self.bm_write_bar.set_fraction(min(1.0, max(0.0, write_mb / 125.0)))
        self.bm_nack_val.set_label(f"{nacks} ({nack_pct:.2f}%)")
        self.bm_nack_sub.set_label(f"Ring Miss: {ring_miss}")
        self.bm_sec_val.set_label(f"{auth_fail} / {replays}")
        self.bm_sec_sub.set_label(f"KeyFP: {fp}")
        set_pill(self.tele_sess_pill, f"{sessions} active session(s)", "success" if sessions > 0 else "accent")
        return False

    def _on_session_connected(self, peer: str, did: str, label: str, fp: str) -> bool:
        self.hl_sess_sub.set_label(f"{peer} • #{did} ({label})")
        self.hl_sess_sub.set_visible(True)
        self.bm_sec_sub.set_label(f"KeyFP: {fp}")
        return False

    def _on_server_exited(self, rc: int) -> bool:
        self.server_proc = None
        self.server_used_pkexec = False
        self._set_hosting_ui(False)
        self._append_log("Server", "info" if rc == 0 else "warn", f"wblk-server exited (code {rc})")
        self.action_rescan_drives()
        return False

    # ------------------------------------------------------------------ Client Actions
    def action_scan_remote_drives(
        self,
        from_wizard: bool = False,
        endpoint_override: str | None = None,
        explicit_pubkey: str | None = None,
        tofu_override: bool | None = None,
        on_done: Any = None,
    ) -> None:
        ep = (endpoint_override or self.remote_ep_entry.get_text()).strip()
        if not ep:
            return
        use_tofu = self.remote_tofu_switch.get_active() if tofu_override is None else tofu_override
        args = ["probe", ep]
        if explicit_pubkey:
            args.extend(["--pubkey", explicit_pubkey])
        elif use_tofu:
            args.append("--tofu")

        if not from_wizard:
            self.remote_scan_btn.set_sensitive(False)
            set_pill(self.remote_status_pill, "Handshaking...", "accent")

        def worker() -> None:
            try:
                res = run_helper_json(args)
                known = run_helper_json(["known-list"])
                GLib.idle_add(self._on_remote_probe_ok, res, known, on_done)
            except Exception as exc:
                GLib.idle_add(self._on_remote_probe_err, str(exc), on_done)

        threading.Thread(target=worker, daemon=True).start()

    def _on_remote_probe_ok(self, res: dict[str, Any], known: list[dict[str, str]], on_done: Any) -> bool:
        self.remote_scan_btn.set_sensitive(True)
        self.remote_probe = res
        self.known_servers = known
        self._refresh_known_servers_list()

        ep = res["endpoint"]
        self.remote_ep_entry.set_text(ep)
        self.bench_ep_entry.set_text(ep)
        self.prefs["initialized"] = "true"
        self.prefs["remote_endpoint"] = ep
        save_prefs(self.prefs)

        set_pill(self.remote_status_pill, f"AES-256-GCM • Ed25519 ({res['rtt_ms']:.1f} ms)", "success")
        if self.server_proc is None:
            set_pill(self.header_pill, f"LINKED {ep}", "accent")
            set_pill(self.sidebar_pill, "CLIENT LINKED", "accent")
            self.sidebar_endpoint.set_label(ep)

        drives = res.get("drives", [])
        self.remote_catalog_hdr.set_visible(True)
        self.remote_catalog_lbl.set_label(f"Remote Catalog ({len(drives)} drives • KeyFP {res['session_fingerprint']})")
        self.remote_empty_card.set_visible(False)

        clear_container(self.remote_drives_flow)
        items = []
        for idx, d in enumerate(drives):
            items.append(f"#{d['drive_id']} {d['label']}")
            card = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=6)
            card.add_css_class("wblk-card")
            card.set_valign(Gtk.Align.START)

            r1 = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
            lbl = Gtk.Label(label=d["label"], xalign=0.0)
            lbl.add_css_class("wblk-subhead")
            did = Gtk.Label(label=f"ID #{d['drive_id']}")
            did.add_css_class("mono")
            did.add_css_class("accent")
            did.set_hexpand(True)
            did.set_xalign(0.0)
            ro_pill = make_pill("RO" if d["read_only"] else "RW", "warning" if d["read_only"] else "success")
            r1.append(lbl)
            r1.append(did)
            r1.append(ro_pill)
            card.append(r1)

            r2 = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=6)
            sz = Gtk.Label(label=format_bytes(int(d["total_bytes"])))
            sz.add_css_class("mono")
            sz.add_css_class("wblk-body")
            blk = Gtk.Label(label=f"• {d['block_size']} B")
            blk.add_css_class("mono")
            blk.add_css_class("wblk-secondary")
            r2.append(sz)
            r2.append(blk)
            if d.get("o_direct"):
                od = Gtk.Label(label="• O_DIRECT")
                od.add_css_class("mono")
                od.add_css_class("accent")
                r2.append(od)
            card.append(r2)

            b_bench = Gtk.Button(label="Benchmark")
            b_bench.add_css_class("wblk-btn-primary")
            b_bench.set_halign(Gtk.Align.START)
            b_bench.connect("clicked", lambda *_a, pos=idx: self._jump_to_bench(pos))
            card.append(b_bench)

            self.remote_drives_flow.append(card)
            fb_child = card.get_parent()
            if fb_child:
                fb_child.set_focusable(False)
                fb_child.set_valign(Gtk.Align.START)

        self.bench_drive_model = Gtk.StringList.new(items or ["Drive #0"])
        self.bench_drive_dd.set_model(self.bench_drive_model)
        self._append_log("Client", "success", f"Handshake OK with {ep} in {res['rtt_ms']:.1f} ms ({len(drives)} drives)")
        if on_done:
            on_done(True, res)
        return False

    def _on_remote_probe_err(self, err: str, on_done: Any) -> bool:
        self.remote_scan_btn.set_sensitive(True)
        set_pill(self.remote_status_pill, "Error", "danger")
        self._append_log("Client", "error", err)
        self._show_toast(err)
        if on_done:
            on_done(False, err)
        return False

    def _copy_remote_key(self) -> None:
        if self.remote_probe:
            self._copy_and_toast(self.remote_probe["server_pubkey_b64"], "Copied remote Ed25519 key")

    def _jump_to_bench(self, pos: int) -> None:
        self.bench_drive_dd.set_selected(pos)
        self._select_tab("benchmark")

    def action_run_benchmark(self) -> None:
        ep = self.bench_ep_entry.get_text().strip()
        if not ep:
            return
        sel = self.bench_drive_dd.get_selected()
        drive_id = 0
        if self.remote_probe and sel < len(self.remote_probe.get("drives", [])):
            drive_id = int(self.remote_probe["drives"][sel]["drive_id"])

        ra = "1" if self.bench_ra_sw.get_active() else "0"
        self.bench_run_btn.set_sensitive(False)
        self.bench_status_lbl.set_label(f"Running WBLK benchmark on {ep}...")

        def worker() -> None:
            helper = find_helper_bin()
            if not helper:
                GLib.idle_add(self._on_bench_err, "wblk-gui-helper not found")
                return
            proc = subprocess.Popen(
                [helper, "bench", ep, str(drive_id), str(self.bench_window_blocks), str(self.bench_transfer_mib), ra],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
            assert proc.stderr is not None
            for line in proc.stderr:
                msg = line.strip()
                if msg:
                    GLib.idle_add(self._append_log, "Client", "info", msg)
            out = proc.stdout.read() if proc.stdout else ""
            rc = proc.wait()
            if rc != 0:
                GLib.idle_add(self._on_bench_err, out.strip() or f"Benchmark exited {rc}")
                return
            try:
                rep = json.loads(out)
                GLib.idle_add(self._on_bench_ok, rep)
            except Exception as exc:
                GLib.idle_add(self._on_bench_err, f"Invalid benchmark JSON: {exc}")

        threading.Thread(target=worker, daemon=True).start()

    def _on_bench_ok(self, rep: dict[str, Any]) -> bool:
        self.bench_run_btn.set_sensitive(True)
        self.bench_status_lbl.set_label(f"Completed {len(rep['phases'])} phases on '{rep['drive_label']}'")
        clear_container(self.bench_results_box)
        for ph in rep["phases"]:
            card = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=6)
            card.add_css_class("wblk-card")
            card.set_valign(Gtk.Align.START)

            r1 = Adw.WrapBox(child_spacing=10, line_spacing=4)
            t = Gtk.Label(label=ph["name"], xalign=0.0)
            t.add_css_class("wblk-subhead")
            t.set_hexpand(True)
            sp = Gtk.Label(label=f"{ph['mb_per_sec']:.2f} MB/s  •  {ph['ops_per_sec']:.0f} ops/s")
            sp.add_css_class("mono")
            sp.add_css_class("wblk-subhead")
            sp.add_css_class("accent")
            r1.append(t)
            r1.append(sp)
            card.append(r1)

            pb = Gtk.ProgressBar()
            pb.add_css_class("wblk-bar")
            pb.set_fraction(min(1.0, max(0.02, ph["mb_per_sec"] / 125.0)))
            card.append(pb)

            stats = make_wrapping_lbl(
                (
                    f"avg {ph['avg_ms']:.2f} ms  |  p50 {ph['p50_ms']:.2f} ms  |  "
                    f"p95 {ph['p95_ms']:.2f} ms  |  p99 {ph['p99_ms']:.2f} ms  |  "
                    f"nacks {ph['nacks']}  |  retx {ph['retransmits']}  |  "
                    f"loss {ph['loss_pct']:.3f}%  |  blocks {ph['blocks_completed']}"
                ),
                "wblk-secondary",
            )
            stats.add_css_class("mono")
            card.append(stats)
            self.bench_results_box.append(card)
        return False

    def _on_bench_err(self, err: str) -> bool:
        self.bench_run_btn.set_sensitive(True)
        self.bench_status_lbl.set_label(f"Error: {err}")
        self._append_log("Client", "error", err)
        self._show_toast(err)
        return False

    # ------------------------------------------------------------------ Security Actions
    def action_reload_known_servers(self) -> None:
        try:
            self.known_servers = run_helper_json(["known-list"])
            self._refresh_known_servers_list()
            self._show_toast("Reloaded known_servers")
        except Exception as exc:
            self._show_toast(str(exc))

    def action_pin_server(self) -> None:
        ep = self.pin_ep_entry.get_text().strip()
        pk = self.pin_pk_entry.get_text().strip()
        if not ep or not pk:
            self._show_toast("Enter both endpoint and Base64 public key")
            return
        try:
            self.known_servers = run_helper_json(["known-pin", ep, pk])
            self._refresh_known_servers_list()
            self.pin_ep_entry.set_text("")
            self.pin_pk_entry.set_text("")
            self._show_toast(f"Pinned key for {ep}")
        except Exception as exc:
            self._show_toast(str(exc))

    def action_remove_known_server(self, ep: str) -> None:
        try:
            self.known_servers = run_helper_json(["known-remove", ep])
            self._refresh_known_servers_list()
            self._show_toast(f"Removed {ep}")
        except Exception as exc:
            self._show_toast(str(exc))

    # ------------------------------------------------------------------ Setup Wizard Modal
    def open_setup_wizard(self) -> bool:
        win = Adw.Window(transient_for=self, modal=True, title="Setup & Initialization")
        win.set_default_size(620, 470)
        win.set_size_request(460, 400)

        tv = Adw.ToolbarView()
        win.set_content(tv)
        hb = Adw.HeaderBar()
        hb.set_title_widget(Gtk.Label(label="Setup Wizard"))
        tv.add_top_bar(hb)

        stack = Gtk.Stack()
        stack.set_transition_type(Gtk.StackTransitionType.SLIDE_LEFT_RIGHT)
        tv.set_content(stack)

        role_choice = {"role": self.prefs.get("last_role", "host")}

        # Step 1: Role Selection
        s1 = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=12)
        for m in ("start", "end", "top", "bottom"):
            getattr(s1, f"set_margin_{m}")(16)
        t1 = Gtk.Label(label="Choose Machine Role", xalign=0.0)
        t1.add_css_class("wblk-title")
        sub1 = make_wrapping_lbl(
            "Select how this machine participates on your encrypted LAN / 5 GHz Wi-Fi bridge.",
            "wblk-subtitle",
        )
        s1.append(t1)
        s1.append(sub1)

        cards_flow = Gtk.FlowBox()
        cards_flow.set_selection_mode(Gtk.SelectionMode.NONE)
        cards_flow.set_homogeneous(True)
        cards_flow.set_min_children_per_line(1)
        cards_flow.set_max_children_per_line(2)
        cards_flow.set_column_spacing(10)
        cards_flow.set_row_spacing(10)
        cards_flow.set_valign(Gtk.Align.START)

        c_host = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=8)
        c_host.add_css_class("wblk-card-accent" if role_choice["role"] == "host" else "wblk-card")
        c_host.add_css_class("wblk-card-clickable")
        c_host.append(make_pill("RECOMMENDED", "accent"))
        ht = Gtk.Label(label="Host This Machine (Server)", xalign=0.0)
        ht.add_css_class("wblk-subhead")
        hb_txt = make_wrapping_lbl(
            "Expose local unmounted drives, an attached USB-C SSD, or a sparse test image over AES-256-GCM UDP.",
            "wblk-secondary",
        )
        c_host.append(ht)
        c_host.append(hb_txt)

        c_cli = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=8)
        c_cli.add_css_class("wblk-card-accent" if role_choice["role"] == "client" else "wblk-card")
        c_cli.add_css_class("wblk-card-clickable")
        c_cli.append(make_pill("CLIENT MODE", "accent"))
        ct = Gtk.Label(label="Connect as Client", xalign=0.0)
        ct.add_css_class("wblk-subhead")
        cb_txt = make_wrapping_lbl(
            "Connect to another WBLK v1 host (such as your MacBook running wblk-server-mac) with Ed25519 key pinning.",
            "wblk-secondary",
        )
        c_cli.append(ct)
        c_cli.append(cb_txt)

        def pick_role(r: str) -> None:
            role_choice["role"] = r
            c_host.remove_css_class("wblk-card" if r == "host" else "wblk-card-accent")
            c_host.add_css_class("wblk-card-accent" if r == "host" else "wblk-card")
            c_cli.remove_css_class("wblk-card" if r == "client" else "wblk-card-accent")
            c_cli.add_css_class("wblk-card-accent" if r == "client" else "wblk-card")

        g1 = Gtk.GestureClick()
        g1.connect("pressed", lambda *_: pick_role("host"))
        c_host.add_controller(g1)

        g2 = Gtk.GestureClick()
        g2.connect("pressed", lambda *_: pick_role("client"))
        c_cli.add_controller(g2)

        cards_flow.append(c_host)
        cards_flow.append(c_cli)
        for c in (c_host, c_cli):
            fc_p = c.get_parent()
            if fc_p:
                fc_p.set_focusable(False)
                fc_p.set_valign(Gtk.Align.START)
        s1.append(cards_flow)

        s1_sp = Gtk.Box()
        s1_sp.set_vexpand(True)
        s1.append(s1_sp)

        f1 = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=10)
        f1_sp = Gtk.Box()
        f1_sp.set_hexpand(True)
        b_next = Gtk.Button(label="Next  →")
        b_next.add_css_class("wblk-btn-primary")
        b_next.connect("clicked", lambda *_: stack.set_visible_child_name("host_step" if role_choice["role"] == "host" else "client_step"))
        f1.append(f1_sp)
        f1.append(b_next)
        s1.append(f1)
        stack.add_named(s1, "role_step")

        # Step 2A: Host Config
        s_host = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=10)
        for m in ("start", "end", "top", "bottom"):
            getattr(s_host, f"set_margin_{m}")(16)
        ht2 = Gtk.Label(label="Configure Host Server", xalign=0.0)
        ht2.add_css_class("wblk-title")
        s_host.append(ht2)

        wiz_host_mode = {"mode": "devices" if self.host_mode == "devices" else "share"}

        h_box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=8)
        h_box.add_css_class("wblk-elevated")
        h_mode_row = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL)
        h_mode_row.add_css_class("linked")
        wiz_btn_share = Gtk.ToggleButton(label="File Share (Auto-Mount RW)")
        wiz_btn_share.add_css_class("wblk-seg-btn")
        wiz_btn_raw = Gtk.ToggleButton(label="Raw Block")
        wiz_btn_raw.add_css_class("wblk-seg-btn")
        wiz_btn_raw.set_group(wiz_btn_share)
        wiz_btn_share.set_active(wiz_host_mode["mode"] == "share")
        wiz_btn_raw.set_active(wiz_host_mode["mode"] == "devices")
        h_mode_row.append(wiz_btn_share)
        h_mode_row.append(wiz_btn_raw)
        h_box.append(h_mode_row)

        h_r1 = Adw.WrapBox(child_spacing=10, line_spacing=6)
        wiz_port = Gtk.Entry()
        wiz_port.add_css_class("wblk-entry")
        wiz_port.add_css_class("mono")
        wiz_port.set_text(self.host_port_entry.get_text())
        wiz_port.set_width_chars(6)
        wiz_ro = Gtk.Switch()
        wiz_ro.set_active(wiz_host_mode["mode"] != "share")
        wiz_ro.set_valign(Gtk.Align.CENTER)
        h_r1.append(Gtk.Label(label="UDP Port:"))
        h_r1.append(wiz_port)
        h_r1.append(wiz_ro)
        h_r1.append(Gtk.Label(label="Read-Only"))
        h_box.append(h_r1)
        h_ep = Gtk.Label(label=f"LAN: {self.lan_ip}:{wiz_port.get_text()}  |  Pin: {self.server_pubkey_b64}", xalign=0.0)
        h_ep.add_css_class("mono")
        h_ep.add_css_class("wblk-secondary")
        h_ep.set_ellipsize(Pango.EllipsizeMode.END)
        h_box.append(h_ep)
        s_host.append(h_box)

        drv_sc = Gtk.ScrolledWindow()
        drv_sc.set_vexpand(True)
        drv_list = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=4)
        drv_sc.set_child(drv_list)

        def fill_wiz_drives() -> None:
            clear_container(drv_list)
            cur_mode = wiz_host_mode["mode"]
            for d in self.local_drives:
                if self._drive_allowed_for_mode(d, cur_mode) and (
                    d["size_bytes"] >= 1024 ** 3 or self.selected_drives.get(d["path"], False)
                ):
                    fs = f" [{d['fstype']}]" if d.get("fstype") else ""
                    chk = Gtk.CheckButton(
                        label=f"{d['label']}{fs} ({format_bytes(int(d['size_bytes']))}) — {d['path']}"
                    )
                    chk.set_active(self.selected_drives.get(d["path"], False))
                    chk.connect("toggled", lambda b, p=d["path"]: self.selected_drives.__setitem__(p, b.get_active()))
                    drv_list.append(chk)

        def on_wiz_mode_toggled(mode_val: str, btn: Gtk.ToggleButton) -> None:
            if btn.get_active():
                wiz_host_mode["mode"] = mode_val
                wiz_ro.set_active(mode_val != "share")
                fill_wiz_drives()

        wiz_btn_share.connect("toggled", lambda b: on_wiz_mode_toggled("share", b))
        wiz_btn_raw.connect("toggled", lambda b: on_wiz_mode_toggled("devices", b))
        fill_wiz_drives()
        s_host.append(drv_sc)

        fh = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=10)
        b_back_h = Gtk.Button(label="←  Back")
        b_back_h.add_css_class("wblk-btn-secondary")
        b_back_h.connect("clicked", lambda *_: stack.set_visible_child_name("role_step"))
        fh_sp = Gtk.Box()
        fh_sp.set_hexpand(True)
        b_start_now = Gtk.Button(label="Start Hosting Now")
        b_start_now.add_css_class("wblk-btn-primary")

        def finish_host(*_a: Any) -> None:
            self.host_port_entry.set_text(wiz_port.get_text().strip() or "9876")
            if wiz_host_mode["mode"] == "share":
                self.mode_btn_share.set_active(True)
            else:
                self.mode_btn_devs.set_active(True)
            self._set_host_mode(wiz_host_mode["mode"])
            self.host_ro_switch.set_active(wiz_ro.get_active())
            self._refresh_local_drive_cards()
            self._select_tab("host")
            win.close()
            if self.server_proc is None:
                self._start_server()

        b_start_now.connect("clicked", finish_host)
        fh.append(b_back_h)
        fh.append(fh_sp)
        fh.append(b_start_now)
        s_host.append(fh)
        stack.add_named(s_host, "host_step")

        # Step 2B: Client Config
        s_cli = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=10)
        for m in ("start", "end", "top", "bottom"):
            getattr(s_cli, f"set_margin_{m}")(16)
        ct2 = Gtk.Label(label="Connect to Remote WBLK Host", xalign=0.0)
        ct2.add_css_class("wblk-title")
        s_cli.append(ct2)

        c_box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=8)
        c_box.add_css_class("wblk-elevated")
        wiz_ep = Gtk.Entry()
        wiz_ep.add_css_class("wblk-entry")
        wiz_ep.add_css_class("mono")
        wiz_ep.set_text(self.remote_ep_entry.get_text())

        t_seg = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL)
        t_seg.add_css_class("linked")
        b_tofu = Gtk.ToggleButton(label="Trust on First Use (TOFU)")
        b_tofu.add_css_class("wblk-seg-btn")
        b_tofu.set_active(True)
        b_pin = Gtk.ToggleButton(label="Paste Ed25519 Key")
        b_pin.add_css_class("wblk-seg-btn")
        b_pin.set_group(b_tofu)
        t_seg.append(b_tofu)
        t_seg.append(b_pin)

        wiz_pk = Gtk.Entry()
        wiz_pk.add_css_class("wblk-entry")
        wiz_pk.add_css_class("mono")
        wiz_pk.set_placeholder_text("Base64 Ed25519 Pin PubKey")
        wiz_pk.set_visible(False)
        b_pin.connect("toggled", lambda btn: wiz_pk.set_visible(btn.get_active()))

        c_box.append(Gtk.Label(label="Remote Host (IP:Port):", xalign=0.0))
        c_box.append(wiz_ep)
        c_box.append(t_seg)
        c_box.append(wiz_pk)
        s_cli.append(c_box)

        wiz_res = Gtk.Label(label="", xalign=0.0, wrap=True)
        wiz_res.add_css_class("mono")
        wiz_res.set_vexpand(True)
        s_cli.append(wiz_res)

        fc = Adw.WrapBox(child_spacing=8, line_spacing=6)
        b_back_c = Gtk.Button(label="←  Back")
        b_back_c.add_css_class("wblk-btn-secondary")
        b_back_c.connect("clicked", lambda *_: stack.set_visible_child_name("role_step"))
        b_test = Gtk.Button(label="Test & Pin Key")
        b_test.add_css_class("wblk-btn-primary")
        b_cont = Gtk.Button(label="Continue to Drives")
        b_cont.add_css_class("wblk-btn-secondary")

        def on_wiz_probe(ok: bool, data: Any) -> None:
            b_test.set_sensitive(True)
            if ok:
                wiz_res.remove_css_class("danger")
                wiz_res.add_css_class("success")
                wiz_res.set_label(
                    f"Handshake OK in {data['rtt_ms']:.1f} ms • {len(data['drives'])} drive(s) • KeyFP {data['session_fingerprint']}"
                )
            else:
                wiz_res.remove_css_class("success")
                wiz_res.add_css_class("danger")
                wiz_res.set_label(str(data))

        def do_test(*_a: Any) -> None:
            b_test.set_sensitive(False)
            wiz_res.set_label("Handshaking...")
            ep = wiz_ep.get_text().strip()
            pk = wiz_pk.get_text().strip() if b_pin.get_active() else None
            self.action_scan_remote_drives(
                from_wizard=True,
                endpoint_override=ep,
                explicit_pubkey=pk,
                tofu_override=b_tofu.get_active(),
                on_done=on_wiz_probe,
            )

        def finish_cli(*_a: Any) -> None:
            self.remote_ep_entry.set_text(wiz_ep.get_text().strip())
            self.prefs["initialized"] = "true"
            self.prefs["last_role"] = "client"
            save_prefs(self.prefs)
            self._select_tab("drives")
            win.close()

        b_test.connect("clicked", do_test)
        b_cont.connect("clicked", finish_cli)
        fc.append(b_back_c)
        fc.append(b_test)
        fc.append(b_cont)
        s_cli.append(fc)
        stack.add_named(s_cli, "client_step")

        win.present()
        return False

    # ------------------------------------------------------------------ Lifecycle
    def on_close_request(self, _win: Gtk.Window) -> bool:
        if self.server_proc is not None:
            self._stop_server()
            time.sleep(0.1)
        return False


class WblkApplication(Adw.Application):
    def __init__(self, auto_start: bool = False) -> None:
        super().__init__(application_id=APP_ID, flags=Gio.ApplicationFlags.FLAGS_NONE)
        self.auto_start = auto_start

    def do_activate(self) -> None:
        Adw.StyleManager.get_default().set_color_scheme(Adw.ColorScheme.FORCE_DARK)

        css_path = find_css_path()
        if css_path:
            provider = Gtk.CssProvider()
            provider.load_from_path(str(css_path))
            display = Gdk.Display.get_default()
            if display is not None:
                Gtk.StyleContext.add_provider_for_display(
                    display, provider, Gtk.STYLE_PROVIDER_PRIORITY_APPLICATION
                )

        win = self.get_active_window()
        if win is None:
            info = run_helper_json(["info"])
            win = WblkWindow(self, info)
        win.present()
        if self.auto_start:
            self.auto_start = False

            def _trigger_auto_start() -> bool:
                if win.server_proc is None:
                    win._start_server()
                return False

            GLib.idle_add(_trigger_auto_start)


def run_self_check() -> int:
    helper = find_helper_bin()
    css = find_css_path()
    icon = find_icon_path()
    info = run_helper_json(["info"])
    drives = info.get("drives", [])
    safe_drives = [d for d in drives if d.get("protected_reason") is None]
    share_drives = [d for d in drives if d.get("share_safe")]
    bufs = info.get("net_buffers", {})

    print("=== Wireless Block Bridge GTK4 Self-Check ===")
    print(f"GTK / Adw     : {Gtk.get_major_version()}.{Gtk.get_minor_version()}.{Gtk.get_micro_version()} / {Adw.get_major_version()}.{Adw.get_minor_version()}.{Adw.get_micro_version()}")
    print(f"Helper Binary : {helper}")
    print(f"CSS Theme     : {css}")
    print(f"App Icon      : {icon}")
    print(f"LAN IPv4      : {info.get('lan_ip')}")
    print(f"wblk-server   : {info.get('wblk_server_bin')}")
    print(f"setup_net.sh  : {info.get('setup_net_script')}")
    print(f"File Share    : {info.get('launch_file_share_script')}")
    print(f"UDP Buffers   : rmem_max={bufs.get('rmem_max')} wmem_max={bufs.get('wmem_max')} tuned={bufs.get('tuned')}")
    print(f"Pin PubKey    : {info.get('pubkey_b64')}")
    print(f"Local Drives  : {len(drives)} total ({len(safe_drives)} raw-safe, {len(share_drives)} shareable)")
    for d in share_drives:
        fs = d.get("fstype") or "-"
        mp = f" @ {d['mountpoint']}" if d.get("mountpoint") else ""
        print(f"  [SHARE] {d['path']} ({d['label']}, {fs}{mp})")
    return 0


def main() -> int:
    if "--self-check" in sys.argv[1:]:
        return run_self_check()
    auto_start = "--auto-start" in sys.argv[1:]
    gtk_argv = [sys.argv[0], *[a for a in sys.argv[1:] if a != "--auto-start"]]
    app = WblkApplication(auto_start=auto_start)
    return app.run(gtk_argv)


if __name__ == "__main__":
    raise SystemExit(main())
