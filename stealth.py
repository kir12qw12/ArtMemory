"""Stealth helpers for ArtMemory.

Important honesty note: a normal user-mode process **cannot** remove itself
from the Task Manager / process list without a kernel driver or a rootkit.
What this module can do (and what ArtMoney PRO-style tools actually do):

* ``ThreadHideFromDebugger`` — the thread disappears from the debugger's
  event stream, so attaching a debugger to ArtMemory becomes harder;
* disguise the window title (and optionally the window class is unchanged);
* hide the window from Alt+Tab / the taskbar (``WS_EX_TOOLWINDOW``);
* hide the console window of a console build.

All calls are best effort and never raise: stealth must not crash the app.
"""

from __future__ import annotations

import ctypes
import os
from ctypes import wintypes
from typing import Dict, Optional

if os.name != "nt":  # pragma: no cover - Windows-only application
    raise RuntimeError("stealth supports Windows only")

ntdll = ctypes.WinDLL("ntdll", use_last_error=True)
kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
user32 = ctypes.WinDLL("user32", use_last_error=True)

THREAD_HIDE_FROM_DEBUGGER = 0x11
THREAD_SET_INFORMATION = 0x0020
THREAD_QUERY_INFORMATION = 0x0040
TH32CS_SNAPTHREAD = 0x00000004
INVALID_HANDLE_VALUE = ctypes.c_void_p(-1).value

GWL_EXSTYLE = -20
WS_EX_TOOLWINDOW = 0x00000080
WS_EX_APPWINDOW = 0x00040000
SW_HIDE = 0

ntdll.NtSetInformationThread.argtypes = [
    wintypes.HANDLE,
    ctypes.c_int,
    ctypes.c_void_p,
    wintypes.ULONG,
]
ntdll.NtSetInformationThread.restype = ctypes.c_long

kernel32.GetCurrentThread.restype = wintypes.HANDLE
kernel32.GetConsoleWindow.restype = wintypes.HWND
kernel32.IsDebuggerPresent.restype = wintypes.BOOL
kernel32.OpenThread.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
kernel32.OpenThread.restype = wintypes.HANDLE
kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
kernel32.CloseHandle.restype = wintypes.BOOL
user32.ShowWindow.argtypes = [wintypes.HWND, ctypes.c_int]
user32.ShowWindow.restype = wintypes.BOOL
user32.GetWindowLongW.argtypes = [wintypes.HWND, ctypes.c_int]
user32.GetWindowLongW.restype = ctypes.c_long
user32.SetWindowLongW.argtypes = [wintypes.HWND, ctypes.c_int, ctypes.c_long]
user32.SetWindowLongW.restype = ctypes.c_long
user32.GetParent.argtypes = [wintypes.HWND]
user32.GetParent.restype = wintypes.HWND


class THREADENTRY32(ctypes.Structure):
    _fields_ = [
        ("dwSize", wintypes.DWORD),
        ("cntUsage", wintypes.DWORD),
        ("th32ThreadID", wintypes.DWORD),
        ("th32OwnerProcessID", wintypes.DWORD),
        ("tpBasePri", ctypes.c_long),
        ("tpDeltaPri", ctypes.c_long),
        ("dwFlags", wintypes.DWORD),
    ]


def hide_thread_from_debugger(thread_handle: Optional[int] = None) -> bool:
    """Mark a thread as hidden from debuggers (ThreadHideFromDebugger).

    The setting is permanent for the lifetime of the thread. Passing ``None``
    applies it to the calling thread, which is always allowed.
    """

    handle = int(thread_handle) if thread_handle else int(kernel32.GetCurrentThread())
    try:
        status = ntdll.NtSetInformationThread(
            wintypes.HANDLE(handle),
            THREAD_HIDE_FROM_DEBUGGER,
            None,
            0,
        )
        return int(status) == 0
    except Exception:
        return False


def hide_all_threads_from_debugger() -> int:
    """Apply ThreadHideFromDebugger to every thread of the current process."""

    pid = os.getpid()
    hidden = 0
    # The current thread first (does not need an extra handle).
    if hide_thread_from_debugger():
        hidden += 1

    snapshot = kernel32.CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0)
    if snapshot in (None, 0, INVALID_HANDLE_VALUE):
        return hidden
    entry = THREADENTRY32()
    entry.dwSize = ctypes.sizeof(THREADENTRY32)
    current = int(kernel32.GetCurrentThread())
    try:
        ok = kernel32.Thread32First(snapshot, ctypes.byref(entry))
        while ok:
            if int(entry.th32OwnerProcessID) == pid:
                thread_id = int(entry.th32ThreadID)
                if thread_id != current:
                    handle = kernel32.OpenThread(
                        THREAD_SET_INFORMATION | THREAD_QUERY_INFORMATION,
                        False,
                        thread_id,
                    )
                    if handle:
                        try:
                            if hide_thread_from_debugger(int(handle)):
                                hidden += 1
                        finally:
                            kernel32.CloseHandle(handle)
            ok = kernel32.Thread32Next(snapshot, ctypes.byref(entry))
    except Exception:
        pass
    finally:
        kernel32.CloseHandle(snapshot)
    return hidden


def is_debugger_present() -> bool:
    try:
        return bool(kernel32.IsDebuggerPresent())
    except Exception:
        return False


def hide_console() -> bool:
    try:
        window = kernel32.GetConsoleWindow()
        if not window:
            return False
        user32.ShowWindow(window, SW_HIDE)
        return True
    except Exception:
        return False


def hide_from_taskbar(tk_window) -> bool:
    """Hide a Tk window from Alt+Tab and the taskbar (WS_EX_TOOLWINDOW)."""

    try:
        handle = int(tk_window.winfo_id())
        # Apply to the toplevel wrapper as well; Tk creates a child window.
        for hwnd in (handle, int(user32.GetParent(wintypes.HWND(handle)) or 0)):
            if not hwnd:
                continue
            style = user32.GetWindowLongW(wintypes.HWND(hwnd), GWL_EXSTYLE)
            style = (style | WS_EX_TOOLWINDOW) & ~WS_EX_APPWINDOW
            user32.SetWindowLongW(wintypes.HWND(hwnd), GWL_EXSTYLE, style)
        return True
    except Exception:
        return False


def disguise_window_title(tk_window, title: str = "System Configuration") -> str:
    """Store the old title and replace it with an innocuous one."""

    try:
        old = str(tk_window.title())
        tk_window.title(title)
        return old
    except Exception:
        return ""


def restore_window_title(tk_window, title: str) -> None:
    if not title:
        return
    try:
        tk_window.title(title)
    except Exception:
        pass


def apply_stealth(tk_window, disguised_title: str = "System Configuration") -> Dict[str, object]:
    """Turn on all available user-mode stealth measures.

    Returns a dict with per-feature results so the GUI can show an honest
    report of what worked and what did not.
    """

    report: Dict[str, object] = {}
    report["threads_hidden"] = hide_all_threads_from_debugger()
    report["console_hidden"] = hide_console()
    report["old_title"] = disguise_window_title(tk_window, disguised_title)
    report["title"] = disguised_title
    report["taskbar_hidden"] = hide_from_taskbar(tk_window)
    report["debugger_present"] = is_debugger_present()
    return report


def stealth_report_text(report: Dict[str, object]) -> str:
    lines = [
        "Стелс-режим включён (пользовательский режим).",
        "",
        f"• Потоков скрыто от отладчика: {report.get('threads_hidden', 0)}",
        f"• Заголовок окна: «{report.get('title', '')}»",
        f"• Скрыто из панели задач: "
        f"{'да' if report.get('taskbar_hidden') else 'нет'}",
        f"• Консоль скрыта: {'да' if report.get('console_hidden') else 'нет'}",
        f"• Отладчик уже подключён: "
        f"{'да' if report.get('debugger_present') else 'нет'}",
        "",
        "Ограничение: полностью убрать процесс из диспетчера задач из "
        "пользовательского режима невозможно — для этого нужен драйвер "
        "уровня ядра. Здесь скрываются потоки от отладчика и маскируется "
        "окно.",
    ]
    return "\n".join(lines)
