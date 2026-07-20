"""Small dependency-free Windows notification-area icon."""

import ctypes
import os
import threading
from ctypes import wintypes


WM_APP = 0x8000
WM_COMMAND = 0x0111
WM_DESTROY = 0x0002
WM_LBUTTONDBLCLK = 0x0203
WM_RBUTTONUP = 0x0205
NIM_ADD = 0
NIM_MODIFY = 1
NIM_DELETE = 2
NIF_MESSAGE = 0x01
NIF_ICON = 0x02
NIF_TIP = 0x04
IMAGE_ICON = 1
LR_LOADFROMFILE = 0x0010
LR_DEFAULTSIZE = 0x0040
TPM_RIGHTBUTTON = 0x0002
TPM_RETURNCMD = 0x0100
MF_STRING = 0x0000
MF_SEPARATOR = 0x0800


if os.name == "nt":
    WNDPROC = ctypes.WINFUNCTYPE(
        wintypes.LPARAM, wintypes.HWND, wintypes.UINT, wintypes.WPARAM, wintypes.LPARAM
    )

    class WNDCLASSW(ctypes.Structure):
        _fields_ = [
            ("style", wintypes.UINT),
            ("lpfnWndProc", WNDPROC),
            ("cbClsExtra", ctypes.c_int),
            ("cbWndExtra", ctypes.c_int),
            ("hInstance", wintypes.HINSTANCE),
            ("hIcon", wintypes.HICON),
            ("hCursor", wintypes.HANDLE),
            ("hbrBackground", wintypes.HBRUSH),
            ("lpszMenuName", wintypes.LPCWSTR),
            ("lpszClassName", wintypes.LPCWSTR),
        ]

    class NOTIFYICONDATAW(ctypes.Structure):
        _fields_ = [
            ("cbSize", wintypes.DWORD),
            ("hWnd", wintypes.HWND),
            ("uID", wintypes.UINT),
            ("uFlags", wintypes.UINT),
            ("uCallbackMessage", wintypes.UINT),
            ("hIcon", wintypes.HICON),
            ("szTip", wintypes.WCHAR * 128),
            ("dwState", wintypes.DWORD),
            ("dwStateMask", wintypes.DWORD),
            ("szInfo", wintypes.WCHAR * 256),
            ("uTimeoutOrVersion", wintypes.UINT),
            ("szInfoTitle", wintypes.WCHAR * 64),
            ("dwInfoFlags", wintypes.DWORD),
            ("guidItem", ctypes.c_byte * 16),
            ("hBalloonIcon", wintypes.HICON),
        ]


class WindowsTrayIcon:
    CALLBACK_MESSAGE = WM_APP + 1
    REFRESH_MESSAGE = WM_APP + 2
    STOP_MESSAGE = WM_APP + 3

    def __init__(self, active_icon, inactive_icon, on_action, is_active):
        self.active_icon = str(active_icon)
        self.inactive_icon = str(inactive_icon)
        self.on_action = on_action
        self.is_active = is_active
        self.hwnd = None
        self._thread = None
        self._ready = threading.Event()
        self._wndproc = None
        self._icon_handle = None

    @property
    def available(self):
        return os.name == "nt"

    def start(self):
        if not self.available or self._thread:
            return False
        self._thread = threading.Thread(target=self._run, name="AntiAiViTray", daemon=True)
        self._thread.start()
        self._ready.wait(timeout=3)
        return bool(self.hwnd)

    def refresh(self):
        if self.hwnd:
            ctypes.windll.user32.PostMessageW(self.hwnd, self.REFRESH_MESSAGE, 0, 0)

    def stop(self):
        if self.hwnd:
            ctypes.windll.user32.PostMessageW(self.hwnd, self.STOP_MESSAGE, 0, 0)
        if self._thread and self._thread is not threading.current_thread():
            self._thread.join(timeout=2)

    def _run(self):
        user32 = ctypes.windll.user32
        kernel32 = ctypes.windll.kernel32
        kernel32.GetModuleHandleW.restype = wintypes.HMODULE
        user32.RegisterClassW.argtypes = [ctypes.POINTER(WNDCLASSW)]
        user32.RegisterClassW.restype = wintypes.ATOM
        user32.CreateWindowExW.argtypes = [
            wintypes.DWORD,
            wintypes.LPCWSTR,
            wintypes.LPCWSTR,
            wintypes.DWORD,
            ctypes.c_int,
            ctypes.c_int,
            ctypes.c_int,
            ctypes.c_int,
            wintypes.HWND,
            wintypes.HMENU,
            wintypes.HINSTANCE,
            wintypes.LPVOID,
        ]
        user32.CreateWindowExW.restype = wintypes.HWND
        user32.DefWindowProcW.argtypes = [wintypes.HWND, wintypes.UINT, wintypes.WPARAM, wintypes.LPARAM]
        user32.DefWindowProcW.restype = wintypes.LPARAM
        user32.PostMessageW.argtypes = [wintypes.HWND, wintypes.UINT, wintypes.WPARAM, wintypes.LPARAM]
        user32.LoadImageW.argtypes = [wintypes.HINSTANCE, wintypes.LPCWSTR, wintypes.UINT, ctypes.c_int, ctypes.c_int, wintypes.UINT]
        user32.LoadImageW.restype = wintypes.HANDLE
        user32.CreatePopupMenu.restype = wintypes.HMENU
        user32.AppendMenuW.argtypes = [wintypes.HMENU, wintypes.UINT, wintypes.WPARAM, wintypes.LPCWSTR]
        user32.TrackPopupMenu.argtypes = [wintypes.HMENU, wintypes.UINT, ctypes.c_int, ctypes.c_int, ctypes.c_int, wintypes.HWND, wintypes.LPVOID]
        user32.TrackPopupMenu.restype = wintypes.UINT
        user32.UnregisterClassW.argtypes = [wintypes.LPCWSTR, wintypes.HINSTANCE]
        class_name = f"AntiAiViTray_{os.getpid()}"
        instance = kernel32.GetModuleHandleW(None)

        @WNDPROC
        def window_proc(hwnd, message, wparam, lparam):
            if message == self.CALLBACK_MESSAGE:
                if lparam == WM_LBUTTONDBLCLK:
                    self.on_action("open")
                elif lparam == WM_RBUTTONUP:
                    self._show_menu(hwnd)
                return 0
            if message == self.REFRESH_MESSAGE:
                self._set_icon(NIM_MODIFY)
                return 0
            if message == self.STOP_MESSAGE:
                user32.DestroyWindow(hwnd)
                return 0
            if message == WM_COMMAND:
                return 0
            if message == WM_DESTROY:
                self._remove_icon()
                user32.PostQuitMessage(0)
                return 0
            return user32.DefWindowProcW(hwnd, message, wparam, lparam)

        self._wndproc = window_proc
        window_class = WNDCLASSW()
        window_class.lpfnWndProc = window_proc
        window_class.hInstance = instance
        window_class.lpszClassName = class_name
        atom = user32.RegisterClassW(ctypes.byref(window_class))
        if not atom:
            self._ready.set()
            return
        self.hwnd = user32.CreateWindowExW(0, class_name, "AntiAiVi", 0, 0, 0, 0, 0, None, None, instance, None)
        if not self.hwnd:
            self._ready.set()
            return
        self._set_icon(NIM_ADD)
        self._ready.set()
        message = wintypes.MSG()
        while user32.GetMessageW(ctypes.byref(message), None, 0, 0) > 0:
            user32.TranslateMessage(ctypes.byref(message))
            user32.DispatchMessageW(ctypes.byref(message))
        self.hwnd = None
        user32.UnregisterClassW(class_name, instance)

    def _set_icon(self, operation):
        active = bool(self.is_active())
        icon_path = self.active_icon if active else self.inactive_icon
        handle = ctypes.windll.user32.LoadImageW(None, icon_path, IMAGE_ICON, 0, 0, LR_LOADFROMFILE | LR_DEFAULTSIZE)
        if not handle:
            return
        data = NOTIFYICONDATAW()
        data.cbSize = ctypes.sizeof(data)
        data.hWnd = self.hwnd
        data.uID = 1
        data.uFlags = NIF_MESSAGE | NIF_ICON | NIF_TIP
        data.uCallbackMessage = self.CALLBACK_MESSAGE
        data.hIcon = handle
        data.szTip = "AntiAiVi - Protezione attiva" if active else "AntiAiVi - Protezione non attiva"
        ctypes.windll.shell32.Shell_NotifyIconW(operation, ctypes.byref(data))
        old_handle, self._icon_handle = self._icon_handle, handle
        if old_handle:
            ctypes.windll.user32.DestroyIcon(old_handle)

    def _remove_icon(self):
        if not self.hwnd:
            return
        data = NOTIFYICONDATAW()
        data.cbSize = ctypes.sizeof(data)
        data.hWnd = self.hwnd
        data.uID = 1
        ctypes.windll.shell32.Shell_NotifyIconW(NIM_DELETE, ctypes.byref(data))
        if self._icon_handle:
            ctypes.windll.user32.DestroyIcon(self._icon_handle)
            self._icon_handle = None

    def _show_menu(self, hwnd):
        user32 = ctypes.windll.user32
        menu = user32.CreatePopupMenu()
        active = bool(self.is_active())
        user32.AppendMenuW(menu, MF_STRING, 1, "Apri AntiAiVi")
        user32.AppendMenuW(menu, MF_STRING, 2, "Ferma protezione" if active else "Avvia protezione")
        user32.AppendMenuW(menu, MF_SEPARATOR, 0, None)
        user32.AppendMenuW(menu, MF_STRING, 3, "Esci")
        point = wintypes.POINT()
        user32.GetCursorPos(ctypes.byref(point))
        user32.SetForegroundWindow(hwnd)
        command = user32.TrackPopupMenu(menu, TPM_RIGHTBUTTON | TPM_RETURNCMD, point.x, point.y, 0, hwnd, None)
        user32.DestroyMenu(menu)
        if command == 1:
            self.on_action("open")
        elif command == 2:
            self.on_action("stop" if active else "start")
        elif command == 3:
            self.on_action("exit")
