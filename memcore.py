"""Windows process memory access layer.

Thin, dependency-free wrappers around the Win32 API:

* process enumeration (Toolhelp32)
* opening a process with read/write rights
* ReadProcessMemory / WriteProcessMemory
* VirtualQueryEx based memory map and module list

Only Windows is supported (the program is an ArtMoney-like memory scanner).
"""

from __future__ import annotations

import bisect
import ctypes
import os
from ctypes import wintypes
from dataclasses import dataclass
from typing import Iterator, List, Optional

if os.name != "nt":  # pragma: no cover - the program is Windows-only
    raise RuntimeError("memcore supports Windows only")

kernel32 = ctypes.WinDLL("kernel32", use_last_error=True)
psapi = ctypes.WinDLL("psapi", use_last_error=True)
advapi32 = ctypes.WinDLL("advapi32", use_last_error=True)

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

PROCESS_QUERY_INFORMATION = 0x0400
PROCESS_QUERY_LIMITED_INFORMATION = 0x1000
PROCESS_VM_OPERATION = 0x0008
PROCESS_VM_READ = 0x0010
PROCESS_VM_WRITE = 0x0020

TH32CS_SNAPPROCESS = 0x00000002
INVALID_HANDLE_VALUE = ctypes.c_void_p(-1).value

MEM_COMMIT = 0x1000
MEM_IMAGE = 0x1000000
MEM_MAPPED = 0x40000
MEM_PRIVATE = 0x20000

PAGE_NOACCESS = 0x01
PAGE_READONLY = 0x02
PAGE_READWRITE = 0x04
PAGE_WRITECOPY = 0x08
PAGE_EXECUTE = 0x10
PAGE_EXECUTE_READ = 0x20
PAGE_EXECUTE_READWRITE = 0x40
PAGE_EXECUTE_WRITECOPY = 0x80
PAGE_GUARD = 0x100

READABLE_PROTECTIONS = {
    PAGE_READONLY,
    PAGE_READWRITE,
    PAGE_WRITECOPY,
    PAGE_EXECUTE_READ,
    PAGE_EXECUTE_READWRITE,
    PAGE_EXECUTE_WRITECOPY,
}
WRITABLE_PROTECTIONS = {
    PAGE_READWRITE,
    PAGE_WRITECOPY,
    PAGE_EXECUTE_READWRITE,
    PAGE_EXECUTE_WRITECOPY,
}

LIST_MODULES_ALL = 0x03
TOKEN_ADJUST_PRIVILEGES = 0x0020
TOKEN_QUERY = 0x0008
SE_PRIVILEGE_ENABLED = 0x00000002


# ---------------------------------------------------------------------------
# Structures
# ---------------------------------------------------------------------------


class MEMORY_BASIC_INFORMATION(ctypes.Structure):
    """MEMORY_BASIC_INFORMATION with native (64-bit) layout."""

    _fields_ = [
        ("BaseAddress", ctypes.c_ulonglong),
        ("AllocationBase", ctypes.c_ulonglong),
        ("AllocationProtect", wintypes.DWORD),
        ("__alignment1", wintypes.DWORD),
        ("RegionSize", ctypes.c_ulonglong),
        ("State", wintypes.DWORD),
        ("Protect", wintypes.DWORD),
        ("Type", wintypes.DWORD),
        ("__alignment2", wintypes.DWORD),
    ]


class PROCESSENTRY32W(ctypes.Structure):
    _fields_ = [
        ("dwSize", wintypes.DWORD),
        ("cntUsage", wintypes.DWORD),
        ("th32ProcessID", wintypes.DWORD),
        ("th32DefaultHeapID", ctypes.c_void_p),
        ("th32ModuleID", wintypes.DWORD),
        ("cntThreads", wintypes.DWORD),
        ("th32ParentProcessID", wintypes.DWORD),
        ("pcPriClassBase", ctypes.c_long),
        ("dwFlags", wintypes.DWORD),
        ("szExeFile", wintypes.WCHAR * 260),
    ]


class MODULEINFO(ctypes.Structure):
    _fields_ = [
        ("lpBaseOfDll", ctypes.c_void_p),
        ("SizeOfImage", wintypes.DWORD),
        ("EntryPoint", ctypes.c_void_p),
    ]


class LUID(ctypes.Structure):
    _fields_ = [("LowPart", wintypes.DWORD), ("HighPart", ctypes.c_long)]


class LUID_AND_ATTRIBUTES(ctypes.Structure):
    _fields_ = [("Luid", LUID), ("Attributes", wintypes.DWORD)]


class TOKEN_PRIVILEGES(ctypes.Structure):
    _fields_ = [
        ("PrivilegeCount", wintypes.DWORD),
        ("Privileges", LUID_AND_ATTRIBUTES * 1),
    ]


# ---------------------------------------------------------------------------
# Prototypes
# ---------------------------------------------------------------------------

kernel32.OpenProcess.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
kernel32.OpenProcess.restype = wintypes.HANDLE
kernel32.CloseHandle.argtypes = [wintypes.HANDLE]
kernel32.CloseHandle.restype = wintypes.BOOL

kernel32.ReadProcessMemory.argtypes = [
    wintypes.HANDLE,
    ctypes.c_void_p,
    ctypes.c_void_p,
    ctypes.c_size_t,
    ctypes.POINTER(ctypes.c_size_t),
]
kernel32.ReadProcessMemory.restype = wintypes.BOOL

kernel32.WriteProcessMemory.argtypes = [
    wintypes.HANDLE,
    ctypes.c_void_p,
    ctypes.c_void_p,
    ctypes.c_size_t,
    ctypes.POINTER(ctypes.c_size_t),
]
kernel32.WriteProcessMemory.restype = wintypes.BOOL

kernel32.VirtualQueryEx.argtypes = [
    wintypes.HANDLE,
    ctypes.c_void_p,
    ctypes.POINTER(MEMORY_BASIC_INFORMATION),
    ctypes.c_size_t,
]
kernel32.VirtualQueryEx.restype = ctypes.c_size_t

kernel32.CreateToolhelp32Snapshot.argtypes = [wintypes.DWORD, wintypes.DWORD]
kernel32.CreateToolhelp32Snapshot.restype = wintypes.HANDLE
kernel32.Process32FirstW.argtypes = [
    wintypes.HANDLE,
    ctypes.POINTER(PROCESSENTRY32W),
]
kernel32.Process32FirstW.restype = wintypes.BOOL
kernel32.Process32NextW.argtypes = [
    wintypes.HANDLE,
    ctypes.POINTER(PROCESSENTRY32W),
]
kernel32.Process32NextW.restype = wintypes.BOOL

kernel32.IsWow64Process.argtypes = [wintypes.HANDLE, ctypes.POINTER(wintypes.BOOL)]
kernel32.IsWow64Process.restype = wintypes.BOOL

kernel32.QueryFullProcessImageNameW.argtypes = [
    wintypes.HANDLE,
    wintypes.DWORD,
    wintypes.LPWSTR,
    ctypes.POINTER(wintypes.DWORD),
]
kernel32.QueryFullProcessImageNameW.restype = wintypes.BOOL

kernel32.GetCurrentProcess.restype = wintypes.HANDLE

psapi.EnumProcessModulesEx.argtypes = [
    wintypes.HANDLE,
    ctypes.POINTER(wintypes.HMODULE),
    wintypes.DWORD,
    ctypes.POINTER(wintypes.DWORD),
    wintypes.DWORD,
]
psapi.EnumProcessModulesEx.restype = wintypes.BOOL
psapi.GetModuleBaseNameW.argtypes = [
    wintypes.HANDLE,
    wintypes.HMODULE,
    wintypes.LPWSTR,
    wintypes.DWORD,
]
psapi.GetModuleBaseNameW.restype = wintypes.DWORD
psapi.GetModuleInformation.argtypes = [
    wintypes.HANDLE,
    wintypes.HMODULE,
    ctypes.POINTER(MODULEINFO),
    wintypes.DWORD,
]
psapi.GetModuleInformation.restype = wintypes.BOOL

advapi32.OpenProcessToken.argtypes = [
    wintypes.HANDLE,
    wintypes.DWORD,
    ctypes.POINTER(wintypes.HANDLE),
]
advapi32.OpenProcessToken.restype = wintypes.BOOL
advapi32.LookupPrivilegeValueW.argtypes = [
    wintypes.LPCWSTR,
    wintypes.LPCWSTR,
    ctypes.POINTER(LUID),
]
advapi32.LookupPrivilegeValueW.restype = wintypes.BOOL
advapi32.AdjustTokenPrivileges.argtypes = [
    wintypes.HANDLE,
    wintypes.BOOL,
    ctypes.POINTER(TOKEN_PRIVILEGES),
    wintypes.DWORD,
    ctypes.c_void_p,
    ctypes.c_void_p,
]
advapi32.AdjustTokenPrivileges.restype = wintypes.BOOL


# ---------------------------------------------------------------------------
# Public data
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class ProcessInfo:
    pid: int
    name: str


@dataclass(frozen=True)
class Region:
    base: int
    size: int
    protect: int
    type: int

    @property
    def writable(self) -> bool:
        return (self.protect & 0xFF) in WRITABLE_PROTECTIONS

    @property
    def image(self) -> bool:
        return self.type == MEM_IMAGE


@dataclass(frozen=True)
class ModuleInfo:
    name: str
    base: int
    size: int

    @property
    def end(self) -> int:
        return self.base + self.size


class ProcessError(RuntimeError):
    pass


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _last_error_message(prefix: str) -> str:
    err = ctypes.get_last_error()
    try:
        text = ctypes.FormatError(err).strip()
    except Exception:
        text = ""
    if text:
        return f"{prefix}: {text} (код {err})"
    return f"{prefix} (код {err})"


def enable_debug_privilege() -> bool:
    """Try to enable SeDebugPrivilege (needed for protected processes)."""

    token = wintypes.HANDLE()
    if not advapi32.OpenProcessToken(
        kernel32.GetCurrentProcess(),
        TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY,
        ctypes.byref(token),
    ):
        return False
    try:
        luid = LUID()
        if not advapi32.LookupPrivilegeValueW(
            None, "SeDebugPrivilege", ctypes.byref(luid)
        ):
            return False
        tp = TOKEN_PRIVILEGES()
        tp.PrivilegeCount = 1
        tp.Privileges[0].Luid = luid
        tp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED
        advapi32.AdjustTokenPrivileges(
            token, False, ctypes.byref(tp), 0, None, None
        )
        return ctypes.get_last_error() == 0
    finally:
        kernel32.CloseHandle(token)


def list_processes() -> List[ProcessInfo]:
    """Return all processes visible through Toolhelp32 (sorted by name)."""

    snapshot = kernel32.CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0)
    if snapshot in (None, 0, INVALID_HANDLE_VALUE):
        raise ProcessError(_last_error_message("Не удалось получить список процессов"))

    entry = PROCESSENTRY32W()
    entry.dwSize = ctypes.sizeof(PROCESSENTRY32W)
    result: List[ProcessInfo] = []
    try:
        ok = kernel32.Process32FirstW(snapshot, ctypes.byref(entry))
        while ok:
            result.append(ProcessInfo(pid=int(entry.th32ProcessID), name=entry.szExeFile))
            ok = kernel32.Process32NextW(snapshot, ctypes.byref(entry))
    finally:
        kernel32.CloseHandle(snapshot)

    result.sort(key=lambda p: (p.name.casefold(), p.pid))
    return result


def is_readable_protection(protect: int) -> bool:
    base = protect & 0xFF
    return base in READABLE_PROTECTIONS and not (protect & PAGE_GUARD)


# ---------------------------------------------------------------------------
# Process
# ---------------------------------------------------------------------------


class Process:
    """An opened target process.

    The handle is valid until :meth:`close` is called. Reads that hit a
    non-readable page return ``None`` (or a shorter byte string) instead of
    raising, which is important while scanning a live process.
    """

    def __init__(self, pid: int):
        self.pid = int(pid)
        self.handle: Optional[int] = None
        self.name = ""
        self.path = ""
        self.arch = "?"
        self._modules: Optional[List[ModuleInfo]] = None
        self._module_bases: List[int] = []
        self._open()

    # -- lifecycle ---------------------------------------------------------

    def _open(self) -> None:
        access = (
            PROCESS_QUERY_INFORMATION
            | PROCESS_VM_OPERATION
            | PROCESS_VM_READ
            | PROCESS_VM_WRITE
        )
        handle = kernel32.OpenProcess(access, False, self.pid)
        if not handle:
            raise ProcessError(
                _last_error_message(
                    "Не удалось открыть процесс. Запустите программу от имени администратора"
                )
            )
        self.handle = int(handle)

        # Architecture
        if ctypes.sizeof(ctypes.c_void_p) == 8:
            wow = wintypes.BOOL()
            if kernel32.IsWow64Process(handle, ctypes.byref(wow)):
                self.arch = "x86" if wow.value else "x64"
        else:
            self.arch = "x86"

        # Full image path / exe name
        buf = ctypes.create_unicode_buffer(32768)
        size = wintypes.DWORD(len(buf))
        if kernel32.QueryFullProcessImageNameW(
            handle, 0, buf, ctypes.byref(size)
        ):
            self.path = buf.value
            self.name = os.path.basename(self.path)
        else:
            for proc in list_processes():
                if proc.pid == self.pid:
                    self.name = proc.name
                    break

    def close(self) -> None:
        handle, self.handle = self.handle, None
        if handle:
            kernel32.CloseHandle(handle)

    def __enter__(self) -> "Process":
        return self

    def __exit__(self, *args) -> None:
        self.close()

    @property
    def alive(self) -> bool:
        return self.handle is not None

    # -- reading / writing -------------------------------------------------

    def read(self, address: int, size: int) -> Optional[bytes]:
        """Read up to *size* bytes. Returns partial data when possible."""

        if not self.handle or size <= 0:
            return None
        address = int(address)
        if address < 0 or address > 0x7FFFFFFFFFFF:
            return None
        buffer = ctypes.create_string_buffer(size)
        read = ctypes.c_size_t(0)
        ok = kernel32.ReadProcessMemory(
            self.handle,
            ctypes.c_void_p(address),
            buffer,
            size,
            ctypes.byref(read),
        )
        if not ok and read.value == 0:
            return None
        return buffer.raw[: read.value]

    def write(self, address: int, data: bytes) -> bool:
        if not self.handle:
            return False
        data = bytes(data)
        if not data:
            return False
        address = int(address)
        if address < 0 or address > 0x7FFFFFFFFFFF:
            return False
        buffer = ctypes.create_string_buffer(data, len(data))
        written = ctypes.c_size_t(0)
        ok = kernel32.WriteProcessMemory(
            self.handle,
            ctypes.c_void_p(address),
            buffer,
            len(data),
            ctypes.byref(written),
        )
        return bool(ok) and written.value == len(data)

    # -- memory map --------------------------------------------------------

    def iter_regions(
        self, writable_only: bool = False, module_only: bool = False
    ) -> Iterator[Region]:
        """Yield committed, readable memory regions of the target process."""

        if not self.handle:
            return
        address = 0x10000
        max_address = 0x7FFFFFFFFFFF
        mbi = MEMORY_BASIC_INFORMATION()
        while address < max_address:
            result = kernel32.VirtualQueryEx(
                self.handle,
                ctypes.c_void_p(address),
                ctypes.byref(mbi),
                ctypes.sizeof(mbi),
            )
            if not result:
                break
            base = int(mbi.BaseAddress)
            size = int(mbi.RegionSize)
            if size <= 0:
                break
            protection = int(mbi.Protect)
            if (
                mbi.State == MEM_COMMIT
                and is_readable_protection(protection)
                and (not writable_only or (protection & 0xFF) in WRITABLE_PROTECTIONS)
                and (not module_only or mbi.Type == MEM_IMAGE)
            ):
                yield Region(base, size, protection, int(mbi.Type))
            address = base + size

    def readable_bytes(self) -> int:
        return sum(region.size for region in self.iter_regions())

    # -- modules -----------------------------------------------------------

    def modules(self, refresh: bool = False) -> List[ModuleInfo]:
        if self._modules is not None and not refresh:
            return self._modules
        modules: List[ModuleInfo] = []
        if not self.handle:
            self._modules = modules
            return modules

        buffer_size = 1024 * ctypes.sizeof(wintypes.HMODULE)
        needed = wintypes.DWORD()
        while True:
            array = (wintypes.HMODULE * (buffer_size // ctypes.sizeof(wintypes.HMODULE)))()
            if psapi.EnumProcessModulesEx(
                self.handle,
                array,
                buffer_size,
                ctypes.byref(needed),
                LIST_MODULES_ALL,
            ):
                break
            if needed.value > buffer_size:
                buffer_size = needed.value + 1024
                continue
            self._modules = modules
            return modules

        count = min(needed.value // ctypes.sizeof(wintypes.HMODULE), len(array))
        name_buffer = ctypes.create_unicode_buffer(1024)
        for index in range(count):
            hmodule = array[index]
            info = MODULEINFO()
            if not psapi.GetModuleInformation(
                self.handle, hmodule, ctypes.byref(info), ctypes.sizeof(info)
            ):
                continue
            length = psapi.GetModuleBaseNameW(
                self.handle, hmodule, name_buffer, len(name_buffer)
            )
            name = name_buffer.value if length else f"module_{index}"
            modules.append(
                ModuleInfo(
                    name=name,
                    base=int(info.lpBaseOfDll or 0),
                    size=int(info.SizeOfImage),
                )
            )

        modules.sort(key=lambda m: m.base)
        self._modules = modules
        self._module_bases = [m.base for m in modules]
        return modules

    def module_for(self, address: int) -> Optional[ModuleInfo]:
        modules = self.modules()
        if not modules:
            return None
        index = bisect.bisect_right(self._module_bases, address) - 1
        if 0 <= index < len(modules):
            module = modules[index]
            if module.base <= address < module.end:
                return module
        return None


# ---------------------------------------------------------------------------
# Debugger / hardware breakpoints
# ---------------------------------------------------------------------------
#
# This section exposes just enough of the Win32 debugging API to set data
# breakpoints (DR0..DR3) on another process and to receive the single-step
# exception that the CPU raises after the watched memory is written.
#
# Everything is intentionally low level: ``debugger.py`` builds the user
# friendly "what writes to this address" workflow on top of these helpers.

TH32CS_SNAPTHREAD = 0x00000004

THREAD_SUSPEND_RESUME = 0x0002
THREAD_GET_CONTEXT = 0x0008
THREAD_SET_CONTEXT = 0x0010
THREAD_QUERY_INFORMATION = 0x0040

CONTEXT_AMD64 = 0x00100000
CONTEXT_i386 = 0x00010000
CONTEXT_CONTROL = 0x00000001
CONTEXT_INTEGER = 0x00000002
CONTEXT_SEGMENTS = 0x00000004
CONTEXT_FLOATING_POINT = 0x00000008
CONTEXT_DEBUG_REGISTERS = 0x00000010
CONTEXT_EXTENDED_REGISTERS = 0x00000020
CONTEXT_ALL_X64 = (
    CONTEXT_AMD64
    | CONTEXT_CONTROL
    | CONTEXT_INTEGER
    | CONTEXT_SEGMENTS
    | CONTEXT_FLOATING_POINT
    | CONTEXT_DEBUG_REGISTERS
)
CONTEXT_ALL_X86 = (
    CONTEXT_i386
    | CONTEXT_CONTROL
    | CONTEXT_INTEGER
    | CONTEXT_SEGMENTS
    | CONTEXT_EXTENDED_REGISTERS
    | CONTEXT_DEBUG_REGISTERS
)

EXCEPTION_DEBUG_EVENT = 1
CREATE_THREAD_DEBUG_EVENT = 2
CREATE_PROCESS_DEBUG_EVENT = 3
EXIT_THREAD_DEBUG_EVENT = 4
EXIT_PROCESS_DEBUG_EVENT = 5
LOAD_DLL_DEBUG_EVENT = 6
UNLOAD_DLL_DEBUG_EVENT = 7
OUTPUT_DEBUG_STRING_EVENT = 8
RIP_EVENT = 9

EXCEPTION_SINGLE_STEP = 0x80000004
EXCEPTION_BREAKPOINT = 0x80000003

DBG_CONTINUE = 0x00010002
DBG_EXCEPTION_NOT_HANDLED = 0x80010001

INFINITE = 0xFFFFFFFF

HW_ACCESS_READWRITE = 0
HW_ACCESS_WRITE = 1
HW_ACCESS_EXECUTE = 2
HW_ACCESS_READ = 3

_HW_ACCESS_BITS = {
    "rw": HW_ACCESS_READWRITE,
    "w": HW_ACCESS_WRITE,
    "x": HW_ACCESS_EXECUTE,
    "r": HW_ACCESS_READ,
}
_HW_SIZE_BITS = {1: 0, 2: 1, 8: 2, 4: 3}


class M128A(ctypes.Structure):
    _fields_ = [("Low", ctypes.c_ulonglong), ("High", ctypes.c_longlong)]


class XMM_SAVE_AREA32(ctypes.Structure):
    _fields_ = [
        ("ControlWord", wintypes.WORD),
        ("StatusWord", wintypes.WORD),
        ("TagWord", wintypes.WORD),
        ("Reserved1", wintypes.WORD),
        ("ErrorOffset", wintypes.DWORD),
        ("ErrorSelector", wintypes.WORD),
        ("Reserved2", wintypes.WORD),
        ("DataOffset", wintypes.DWORD),
        ("DataSelector", wintypes.WORD),
        ("Reserved3", wintypes.WORD),
        ("MxCsr", wintypes.DWORD),
        ("MxCsr_Mask", wintypes.DWORD),
        ("FloatRegisters", M128A * 8),
        ("XmmRegisters", M128A * 16),
        ("Reserved4", ctypes.c_ubyte * 96),
    ]


class CONTEXT64(ctypes.Structure):
    """AMD64 CONTEXT (needed for Get/SetThreadContext)."""

    _fields_ = [
        ("P1Home", ctypes.c_ulonglong),
        ("P2Home", ctypes.c_ulonglong),
        ("P3Home", ctypes.c_ulonglong),
        ("P4Home", ctypes.c_ulonglong),
        ("P5Home", ctypes.c_ulonglong),
        ("P6Home", ctypes.c_ulonglong),
        ("ContextFlags", wintypes.DWORD),
        ("MxCsr", wintypes.DWORD),
        ("SegCs", wintypes.WORD),
        ("SegDs", wintypes.WORD),
        ("SegEs", wintypes.WORD),
        ("SegFs", wintypes.WORD),
        ("SegGs", wintypes.WORD),
        ("SegSs", wintypes.WORD),
        ("EFlags", wintypes.DWORD),
        ("Dr0", ctypes.c_ulonglong),
        ("Dr1", ctypes.c_ulonglong),
        ("Dr2", ctypes.c_ulonglong),
        ("Dr3", ctypes.c_ulonglong),
        ("Dr6", ctypes.c_ulonglong),
        ("Dr7", ctypes.c_ulonglong),
        ("Rax", ctypes.c_ulonglong),
        ("Rcx", ctypes.c_ulonglong),
        ("Rdx", ctypes.c_ulonglong),
        ("Rbx", ctypes.c_ulonglong),
        ("Rsp", ctypes.c_ulonglong),
        ("Rbp", ctypes.c_ulonglong),
        ("Rsi", ctypes.c_ulonglong),
        ("Rdi", ctypes.c_ulonglong),
        ("R8", ctypes.c_ulonglong),
        ("R9", ctypes.c_ulonglong),
        ("R10", ctypes.c_ulonglong),
        ("R11", ctypes.c_ulonglong),
        ("R12", ctypes.c_ulonglong),
        ("R13", ctypes.c_ulonglong),
        ("R14", ctypes.c_ulonglong),
        ("R15", ctypes.c_ulonglong),
        ("Rip", ctypes.c_ulonglong),
        ("FltSave", XMM_SAVE_AREA32),
        ("VectorRegister", M128A * 26),
        ("VectorControl", ctypes.c_ulonglong),
        ("DebugControl", ctypes.c_ulonglong),
        ("LastBranchToRip", ctypes.c_ulonglong),
        ("LastBranchFromRip", ctypes.c_ulonglong),
        ("LastExceptionToRip", ctypes.c_ulonglong),
        ("LastExceptionFromRip", ctypes.c_ulonglong),
    ]


class FLOATING_SAVE_AREA(ctypes.Structure):
    _fields_ = [
        ("ControlWord", wintypes.DWORD),
        ("StatusWord", wintypes.DWORD),
        ("TagWord", wintypes.DWORD),
        ("ErrorOffset", wintypes.DWORD),
        ("ErrorSelector", wintypes.DWORD),
        ("DataOffset", wintypes.DWORD),
        ("DataSelector", wintypes.DWORD),
        ("RegisterArea", ctypes.c_ubyte * 80),
        ("Cr0NpxState", wintypes.DWORD),
    ]


class WOW64_CONTEXT(ctypes.Structure):
    """x86 CONTEXT for Wow64 targets (Wow64Get/SetThreadContext)."""

    _fields_ = [
        ("ContextFlags", wintypes.DWORD),
        ("Dr0", wintypes.DWORD),
        ("Dr1", wintypes.DWORD),
        ("Dr2", wintypes.DWORD),
        ("Dr3", wintypes.DWORD),
        ("Dr6", wintypes.DWORD),
        ("Dr7", wintypes.DWORD),
        ("FloatSave", FLOATING_SAVE_AREA),
        ("SegGs", wintypes.DWORD),
        ("SegFs", wintypes.DWORD),
        ("SegEs", wintypes.DWORD),
        ("SegDs", wintypes.DWORD),
        ("Edi", wintypes.DWORD),
        ("Esi", wintypes.DWORD),
        ("Ebx", wintypes.DWORD),
        ("Edx", wintypes.DWORD),
        ("Ecx", wintypes.DWORD),
        ("Eax", wintypes.DWORD),
        ("Ebp", wintypes.DWORD),
        ("Eip", wintypes.DWORD),
        ("SegCs", wintypes.DWORD),
        ("EFlags", wintypes.DWORD),
        ("Esp", wintypes.DWORD),
        ("SegSs", wintypes.DWORD),
        ("ExtendedRegisters", ctypes.c_ubyte * 512),
    ]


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


kernel32.Thread32First.argtypes = [
    wintypes.HANDLE,
    ctypes.POINTER(THREADENTRY32),
]
kernel32.Thread32First.restype = wintypes.BOOL
kernel32.Thread32Next.argtypes = [
    wintypes.HANDLE,
    ctypes.POINTER(THREADENTRY32),
]
kernel32.Thread32Next.restype = wintypes.BOOL


class EXCEPTION_RECORD(ctypes.Structure):
    pass


EXCEPTION_RECORD._fields_ = [
    ("ExceptionCode", wintypes.DWORD),
    ("ExceptionFlags", wintypes.DWORD),
    ("ExceptionRecord", ctypes.POINTER(EXCEPTION_RECORD)),
    ("ExceptionAddress", ctypes.c_void_p),
    ("NumberParameters", wintypes.DWORD),
    ("ExceptionInformation", ctypes.c_ulonglong * 15),
]


class EXCEPTION_DEBUG_INFO(ctypes.Structure):
    _fields_ = [
        ("ExceptionRecord", EXCEPTION_RECORD),
        ("dwFirstChance", wintypes.DWORD),
    ]


class CREATE_THREAD_DEBUG_INFO(ctypes.Structure):
    _fields_ = [
        ("hThread", wintypes.HANDLE),
        ("lpThreadLocalBase", ctypes.c_void_p),
        ("lpStartAddress", ctypes.c_void_p),
    ]


class _DEBUG_EVENT_UNION(ctypes.Union):
    _fields_ = [
        ("Exception", EXCEPTION_DEBUG_INFO),
        ("CreateThread", CREATE_THREAD_DEBUG_INFO),
        ("_pad", ctypes.c_ubyte * 160),
    ]


class DEBUG_EVENT(ctypes.Structure):
    _fields_ = [
        ("dwDebugEventCode", wintypes.DWORD),
        ("dwProcessId", wintypes.DWORD),
        ("dwThreadId", wintypes.DWORD),
        ("u", _DEBUG_EVENT_UNION),
    ]


kernel32.OpenThread.argtypes = [wintypes.DWORD, wintypes.BOOL, wintypes.DWORD]
kernel32.OpenThread.restype = wintypes.HANDLE
kernel32.SuspendThread.argtypes = [wintypes.HANDLE]
kernel32.SuspendThread.restype = wintypes.DWORD
kernel32.ResumeThread.argtypes = [wintypes.HANDLE]
kernel32.ResumeThread.restype = wintypes.DWORD
kernel32.GetThreadContext.argtypes = [wintypes.HANDLE, ctypes.c_void_p]
kernel32.GetThreadContext.restype = wintypes.BOOL
kernel32.SetThreadContext.argtypes = [wintypes.HANDLE, ctypes.c_void_p]
kernel32.SetThreadContext.restype = wintypes.BOOL
kernel32.Wow64GetThreadContext.argtypes = [wintypes.HANDLE, ctypes.c_void_p]
kernel32.Wow64GetThreadContext.restype = wintypes.BOOL
kernel32.Wow64SetThreadContext.argtypes = [wintypes.HANDLE, ctypes.c_void_p]
kernel32.Wow64SetThreadContext.restype = wintypes.BOOL
kernel32.DebugActiveProcess.argtypes = [wintypes.DWORD]
kernel32.DebugActiveProcess.restype = wintypes.BOOL
kernel32.DebugActiveProcessStop.argtypes = [wintypes.DWORD]
kernel32.DebugActiveProcessStop.restype = wintypes.BOOL
kernel32.DebugSetProcessKillOnExit.argtypes = [wintypes.BOOL]
kernel32.DebugSetProcessKillOnExit.restype = wintypes.BOOL
kernel32.WaitForDebugEvent.argtypes = [ctypes.c_void_p, wintypes.DWORD]
kernel32.WaitForDebugEvent.restype = wintypes.BOOL
kernel32.ContinueDebugEvent.argtypes = [
    wintypes.DWORD,
    wintypes.DWORD,
    wintypes.DWORD,
]
kernel32.ContinueDebugEvent.restype = wintypes.BOOL


def list_threads(pid: int) -> List[int]:
    """Return thread ids that belong to *pid*."""

    snapshot = kernel32.CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0)
    if snapshot in (None, 0, INVALID_HANDLE_VALUE):
        return []
    entry = THREADENTRY32()
    entry.dwSize = ctypes.sizeof(THREADENTRY32)
    result: List[int] = []
    try:
        ok = kernel32.Thread32First(snapshot, ctypes.byref(entry))
        while ok:
            if int(entry.th32OwnerProcessID) == int(pid):
                result.append(int(entry.th32ThreadID))
            ok = kernel32.Thread32Next(snapshot, ctypes.byref(entry))
    finally:
        kernel32.CloseHandle(snapshot)
    return result


def open_thread(thread_id: int, access: Optional[int] = None) -> Optional[int]:
    if access is None:
        access = (
            THREAD_SUSPEND_RESUME
            | THREAD_GET_CONTEXT
            | THREAD_SET_CONTEXT
            | THREAD_QUERY_INFORMATION
        )
    handle = kernel32.OpenThread(access, False, int(thread_id))
    return int(handle) if handle else None


def close_handle(handle: int) -> None:
    if handle:
        kernel32.CloseHandle(handle)


def new_context(is_64: bool):
    """Create a zeroed CONTEXT of the right flavour."""

    if is_64:
        context = CONTEXT64()
        context.ContextFlags = CONTEXT_ALL_X64
    else:
        context = WOW64_CONTEXT()
        context.ContextFlags = CONTEXT_ALL_X86
    return context


def get_thread_context(thread_handle: int, is_64: bool):
    context = new_context(is_64)
    if is_64:
        ok = kernel32.GetThreadContext(thread_handle, ctypes.byref(context))
    else:
        ok = kernel32.Wow64GetThreadContext(thread_handle, ctypes.byref(context))
    if not ok:
        raise ProcessError(_last_error_message("Не удалось прочитать контекст потока"))
    return context


def set_thread_context(thread_handle: int, context, is_64: bool) -> None:
    if is_64:
        ok = kernel32.SetThreadContext(thread_handle, ctypes.byref(context))
    else:
        ok = kernel32.Wow64SetThreadContext(thread_handle, ctypes.byref(context))
    if not ok:
        raise ProcessError(_last_error_message("Не удалось записать контекст потока"))


def context_ip(context, is_64: bool) -> int:
    return int(context.Rip if is_64 else context.Eip)


def context_registers(context, is_64: bool) -> dict:
    """Read all general purpose registers into a ``name -> value`` dict."""

    if is_64:
        return {
            name: int(getattr(context, field))
            for name, field in _CTX_FIELD_64.items()
        }
    names32 = [
        "eax", "ecx", "edx", "ebx", "esp", "ebp", "esi", "edi", "eip",
    ]
    return {name: int(getattr(context, name.capitalize())) for name in names32}


_CTX_FIELD_64 = {
    "rax": "Rax",
    "rcx": "Rcx",
    "rdx": "Rdx",
    "rbx": "Rbx",
    "rsp": "Rsp",
    "rbp": "Rbp",
    "rsi": "Rsi",
    "rdi": "Rdi",
    "r8": "R8",
    "r9": "R9",
    "r10": "R10",
    "r11": "R11",
    "r12": "R12",
    "r13": "R13",
    "r14": "R14",
    "r15": "R15",
    "rip": "Rip",
}


def context_dr6(context, is_64: bool) -> int:
    return int(context.Dr6)


def clear_context_dr6(thread_handle: int, context, is_64: bool) -> None:
    context.Dr6 = 0
    set_thread_context(thread_handle, context, is_64)


def _dr7(slot: int, access: str, size: int) -> int:
    rw = _HW_ACCESS_BITS.get(access)
    if rw is None:
        raise ValueError(f"Неизвестный тип доступа: {access}")
    if size not in _HW_SIZE_BITS:
        raise ValueError("Размер аппаратной точки останова: 1, 2, 4 или 8 байт")
    if not 0 <= slot <= 3:
        raise ValueError("Слот аппаратной точки останова: 0..3")

    length_bits = _HW_SIZE_BITS[size]
    # Local enable + exact breakpoint (LE/GE) + R/W + LEN.
    return (
        (1 << (slot * 2))
        | (1 << 8)
        | (1 << 9)
        | (rw << (16 + slot * 4))
        | (length_bits << (18 + slot * 4))
    )


def set_hardware_breakpoint(
    thread_handle: int,
    address: int,
    *,
    is_64: bool,
    slot: int = 0,
    access: str = "w",
    size: int = 1,
) -> None:
    """Install a hardware data breakpoint on *address* in one thread.

    ``access`` is ``"w"`` (write), ``"rw"``, ``"r"`` or ``"x"``.
    ``size`` is 1, 2, 4 or 8 bytes. Raises :class:`ProcessError` on failure.
    """

    context = get_thread_context(thread_handle, is_64)
    setattr(context, f"Dr{slot}", int(address) & 0xFFFFFFFFFFFFFFFF)
    context.Dr7 = _dr7(slot, access, size)
    context.Dr6 = 0
    set_thread_context(thread_handle, context, is_64)


def clear_hardware_breakpoints(thread_handle: int, *, is_64: bool) -> None:
    """Remove all DR0..DR3 breakpoints from one thread (best effort)."""

    context = get_thread_context(thread_handle, is_64)
    context.Dr0 = 0
    context.Dr1 = 0
    context.Dr2 = 0
    context.Dr3 = 0
    context.Dr6 = 0
    context.Dr7 = 0
    set_thread_context(thread_handle, context, is_64)


def set_breakpoint_on_all_threads(
    pid: int,
    address: int,
    *,
    is_64: bool,
    access: str = "w",
    size: int = 1,
    slot: int = 0,
) -> int:
    """Install the same breakpoint on every thread of *pid*.

    Returns the number of threads that were configured successfully.
    """

    configured = 0
    for thread_id in list_threads(pid):
        handle = open_thread(thread_id)
        if not handle:
            continue
        try:
            suspended = kernel32.SuspendThread(handle)
            try:
                set_hardware_breakpoint(
                    handle,
                    address,
                    is_64=is_64,
                    slot=slot,
                    access=access,
                    size=size,
                )
                configured += 1
            finally:
                if suspended != 0xFFFFFFFF:
                    kernel32.ResumeThread(handle)
        except Exception:
            continue
        finally:
            close_handle(handle)
    return configured


def clear_breakpoints_on_all_threads(pid: int, *, is_64: bool) -> None:
    for thread_id in list_threads(pid):
        handle = open_thread(thread_id)
        if not handle:
            continue
        try:
            suspended = kernel32.SuspendThread(handle)
            try:
                clear_hardware_breakpoints(handle, is_64=is_64)
            finally:
                if suspended != 0xFFFFFFFF:
                    kernel32.ResumeThread(handle)
        except Exception:
            pass
        finally:
            close_handle(handle)


def debug_attach(pid: int) -> None:
    if not kernel32.DebugActiveProcess(int(pid)):
        raise ProcessError(
            _last_error_message(
                "Не удалось подключиться отладчиком. Запустите программу от имени "
                "администратора и проверьте, что процесс не защищён античитом"
            )
        )
    kernel32.DebugSetProcessKillOnExit(False)


def debug_detach(pid: int) -> None:
    try:
        kernel32.DebugActiveProcessStop(int(pid))
    except Exception:
        pass


def wait_debug_event(timeout_ms: int = 100) -> Optional[DEBUG_EVENT]:
    event = DEBUG_EVENT()
    if not kernel32.WaitForDebugEvent(ctypes.byref(event), int(timeout_ms)):
        return None
    return event


def continue_debug_event(pid: int, thread_id: int, status: int) -> None:
    kernel32.ContinueDebugEvent(int(pid), int(thread_id), int(status))
