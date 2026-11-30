"""«Кто пишет в память» — аппаратные точки останова и дизассемблирование.

The workflow is the same as in Cheat Engine / ArtMoney PRO:

1. attach to the target process with the Windows debugging API;
2. set a hardware *write* breakpoint (DR0 + DR7) on every thread;
3. wait for ``EXCEPTION_SINGLE_STEP`` which the CPU raises after the watched
   address is modified;
4. read the thread context, disassemble the instruction that just executed
   (Capstone) and report it, e.g. ``mov dword ptr [rax + 0x10], ecx``.

If Capstone is not installed the watcher still works and reports raw bytes.
"""

from __future__ import annotations

import threading
import time
from dataclasses import dataclass, field
from typing import Callable, Dict, Optional

import memcore

try:  # pragma: no cover - exercised only when capstone is installed
    import capstone
    from capstone import Cs, CS_ARCH_X86, CS_MODE_32, CS_MODE_64
    from capstone.x86 import X86_OP_MEM

    CAPSTONE_AVAILABLE = True
except Exception:  # pragma: no cover
    capstone = None  # type: ignore
    Cs = None  # type: ignore
    X86_OP_MEM = None  # type: ignore
    CAPSTONE_AVAILABLE = False


class WatchError(RuntimeError):
    pass


@dataclass
class WriteHit:
    address: int
    instruction: str
    instruction_bytes: str
    ip: int
    thread_id: int
    registers: Dict[str, int] = field(default_factory=dict)
    effective_address: int = 0
    timestamp: float = 0.0

    def summary(self) -> str:
        lines = [
            self.instruction or "(не удалось дизассемблировать)",
            f"  адрес записи : 0x{self.address:X}",
        ]
        if self.effective_address:
            lines.append(f"  вычислено    : 0x{self.effective_address:X}")
        lines.append(f"  инструкция   : 0x{self.ip:X}  [{self.instruction_bytes}]")
        lines.append(f"  поток        : {self.thread_id}")
        if self.registers:
            first = []
            for name in ("rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rsp", "rbp"):
                if name in self.registers:
                    first.append(f"{name.upper()}=0x{self.registers[name]:X}")
            if first:
                lines.append("  регистры     : " + " ".join(first))
        return "\n".join(lines)


HitCallback = Callable[[WriteHit], None]
ErrorCallback = Callable[[str], None]
FinishCallback = Callable[[str], None]


class HardwareWriteWatcher:
    """Watch writes to one address in a separate thread."""

    def __init__(
        self,
        pid: int,
        target_address: int,
        is_64: bool,
        on_hit: Optional[HitCallback] = None,
        on_error: Optional[ErrorCallback] = None,
        on_finish: Optional[FinishCallback] = None,
        max_hits: int = 100,
    ) -> None:
        self.pid = int(pid)
        self.target_address = int(target_address)
        self.is_64 = bool(is_64)
        self.on_hit = on_hit
        self.on_error = on_error
        self.on_finish = on_finish
        self.max_hits = max(1, int(max_hits))

        self._stop = threading.Event()
        self._thread: Optional[threading.Thread] = None
        self._attached = False
        self._hits = 0
        self._process: Optional[memcore.Process] = None
        self._lock = threading.Lock()
        self._registers: Dict[str, int] = {}

    # -- public API --------------------------------------------------------

    @property
    def hits(self) -> int:
        with self._lock:
            return self._hits

    @property
    def running(self) -> bool:
        return self._thread is not None and self._thread.is_alive()

    def start(self) -> None:
        if self.running:
            raise WatchError("Наблюдение уже запущено")
        self._stop.clear()
        self._thread = threading.Thread(
            target=self._run, name="hw-watcher", daemon=True
        )
        self._thread.start()

    def stop(self, wait: bool = False) -> None:
        self._stop.set()
        if wait and self._thread is not None:
            self._thread.join(timeout=5.0)

    def wait(self, timeout: Optional[float] = None) -> None:
        if self._thread is not None:
            self._thread.join(timeout=timeout)

    # -- internals ---------------------------------------------------------

    def _emit_error(self, message: str) -> None:
        if self.on_error is not None:
            try:
                self.on_error(message)
            except Exception:
                pass

    def _emit_finish(self, reason: str) -> None:
        if self.on_finish is not None:
            try:
                self.on_finish(reason)
            except Exception:
                pass

    def _run(self) -> None:
        reason = "Наблюдение остановлено"
        try:
            memcore.enable_debug_privilege()
            try:
                self._process = memcore.Process(self.pid)
            except Exception:
                self._process = None

            try:
                memcore.debug_attach(self.pid)
            except Exception as exc:
                self._emit_error(str(exc))
                reason = "Не удалось подключиться отладчиком"
                return
            self._attached = True

            configured = 0
            try:
                configured = memcore.set_breakpoint_on_all_threads(
                    self.pid,
                    self.target_address,
                    is_64=self.is_64,
                    access="w",
                    size=1,
                )
            except Exception as exc:
                self._emit_error(f"Не удалось установить точку останова: {exc}")

            if not configured:
                self._emit_error(
                    "Не удалось установить точку останова ни в одном потоке. "
                    "Попробуйте запустить программу от имени администратора."
                )
                reason = "Точка останова не установлена"
                return

            while not self._stop.is_set():
                event = memcore.wait_debug_event(200)
                if event is None:
                    continue
                status = memcore.DBG_CONTINUE
                code = int(event.dwDebugEventCode)
                pid = int(event.dwProcessId)
                tid = int(event.dwThreadId)

                try:
                    if code == memcore.CREATE_THREAD_DEBUG_EVENT:
                        self._configure_new_thread(event)
                    elif code == memcore.EXIT_PROCESS_DEBUG_EVENT:
                        reason = "Процесс завершился"
                        break
                    elif code == memcore.EXIT_THREAD_DEBUG_EVENT:
                        pass
                    elif code == memcore.EXCEPTION_DEBUG_EVENT:
                        status = self._handle_exception(event, tid)
                    else:
                        status = memcore.DBG_CONTINUE
                except Exception as exc:
                    self._emit_error(f"Ошибка обработки отладочного события: {exc}")
                    status = memcore.DBG_CONTINUE

                try:
                    memcore.continue_debug_event(pid, tid, status)
                except Exception:
                    pass

                if self._hits >= self.max_hits:
                    reason = f"Достигнут лимит записей: {self.max_hits}"
                    break
        except Exception as exc:
            self._emit_error(f"Наблюдение прервано: {exc}")
            reason = "Ошибка наблюдения"
        finally:
            if self._attached:
                try:
                    memcore.clear_breakpoints_on_all_threads(
                        self.pid, is_64=self.is_64
                    )
                except Exception:
                    pass
                memcore.debug_detach(self.pid)
                self._attached = False
            if self._process is not None:
                try:
                    self._process.close()
                except Exception:
                    pass
                self._process = None
            self._emit_finish(reason)

    def _configure_new_thread(self, event: memcore.DEBUG_EVENT) -> None:
        handle = event.u.CreateThread.hThread
        if handle:
            try:
                memcore.set_hardware_breakpoint(
                    int(handle),
                    self.target_address,
                    is_64=self.is_64,
                    access="w",
                    size=1,
                )
            except Exception:
                pass
            finally:
                try:
                    memcore.close_handle(int(handle))
                except Exception:
                    pass

    def _handle_exception(self, event: memcore.DEBUG_EVENT, thread_id: int) -> int:
        record = event.u.Exception.ExceptionRecord
        code = int(record.ExceptionCode)
        if code == memcore.EXCEPTION_BREAKPOINT:
            # Initial breakpoint injected by DebugActiveProcess.
            return memcore.DBG_CONTINUE
        if code != memcore.EXCEPTION_SINGLE_STEP:
            return memcore.DBG_EXCEPTION_NOT_HANDLED

        handle = memcore.open_thread(thread_id)
        if not handle:
            return memcore.DBG_CONTINUE
        try:
            context = memcore.get_thread_context(handle, self.is_64)
            dr6 = memcore.context_dr6(context, self.is_64)
            if not (dr6 & 0x1):
                # Single-step not caused by our DR0 breakpoint.
                return memcore.DBG_EXCEPTION_NOT_HANDLED
            ip = memcore.context_ip(context, self.is_64)
            registers = memcore.context_registers(context, self.is_64)
            self._registers = registers
            try:
                memcore.clear_context_dr6(handle, context, self.is_64)
            except Exception:
                pass
        finally:
            memcore.close_handle(handle)

        instruction, raw, effective = self._disassemble(ip)
        hit = WriteHit(
            address=self.target_address,
            instruction=instruction,
            instruction_bytes=raw,
            ip=ip,
            thread_id=thread_id,
            registers=registers,
            effective_address=effective,
            timestamp=time.time(),
        )
        with self._lock:
            self._hits += 1
        if self.on_hit is not None:
            try:
                self.on_hit(hit)
            except Exception:
                pass
        return memcore.DBG_CONTINUE

    def _disassemble(self, ip: int) -> tuple:
        """Return ``(instruction_text, bytes_hex, effective_address)``."""

        process = self._process
        if process is None or not process.alive:
            return "", "", 0
        start = max(0, ip - 15)
        data = process.read(start, ip - start)
        if not data:
            return "", "", 0
        raw = bytes(data)
        fallback = raw.hex(" ")

        if not CAPSTONE_AVAILABLE:
            return "нет capstone: установите пакет capstone", fallback, 0

        try:
            md = Cs(CS_ARCH_X86, CS_MODE_64 if self.is_64 else CS_MODE_32)
            md.detail = True
            md.syntax = capstone.CS_OPT_SYNTAX_INTEL
        except Exception:
            return "", fallback, 0

        best = None  # (score, instruction, eff)
        for begin in range(0, len(raw)):
            base = start + begin
            chunk = raw[begin:]
            try:
                instructions = list(md.disasm(chunk, base))
            except Exception:
                continue
            if not instructions:
                continue
            last = instructions[-1]
            if last.address + last.size != ip:
                continue
            has_write, effective = self._memory_write(last, ip)
            score = (
                4 if effective == self.target_address else 0
            ) + (2 if has_write else 0) - len(instructions) + (last.size / 16.0)
            # Prefer candidates that decode the fewest instructions.
            if best is None or score > best[0]:
                best = (score, last, effective)

        if best is None:
            return "", fallback, 0
        _, instruction, effective = best
        text = instruction.mnemonic
        if instruction.op_str:
            text += " " + instruction.op_str
        return text, bytes(instruction.bytes).hex(" "), effective

    def _memory_write(self, instruction, ip: int) -> tuple:
        """Return ``(writes_memory, effective_address)`` for an instruction."""

        if not CAPSTONE_AVAILABLE:
            return False, 0
        try:
            operands = instruction.operands
        except Exception:
            return False, 0
        for operand in operands:
            if operand.type != X86_OP_MEM:
                continue
            mem = operand.mem
            base_name = ""
            index_name = ""
            try:
                base_name = instruction.reg_name(mem.base) if mem.base else ""
                index_name = instruction.reg_name(mem.index) if mem.index else ""
            except Exception:
                pass
            base_value = 0
            if base_name:
                if base_name in ("rip", "eip"):
                    base_value = ip
                else:
                    base_value = int(self._registers.get(base_name, 0))
            index_value = int(self._registers.get(index_name, 0)) if index_name else 0
            effective = base_value + index_value * int(mem.scale) + int(mem.disp)
            writes = bool(
                operand.access & capstone.CS_AC_WRITE
            ) or instruction.mnemonic in (
                "mov", "movzx", "movsx", "movsxd", "add", "sub", "inc", "dec",
                "and", "or", "xor", "not", "neg", "xchg", "cmpxchg", "stosd",
                "stosq", "stosb", "stosw", "push", "pop", "shl", "shr", "sar",
            )
            return writes, effective & 0xFFFFFFFFFFFFFFFF
        return False, 0
