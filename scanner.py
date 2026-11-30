"""Memory scanning engine.

Implements ArtMoney-like scans:

* exact value
* value in range
* unknown initial value (snapshot) followed by fuzzy filters
* changed / unchanged / increased / decreased
* strings (exact, UTF-8)
* formula scan (``x * 2 == 100``, ``x + y == 50``)
* structure scan (several typed fields at known offsets)
* multi-level pointer scan (up to six levels)

The engine works on raw process memory in large chunks and uses NumPy for
vectorised comparisons, which makes scanning tens or hundreds of megabytes
fast enough to stay interactive.
"""

from __future__ import annotations

import bisect
import struct
import time
from dataclasses import dataclass
from typing import Any, Callable, Dict, List, Optional, Tuple

import numpy as np

import memcore
from valuetypes import TYPE_BY_KEY, ValueType, align_up

try:
    import formula as formula_engine
except Exception:  # pragma: no cover - formula.py is part of the project
    formula_engine = None

CHUNK_SIZE = 4 * 1024 * 1024  # must stay a multiple of 8
CLUSTER_GAP = 4096
MAX_CLUSTER_SPAN = 2 * 1024 * 1024

DEFAULT_MAX_RESULTS = 1_000_000
DEFAULT_MAX_SNAPSHOT = 1024 * 1024 * 1024

ProgressCallback = Callable[[int, int, int], None]
CancelEvent = Any  # threading.Event-like object with is_set()


class ScanError(RuntimeError):
    pass


class ScanCancelled(RuntimeError):
    pass


@dataclass
class ScanStats:
    scanned_bytes: int = 0
    total_bytes: int = 0
    regions: int = 0
    found: int = 0
    elapsed: float = 0.0
    truncated: bool = False
    snapshot_bytes: int = 0


@dataclass
class StructFieldSpec:
    """One field of a structure to search for.

    ``value=None`` means "wildcard": the field only has to be readable.
    """

    type_key: str
    offset: int
    value: Optional[Any] = None
    name: str = ""

    @property
    def size(self) -> int:
        return TYPE_BY_KEY[self.type_key].size


@dataclass
class StructureScanStats:
    bases: np.ndarray
    found: int = 0
    scanned_bytes: int = 0
    total_bytes: int = 0
    elapsed: float = 0.0
    truncated: bool = False
    span: int = 0


@dataclass
class ScanState:
    """Snapshot of the scanner so the GUI can offer Undo."""

    type_key: Optional[str]
    addresses: np.ndarray
    values: Optional[np.ndarray]
    previous_values: Optional[np.ndarray]
    string_values: Optional[List[bytes]]
    previous_string_values: Optional[List[bytes]]
    scan_count: int
    snapshot: Optional[List[Tuple[int, bytes]]]
    last_mode: Optional[str]

    @property
    def nbytes(self) -> int:
        total = 0
        for item in (self.addresses, self.values, self.previous_values):
            if item is not None:
                total += item.nbytes
        if self.string_values:
            total += sum(len(v) for v in self.string_values)
        if self.previous_string_values:
            total += sum(len(v) for v in self.previous_string_values)
        if self.snapshot:
            total += sum(len(data) for _, data in self.snapshot)
        return total


def _check_cancel(cancel: Optional[CancelEvent]) -> None:
    if cancel is not None and cancel.is_set():
        raise ScanCancelled()


def _compare(
    current: np.ndarray,
    previous: Optional[np.ndarray],
    mode: str,
    value: Optional[float],
    minimum: Optional[float],
    maximum: Optional[float],
) -> np.ndarray:
    if mode == "exact":
        return current == value
    if mode == "between":
        return (current >= minimum) & (current <= maximum)
    if previous is None:
        raise ScanError(
            "Для этого режима сначала выполните сканирование «Неизвестное значение»"
        )
    if mode == "changed":
        return current != previous
    if mode == "unchanged":
        return current == previous
    if mode == "increased":
        return current > previous
    if mode == "decreased":
        return current < previous
    raise ScanError(f"Неизвестный режим сканирования: {mode}")


class Scanner:
    def __init__(self) -> None:
        self.type_key: Optional[str] = None
        self.addresses: np.ndarray = np.empty(0, dtype=np.uint64)
        self.values: Optional[np.ndarray] = None
        self.previous_values: Optional[np.ndarray] = None
        self.string_values: Optional[List[bytes]] = None
        self.previous_string_values: Optional[List[bytes]] = None
        self.scan_count = 0
        self.snapshot: Optional[List[Tuple[int, bytes]]] = None
        self.last_mode: Optional[str] = None

    # ------------------------------------------------------------------
    # State helpers
    # ------------------------------------------------------------------

    def reset(self) -> None:
        self.type_key = None
        self.addresses = np.empty(0, dtype=np.uint64)
        self.values = None
        self.previous_values = None
        self.string_values = None
        self.previous_string_values = None
        self.scan_count = 0
        self.snapshot = None
        self.last_mode = None

    @property
    def result_count(self) -> int:
        return int(self.addresses.size)

    @property
    def has_results(self) -> bool:
        return self.result_count > 0

    @property
    def has_snapshot(self) -> bool:
        return self.snapshot is not None

    @property
    def can_continue(self) -> bool:
        return self.has_results or self.has_snapshot

    @property
    def value_type(self) -> Optional[ValueType]:
        return TYPE_BY_KEY.get(self.type_key) if self.type_key else None

    def save_state(self) -> ScanState:
        return ScanState(
            type_key=self.type_key,
            addresses=self.addresses.copy(),
            values=None if self.values is None else self.values.copy(),
            previous_values=(
                None if self.previous_values is None else self.previous_values.copy()
            ),
            string_values=(
                None if self.string_values is None else list(self.string_values)
            ),
            previous_string_values=(
                None
                if self.previous_string_values is None
                else list(self.previous_string_values)
            ),
            scan_count=self.scan_count,
            snapshot=None if self.snapshot is None else list(self.snapshot),
            last_mode=self.last_mode,
        )

    def restore_state(self, state: ScanState) -> None:
        self.type_key = state.type_key
        self.addresses = state.addresses.copy()
        self.values = None if state.values is None else state.values.copy()
        self.previous_values = (
            None if state.previous_values is None else state.previous_values.copy()
        )
        self.string_values = (
            None if state.string_values is None else list(state.string_values)
        )
        self.previous_string_values = (
            None
            if state.previous_string_values is None
            else list(state.previous_string_values)
        )
        self.scan_count = state.scan_count
        self.snapshot = None if state.snapshot is None else list(state.snapshot)
        self.last_mode = state.last_mode

    # ------------------------------------------------------------------
    # First scan
    # ------------------------------------------------------------------

    def first_scan(
        self,
        process: memcore.Process,
        type_key: str,
        mode: str,
        value: Optional[Any] = None,
        minimum: Optional[Any] = None,
        maximum: Optional[Any] = None,
        alignment: int = 0,
        writable_only: bool = False,
        module_only: bool = False,
        max_results: int = DEFAULT_MAX_RESULTS,
        max_snapshot: int = DEFAULT_MAX_SNAPSHOT,
        progress: Optional[ProgressCallback] = None,
        cancel: Optional[CancelEvent] = None,
    ) -> ScanStats:
        started = time.monotonic()
        value_type = TYPE_BY_KEY.get(type_key)
        if value_type is None:
            raise ScanError(f"Неизвестный тип значения: {type_key}")
        if mode not in ("exact", "between", "unknown"):
            raise ScanError(
                "Первое сканирование поддерживает «Точное значение», "
                "«В диапазоне» и «Неизвестное значение»"
            )
        if value_type.is_string and mode != "exact":
            raise ScanError("Для строк доступен только точный поиск")
        if mode == "exact" and value is None:
            raise ScanError("Введите значение для поиска")
        if mode == "between":
            if minimum is None or maximum is None:
                raise ScanError("Введите минимальное и максимальное значение")
            if minimum > maximum:
                raise ScanError("Минимум не может быть больше максимума")
        if max_results <= 0:
            raise ScanError("Максимальное число результатов должно быть больше нуля")
        _check_cancel(cancel)

        self.reset()
        self.type_key = type_key
        self.last_mode = mode

        regions = list(
            process.iter_regions(writable_only=writable_only, module_only=module_only)
        )
        if not regions:
            raise ScanError(
                "Не найдено доступных для чтения областей памяти. "
                "Попробуйте отключить фильтры."
            )
        total_bytes = sum(region.size for region in regions)

        if mode == "unknown":
            stats = self._take_snapshot(
                process,
                value_type,
                regions,
                alignment,
                max_snapshot,
                progress,
                cancel,
            )
        elif value_type.is_string:
            stats = self._first_scan_string(
                process, value, regions, max_results, progress, cancel
            )
        else:
            stats = self._first_scan_numeric(
                process,
                value_type,
                mode,
                value,
                minimum,
                maximum,
                alignment,
                regions,
                total_bytes,
                max_results,
                progress,
                cancel,
            )

        stats.elapsed = time.monotonic() - started
        stats.regions = len(regions)
        stats.found = self.result_count
        return stats

    def _first_scan_numeric(
        self,
        process: memcore.Process,
        value_type: ValueType,
        mode: str,
        value: Optional[Any],
        minimum: Optional[Any],
        maximum: Optional[Any],
        alignment: int,
        regions: List[memcore.Region],
        total_bytes: int,
        max_results: int,
        progress: Optional[ProgressCallback],
        cancel: Optional[CancelEvent],
    ) -> ScanStats:
        alignment = max(1, int(alignment or value_type.size))
        dtype = value_type.dtype
        size = value_type.size
        needle = value
        low = minimum
        high = maximum

        address_parts: List[np.ndarray] = []
        value_parts: List[np.ndarray] = []
        found = 0
        scanned = 0
        truncated = False

        for region in regions:
            start = align_up(region.base, alignment)
            length = (region.base + region.size - start) // size * size
            if length < size:
                continue
            offset = 0
            while offset < length:
                _check_cancel(cancel)
                chunk_length = min(CHUNK_SIZE, length - offset)
                chunk_address = start + offset
                data = process.read(chunk_address, chunk_length)
                scanned += chunk_length

                if data:
                    count = len(data) // size
                    if count:
                        array = np.frombuffer(data, dtype=dtype, count=count)
                        if mode == "exact":
                            mask = array == needle
                        else:
                            mask = (array >= low) & (array <= high)
                        indices = np.flatnonzero(mask)
                        if indices.size:
                            addresses = (
                                np.uint64(chunk_address)
                                + indices.astype(np.uint64) * np.uint64(size)
                            )
                            if alignment > 1:
                                good = (addresses % np.uint64(alignment)) == 0
                                if not good.all():
                                    indices = indices[good]
                                    addresses = addresses[good]
                            remaining = max_results - found
                            if indices.size > remaining:
                                indices = indices[:remaining]
                                addresses = addresses[:remaining]
                                truncated = True
                            if indices.size:
                                address_parts.append(addresses)
                                value_parts.append(
                                    np.array(array[indices], dtype=dtype, copy=True)
                                )
                                found += int(indices.size)
                offset += chunk_length
                if progress:
                    progress(scanned, total_bytes, found)
                if found >= max_results:
                    truncated = True
                    break
            if found >= max_results:
                truncated = True
                break

        if address_parts:
            self.addresses = np.concatenate(address_parts).astype(np.uint64, copy=False)
            self.values = np.concatenate(value_parts)
        else:
            self.addresses = np.empty(0, dtype=np.uint64)
            self.values = np.empty(0, dtype=dtype)
        self.previous_values = None
        self.string_values = None
        self.previous_string_values = None
        if progress:
            progress(scanned, total_bytes, found)
        return ScanStats(
            scanned_bytes=scanned,
            total_bytes=total_bytes,
            found=found,
            truncated=truncated,
        )

    def _first_scan_string(
        self,
        process: memcore.Process,
        needle: bytes,
        regions: List[memcore.Region],
        max_results: int,
        progress: Optional[ProgressCallback],
        cancel: Optional[CancelEvent],
    ) -> ScanStats:
        if not isinstance(needle, (bytes, bytearray)) or not needle:
            raise ScanError("Введите непустую строку")
        needle = bytes(needle)
        extra = len(needle) - 1
        matches: List[int] = []
        scanned = 0
        total_bytes = sum(region.size for region in regions)
        truncated = False

        for region in regions:
            length = region.size
            offset = 0
            while offset < length:
                _check_cancel(cancel)
                chunk_length = min(CHUNK_SIZE, length - offset)
                read_length = min(chunk_length + extra, length - offset)
                chunk_address = region.base + offset
                data = process.read(chunk_address, read_length)
                scanned += chunk_length
                if data:
                    limit = chunk_address + chunk_length
                    position = 0
                    while True:
                        position = data.find(needle, position)
                        if position < 0:
                            break
                        address = chunk_address + position
                        if address < limit:
                            matches.append(address)
                            if len(matches) >= max_results:
                                truncated = True
                                break
                        position += 1
                offset += chunk_length
                if progress:
                    progress(scanned, total_bytes, len(matches))
                if truncated:
                    break
            if truncated:
                break

        self.addresses = np.asarray(matches, dtype=np.uint64)
        self.string_values = [needle] * len(matches)
        self.values = None
        self.previous_values = None
        self.previous_string_values = None
        if progress:
            progress(scanned, total_bytes, len(matches))
        return ScanStats(
            scanned_bytes=scanned,
            total_bytes=total_bytes,
            found=len(matches),
            truncated=truncated,
        )

    def _take_snapshot(
        self,
        process: memcore.Process,
        value_type: ValueType,
        regions: List[memcore.Region],
        alignment: int,
        max_snapshot: int,
        progress: Optional[ProgressCallback],
        cancel: Optional[CancelEvent],
    ) -> ScanStats:
        alignment = max(1, int(alignment or value_type.size))
        size = value_type.size

        plan: List[Tuple[int, int]] = []
        total = 0
        for region in regions:
            start = align_up(region.base, alignment)
            length = (region.base + region.size - start) // size * size
            if length < size:
                continue
            offset = 0
            while offset < length:
                chunk_length = min(CHUNK_SIZE, length - offset)
                plan.append((start + offset, chunk_length))
                total += chunk_length
                offset += chunk_length

        if total > max_snapshot:
            raise ScanError(
                "Для снимка памяти нужно "
                f"{total / 1024 / 1024:.0f} МБ, а лимит "
                f"{max_snapshot / 1024 / 1024:.0f} МБ. "
                "Включите «Только изменяемая память» или «Только модули», "
                "либо увеличьте лимит снимка."
            )

        chunks: List[Tuple[int, bytes]] = []
        scanned = 0
        for address, length in plan:
            _check_cancel(cancel)
            data = process.read(address, length)
            if data:
                usable = len(data) // size * size
                if usable:
                    chunks.append((address, data[:usable]))
            scanned += length
            if progress:
                progress(scanned, total, 0)

        if not chunks:
            raise ScanError("Не удалось прочитать память для снимка")

        self.snapshot = chunks
        self.addresses = np.empty(0, dtype=np.uint64)
        self.values = None
        self.previous_values = None
        self.string_values = None
        self.previous_string_values = None
        snapshot_bytes = sum(len(data) for _, data in chunks)
        if progress:
            progress(total, total, 0)
        return ScanStats(
            scanned_bytes=scanned,
            total_bytes=total,
            found=0,
            snapshot_bytes=snapshot_bytes,
        )

    # ------------------------------------------------------------------
    # Next scan
    # ------------------------------------------------------------------

    def next_scan(
        self,
        process: memcore.Process,
        mode: str,
        value: Optional[Any] = None,
        minimum: Optional[Any] = None,
        maximum: Optional[Any] = None,
        max_results: int = DEFAULT_MAX_RESULTS,
        progress: Optional[ProgressCallback] = None,
        cancel: Optional[CancelEvent] = None,
    ) -> ScanStats:
        started = time.monotonic()
        value_type = self.value_type
        if value_type is None:
            raise ScanError("Сначала выполните первое сканирование")
        if mode not in ("exact", "between", "changed", "unchanged", "increased", "decreased"):
            raise ScanError(f"Неизвестный режим сканирования: {mode}")
        if mode == "exact" and value is None:
            raise ScanError("Введите значение для поиска")
        if mode == "between":
            if minimum is None or maximum is None:
                raise ScanError("Введите минимальное и максимальное значение")
            if minimum > maximum:
                raise ScanError("Минимум не может быть больше максимума")
        if value_type.is_string and mode != "exact":
            raise ScanError("Для строк доступен только точный поиск")

        if self.snapshot is not None:
            stats = self._filter_snapshot(
                process,
                value_type,
                mode,
                value,
                minimum,
                maximum,
                max_results,
                progress,
                cancel,
            )
        elif value_type.is_string:
            if not self.string_values:
                raise ScanError("Нет результатов для уточнения")
            stats = self._next_scan_string(
                process, value, max_results, progress, cancel
            )
        else:
            stats = self._next_scan_numeric(
                process,
                value_type,
                mode,
                value,
                minimum,
                maximum,
                max_results,
                progress,
                cancel,
            )

        stats.elapsed = time.monotonic() - started
        stats.found = self.result_count
        self.scan_count += 1
        self.last_mode = mode
        return stats

    def _next_scan_numeric(
        self,
        process: memcore.Process,
        value_type: ValueType,
        mode: str,
        value: Optional[Any],
        minimum: Optional[Any],
        maximum: Optional[Any],
        max_results: int,
        progress: Optional[ProgressCallback],
        cancel: Optional[CancelEvent],
    ) -> ScanStats:
        if self.addresses.size == 0 or self.values is None:
            raise ScanError("Нет результатов для уточнения")

        def read_progress(done: int, total: int) -> None:
            if progress:
                progress(done, total, 0)

        current, valid = read_numeric_values(
            process,
            self.addresses,
            value_type,
            progress=read_progress,
            cancel=cancel,
        )
        addresses = self.addresses[valid]
        previous = self.values[valid]
        current = current[valid]

        if addresses.size == 0:
            self.addresses = np.empty(0, dtype=np.uint64)
            self.values = np.empty(0, dtype=value_type.dtype)
            self.previous_values = np.empty(0, dtype=value_type.dtype)
            return ScanStats(found=0)

        mask = _compare(current, previous, mode, value, minimum, maximum)
        indices = np.flatnonzero(mask)
        truncated = False
        if indices.size > max_results:
            indices = indices[:max_results]
            truncated = True

        self.addresses = addresses[indices].astype(np.uint64, copy=False)
        self.values = np.array(current[indices], copy=True)
        self.previous_values = np.array(previous[indices], copy=True)
        self.string_values = None
        self.previous_string_values = None
        if progress:
            progress(len(addresses), len(addresses), int(indices.size))
        return ScanStats(
            scanned_bytes=len(addresses) * value_type.size,
            total_bytes=len(addresses) * value_type.size,
            found=int(indices.size),
            truncated=truncated,
        )

    def _next_scan_string(
        self,
        process: memcore.Process,
        needle: bytes,
        max_results: int,
        progress: Optional[ProgressCallback],
        cancel: Optional[CancelEvent],
    ) -> ScanStats:
        if not isinstance(needle, (bytes, bytearray)) or not needle:
            raise ScanError("Введите непустую строку")
        needle = bytes(needle)
        previous_values = self.string_values or []
        addresses: List[int] = []
        kept_previous: List[bytes] = []
        kept_values: List[bytes] = []
        total = len(previous_values)

        for index, (address, previous) in enumerate(zip(self.addresses, previous_values)):
            _check_cancel(cancel)
            length = len(needle)
            data = process.read(int(address), length)
            if data is not None and data[:length] == needle:
                addresses.append(int(address))
                kept_previous.append(previous)
                kept_values.append(needle)
                if len(addresses) >= max_results:
                    break
            if progress and (index % 1024 == 0):
                progress(index + 1, total, len(addresses))

        self.addresses = np.asarray(addresses, dtype=np.uint64)
        self.string_values = kept_values
        self.previous_string_values = kept_previous
        self.values = None
        self.previous_values = None
        if progress:
            progress(total, total, len(addresses))
        return ScanStats(found=len(addresses), total_bytes=total)

    def _filter_snapshot(
        self,
        process: memcore.Process,
        value_type: ValueType,
        mode: str,
        value: Optional[Any],
        minimum: Optional[Any],
        maximum: Optional[Any],
        max_results: int,
        progress: Optional[ProgressCallback],
        cancel: Optional[CancelEvent],
    ) -> ScanStats:
        snapshot = self.snapshot
        if not snapshot:
            raise ScanError("Снимок памяти пуст")
        dtype = value_type.dtype
        size = value_type.size

        address_parts: List[np.ndarray] = []
        value_parts: List[np.ndarray] = []
        previous_parts: List[np.ndarray] = []
        found = 0
        processed = 0
        total = sum(len(data) for _, data in snapshot)
        truncated = False

        for base, previous_bytes in snapshot:
            _check_cancel(cancel)
            current_bytes = process.read(base, len(previous_bytes))
            processed += len(previous_bytes)
            if current_bytes:
                count = min(len(current_bytes), len(previous_bytes)) // size
                if count:
                    previous_array = np.frombuffer(
                        previous_bytes, dtype=dtype, count=count
                    )
                    current_array = np.frombuffer(
                        current_bytes, dtype=dtype, count=count
                    )
                    mask = _compare(
                        current_array,
                        previous_array,
                        mode,
                        value,
                        minimum,
                        maximum,
                    )
                    indices = np.flatnonzero(mask)
                    if indices.size:
                        remaining = max_results - found
                        if indices.size > remaining:
                            indices = indices[:remaining]
                            truncated = True
                        addresses = (
                            np.uint64(base) + indices.astype(np.uint64) * np.uint64(size)
                        )
                        address_parts.append(addresses)
                        value_parts.append(
                            np.array(current_array[indices], dtype=dtype, copy=True)
                        )
                        previous_parts.append(
                            np.array(previous_array[indices], dtype=dtype, copy=True)
                        )
                        found += int(indices.size)
            if progress:
                progress(processed, total, found)
            if found >= max_results:
                truncated = True
                break

        if address_parts:
            self.addresses = np.concatenate(address_parts).astype(np.uint64, copy=False)
            self.values = np.concatenate(value_parts)
            self.previous_values = np.concatenate(previous_parts)
        else:
            self.addresses = np.empty(0, dtype=np.uint64)
            self.values = np.empty(0, dtype=dtype)
            self.previous_values = np.empty(0, dtype=dtype)

        self.snapshot = None
        self.string_values = None
        self.previous_string_values = None
        if progress:
            progress(total, total, found)
        return ScanStats(
            scanned_bytes=processed,
            total_bytes=total,
            found=found,
            truncated=truncated,
        )


# ----------------------------------------------------------------------
# Formula scan
# ----------------------------------------------------------------------


def formula_scan(
    self,
    process: memcore.Process,
    type_key: str,
    expression: str,
    y_offset: int = 4,
    alignment: int = 0,
    writable_only: bool = False,
    module_only: bool = False,
    max_results: int = DEFAULT_MAX_RESULTS,
    progress: Optional[ProgressCallback] = None,
    cancel: Optional[CancelEvent] = None,
) -> ScanStats:
    """Find values that satisfy *expression*.

    ``x`` is the candidate value, ``y`` is the value at ``address + y_offset``.
    Example: ``x * 2 == 100`` or ``x + y == 50``.
    """

    if formula_engine is None:
        raise ScanError("Модуль formula.py не найден")
    value_type = TYPE_BY_KEY.get(type_key)
    if value_type is None:
        raise ScanError(f"Неизвестный тип значения: {type_key}")
    if value_type.is_string:
        raise ScanError("Поиск по формуле работает только с числами")
    evaluator = formula_engine.compile_formula(expression)
    y_offset = max(0, int(y_offset))

    started = time.monotonic()
    self.reset()
    self.type_key = type_key
    self.last_mode = "formula"

    regions = list(
        process.iter_regions(writable_only=writable_only, module_only=module_only)
    )
    if not regions:
        raise ScanError("Не найдено доступных для чтения областей памяти")
    total_bytes = sum(region.size for region in regions)
    alignment = max(1, int(alignment or value_type.size))
    dtype = value_type.dtype
    size = value_type.size

    address_parts: List[np.ndarray] = []
    value_parts: List[np.ndarray] = []
    found = 0
    scanned = 0
    truncated = False

    for region in regions:
        start = align_up(region.base, alignment)
        length = (region.base + region.size - start) // size * size
        if length < size:
            continue
        offset = 0
        while offset < length:
            _check_cancel(cancel)
            chunk_length = min(CHUNK_SIZE, length - offset)
            chunk_address = start + offset
            read_length = min(chunk_length + y_offset, region.base + region.size - chunk_address)
            data = process.read(chunk_address, read_length)
            scanned += chunk_length
            if data:
                count = min(len(data) // size, chunk_length // size)
                if y_offset:
                    count = min(count, max(0, (len(data) - y_offset) // size))
                if count > 0:
                    x = np.frombuffer(data, dtype=dtype, count=count)
                    if y_offset:
                        y = np.frombuffer(
                            data, dtype=dtype, count=count, offset=y_offset
                        )
                    else:
                        y = x
                    try:
                        mask = evaluator(x, y)
                    except Exception as exc:
                        raise ScanError(f"Ошибка вычисления формулы: {exc}") from exc
                    mask = np.asarray(mask)
                    if mask.dtype != np.bool_:
                        mask = mask != 0
                    if mask.shape == ():
                        mask = np.full(count, bool(mask))
                    if mask.ndim != 1 or mask.size < count:
                        raise ScanError(
                            "Формула должна возвращать одно значение на адрес"
                        )
                    mask = mask[:count]
                    indices = np.flatnonzero(mask)
                    if indices.size:
                        addresses = (
                            np.uint64(chunk_address)
                            + indices.astype(np.uint64) * np.uint64(size)
                        )
                        if alignment > 1:
                            good = (addresses % np.uint64(alignment)) == 0
                            if not good.all():
                                indices = indices[good]
                                addresses = addresses[good]
                        remaining = max_results - found
                        if indices.size > remaining:
                            indices = indices[:remaining]
                            addresses = addresses[:remaining]
                            truncated = True
                        if indices.size:
                            address_parts.append(addresses)
                            value_parts.append(
                                np.array(x[indices], dtype=dtype, copy=True)
                            )
                            found += int(indices.size)
            offset += chunk_length
            if progress:
                progress(scanned, total_bytes, found)
            if found >= max_results:
                truncated = True
                break
        if found >= max_results:
            truncated = True
            break

    if address_parts:
        self.addresses = np.concatenate(address_parts).astype(np.uint64, copy=False)
        self.values = np.concatenate(value_parts)
    else:
        self.addresses = np.empty(0, dtype=np.uint64)
        self.values = np.empty(0, dtype=dtype)
    self.previous_values = None
    self.string_values = None
    self.previous_string_values = None
    self.snapshot = None
    if progress:
        progress(scanned, total_bytes, found)
    stats = ScanStats(
        scanned_bytes=scanned,
        total_bytes=total_bytes,
        regions=len(regions),
        found=found,
        truncated=truncated,
    )
    stats.elapsed = time.monotonic() - started
    return stats


# ----------------------------------------------------------------------
# Structure scan
# ----------------------------------------------------------------------


def scan_structure(
    self,
    process: memcore.Process,
    fields: List[StructFieldSpec],
    alignment: int = 0,
    writable_only: bool = False,
    module_only: bool = False,
    max_results: int = 100_000,
    progress: Optional[ProgressCallback] = None,
    cancel: Optional[CancelEvent] = None,
) -> StructureScanStats:
    """Search for a typed structure (base address + fields at offsets).

    At least one field must have a value; it is used as the anchor and the
    remaining fields are verified at ``base + offset``. This makes the scan
    fast even for common values.
    """

    started = time.monotonic()
    if not fields:
        raise ScanError("Добавьте хотя бы одно поле структуры")
    for field in fields:
        if field.type_key not in TYPE_BY_KEY:
            raise ScanError(f"Неизвестный тип поля: {field.type_key}")
        if field.offset < 0:
            raise ScanError("Смещение поля не может быть отрицательным")
    anchors = [field for field in fields if field.value is not None]
    if not anchors:
        raise ScanError(
            "Укажите значение хотя бы для одного поля — иначе структура "
            "совпадёт почти с любой памятью"
        )

    span = max(field.offset + field.size for field in fields)
    # Largest field first: fewer false candidates, faster verification.
    anchor = max(anchors, key=lambda f: (f.size, -f.offset))
    anchor_type = TYPE_BY_KEY[anchor.type_key]
    if anchor_type.is_string and not isinstance(anchor.value, (bytes, bytearray)):
        anchor.value = str(anchor.value).encode("utf-8")

    regions = list(
        process.iter_regions(writable_only=writable_only, module_only=module_only)
    )
    if not regions:
        raise ScanError("Не найдено доступных для чтения областей памяти")
    total_bytes = sum(region.size for region in regions)
    align = max(1, int(alignment or anchor_type.size))

    bases: List[int] = []
    seen: set = set()
    scanned = 0
    truncated = False
    max_candidates = max(max_results * 4, 200_000)

    for region in regions:
        if truncated:
            break
        start = align_up(region.base, align)
        length = (region.base + region.size - start) // anchor_type.size * anchor_type.size
        if length < anchor_type.size:
            continue
        offset = 0
        while offset < length:
            _check_cancel(cancel)
            chunk_length = min(CHUNK_SIZE, length - offset)
            chunk_address = start + offset
            data = process.read(chunk_address, chunk_length)
            scanned += chunk_length
            if data and not anchor_type.is_string:
                count = len(data) // anchor_type.size
                if count:
                    array = np.frombuffer(
                        data, dtype=anchor_type.dtype, count=count
                    )
                    indices = np.flatnonzero(array == anchor.value)
                    if indices.size:
                        addresses = (
                            np.uint64(chunk_address)
                            + indices.astype(np.uint64) * np.uint64(anchor_type.size)
                        )
                        if align > 1:
                            addresses = addresses[
                                (addresses % np.uint64(align)) == 0
                            ]
                        for address in addresses:
                            base = int(address) - anchor.offset
                            if base < 0 or base in seen:
                                continue
                            seen.add(base)
                            bases.append(base)
                            if len(bases) >= max_candidates:
                                truncated = True
                                break
            elif data and anchor_type.is_string:
                needle = bytes(anchor.value)
                position = 0
                while True:
                    position = data.find(needle, position)
                    if position < 0:
                        break
                    base = chunk_address + position - anchor.offset
                    if base >= 0 and base not in seen:
                        seen.add(base)
                        bases.append(base)
                        if len(bases) >= max_candidates:
                            truncated = True
                            break
                    position += 1
            offset += chunk_length
            if progress:
                progress(scanned, total_bytes, len(bases))
            if truncated:
                break

    candidates = np.asarray(bases, dtype=np.uint64)
    # Verify all other fields vectorised (still using batched reads).
    for field in fields:
        if field is anchor or field.value is None or candidates.size == 0:
            continue
        _check_cancel(cancel)
        field_type = TYPE_BY_KEY[field.type_key]
        target_addresses = candidates + np.uint64(field.offset)
        if field_type.is_string:
            needle = (
                bytes(field.value)
                if isinstance(field.value, (bytes, bytearray))
                else str(field.value).encode("utf-8")
            )
            keep = np.zeros(candidates.size, dtype=bool)
            for index in range(candidates.size):
                data = process.read(int(target_addresses[index]), len(needle))
                if data is not None and data[: len(needle)] == needle:
                    keep[index] = True
            candidates = candidates[keep]
        else:
            values, valid = read_numeric_values(
                process, target_addresses, field_type, cancel=cancel
            )
            keep = valid & (values == field.value)
            candidates = candidates[keep]

    # Drop candidates whose whole structure is not readable.
    if candidates.size:
        readable = np.zeros(candidates.size, dtype=bool)
        for index in range(candidates.size):
            _check_cancel(cancel)
            data = process.read(int(candidates[index]), span)
            readable[index] = data is not None and len(data) >= span
        candidates = candidates[readable]

    candidates = np.unique(candidates)
    if candidates.size > max_results:
        candidates = candidates[:max_results]
        truncated = True

    stats = StructureScanStats(
        bases=candidates,
        found=int(candidates.size),
        scanned_bytes=scanned,
        total_bytes=total_bytes,
        truncated=truncated,
        span=span,
    )
    stats.elapsed = time.monotonic() - started
    if progress:
        progress(total_bytes, total_bytes, int(candidates.size))
    return stats


# ``formula_scan`` and ``scan_structure`` are defined above as plain
# functions (they are long); attach them to Scanner so the GUI and tests can
# use ``scanner.formula_scan(...)`` like the other scan modes.
Scanner.formula_scan = formula_scan  # type: ignore[attr-defined]
Scanner.scan_structure = scan_structure  # type: ignore[attr-defined]


# ----------------------------------------------------------------------
# Multi-level pointer scan
# ----------------------------------------------------------------------

MAX_POINTER_SCAN_BYTES = 2 * 1024 * 1024 * 1024


def _scan_pointer_slots(
    process: memcore.Process,
    targets: np.ndarray,
    pointer_size: int,
    max_offset: int,
    max_matches: int,
    progress: Optional[ProgressCallback],
    cancel: Optional[CancelEvent],
) -> List[Tuple[int, int, int]]:
    """Find slots that hold ``target - offset`` for a target address.

    Returns ``(slot_address, target, offset)`` triples.
    """

    if targets.size == 0:
        return []
    dtype = np.uint64 if pointer_size == 8 else np.uint32
    targets = np.sort(np.unique(np.asarray(targets, dtype=np.uint64)))
    matches: List[Tuple[int, int, int]] = []
    total = 0
    scanned = 0

    for region in process.iter_regions():
        total += region.size
        start = align_up(region.base, pointer_size)
        length = (region.base + region.size - start) // pointer_size * pointer_size
        offset = 0
        while offset < length:
            _check_cancel(cancel)
            chunk_length = min(CHUNK_SIZE, length - offset)
            chunk_address = start + offset
            data = process.read(chunk_address, chunk_length)
            scanned += chunk_length
            if data:
                count = len(data) // pointer_size
                if count:
                    raw_values = np.frombuffer(data, dtype=dtype, count=count)
                    nonzero = np.flatnonzero(raw_values != 0)
                    if nonzero.size:
                        values = raw_values[nonzero].astype(np.uint64, copy=False)
                        indices = np.searchsorted(targets, values, side="left")
                        valid = indices < targets.size
                        if valid.any():
                            sel = np.flatnonzero(valid)
                            targets_at = targets[indices[sel]]
                            diffs = targets_at - values[sel]
                            good = (diffs >= 0) & (diffs <= max_offset)
                            if good.any():
                                for local in np.flatnonzero(good):
                                    value_index = int(nonzero[int(sel[local])])
                                    address = (
                                        chunk_address + value_index * pointer_size
                                    )
                                    matches.append(
                                        (
                                            address,
                                            int(targets_at[local]),
                                            int(diffs[local]),
                                        )
                                    )
                                    if len(matches) >= max_matches:
                                        return matches
            offset += chunk_length
            if progress:
                progress(scanned, total, len(matches))
    if progress:
        progress(max(scanned, total), max(scanned, total), len(matches))
    return matches


def find_pointers(
    process: memcore.Process,
    target_address: int,
    max_level: int = 4,
    max_offset: int = 0x1000,
    max_results: int = 200,
    max_matches_per_level: int = 20_000,
    max_nodes: int = 20_000,
    pointer_size: Optional[int] = None,
    allow_absolute_roots: bool = True,
    progress: Optional[ProgressCallback] = None,
    cancel: Optional[CancelEvent] = None,
) -> List[List[Any]]:
    """Find multi-level pointer chains that lead to *target_address*.

    Each returned chain looks like ``["game.exe+0x12345", 0x10, 0x20]``:
    read a pointer at ``game.exe+0x12345``, add ``0x10``, read again, add
    ``0x20`` — and you are at the target address. Chains whose root is not
    inside a module end with an absolute address string (``"0x..."``) when
    ``allow_absolute_roots`` is true.

    The scan is breadth-first over "who points here" relations and is capped
    by ``max_level`` (up to 6), ``max_results`` and node limits.
    """

    target_address = int(target_address)
    if target_address <= 0:
        raise ScanError("Некорректный адрес цели")
    max_level = max(1, min(int(max_level), 6))
    max_offset = max(0, int(max_offset))
    pointer_size = int(pointer_size or (4 if process.arch == "x86" else 8))
    if pointer_size not in (4, 8):
        raise ScanError("Размер указателя должен быть 4 или 8 байт")

    modules = process.modules(refresh=True)
    module_ranges = sorted((m.base, m.end, m) for m in modules)
    module_starts = [item[0] for item in module_ranges]

    def static_module(slot: int) -> Optional[memcore.ModuleInfo]:
        index = bisect.bisect_right(module_starts, slot) - 1
        if 0 <= index < len(module_ranges):
            base, end, module = module_ranges[index]
            if base <= slot < end:
                return module
        return None

    parents: Dict[int, List[Tuple[int, int]]] = {}
    frontier = [target_address]
    visited = {target_address}
    started = time.monotonic()

    for level in range(1, max_level + 1):
        _check_cancel(cancel)
        found = _scan_pointer_slots(
            process,
            np.asarray(sorted(frontier), dtype=np.uint64),
            pointer_size,
            max_offset,
            max_matches_per_level,
            progress,
            cancel,
        )
        if not found:
            break
        next_frontier: set = set()
        for slot, pointed_to, offset in found:
            parents.setdefault(pointed_to, [])
            entry = (slot, offset)
            if entry not in parents[pointed_to]:
                parents[pointed_to].append(entry)
            if slot not in visited:
                visited.add(slot)
                next_frontier.add(slot)
        if not next_frontier:
            break
        frontier = list(next_frontier)

    if not parents:
        return []

    chains: List[List[Any]] = []
    seen_chains: set = set()
    nodes = 0

    def walk(address: int, depth: int, suffix: List[int]) -> None:
        nonlocal nodes
        if len(chains) >= max_results or nodes >= max_nodes:
            return
        for slot, offset in parents.get(address, []):
            nodes += 1
            if nodes >= max_nodes:
                return
            chain_offsets = [offset] + suffix
            module = static_module(slot)
            if module is not None:
                chain = [f"{module.name}+0x{slot - module.base:X}"] + chain_offsets
                key = tuple(chain)
                if key not in seen_chains:
                    seen_chains.add(key)
                    chains.append(chain)
                    if len(chains) >= max_results:
                        return
            elif depth >= max_level:
                if allow_absolute_roots:
                    chain = [f"0x{slot:X}"] + chain_offsets
                    key = tuple(chain)
                    if key not in seen_chains:
                        seen_chains.add(key)
                        chains.append(chain)
                        if len(chains) >= max_results:
                            return
            else:
                walk(slot, depth + 1, chain_offsets)

    walk(target_address, 1, [])
    chains.sort(key=lambda chain: (len(chain), str(chain[0])))
    return chains


def format_pointer_chain(chain: List[Any]) -> str:
    """Return a human/CE-friendly string, e.g. ``game.exe+0x1234 +0x10``."""

    parts = [str(chain[0])]
    for offset in chain[1:]:
        parts.append(f"+0x{int(offset):X}")
    return " ".join(parts)


def pointer_chain_to_expression(chain: List[Any]) -> str:
    """Return a Cheat Engine-like expression: ``[[base+0x10]+0x20]``."""

    if not chain:
        return ""
    expression = str(chain[0])
    inner = expression
    for offset in chain[1:]:
        inner = f"[{inner}+0x{int(offset):X}]"
    return inner


# ----------------------------------------------------------------------
# Value reading (also used by the GUI for live refresh)
# ----------------------------------------------------------------------


def read_numeric_values(
    process: memcore.Process,
    addresses: np.ndarray,
    value_type: ValueType,
    progress: Optional[Callable[[int, int], None]] = None,
    cancel: Optional[CancelEvent] = None,
) -> Tuple[np.ndarray, np.ndarray]:
    """Read values at *addresses* in batches.

    Returns ``(values, valid_mask)``. Addresses are allowed to be unsorted.
    """

    addresses = np.asarray(addresses, dtype=np.uint64)
    count = int(addresses.size)
    values = np.zeros(count, dtype=value_type.dtype)
    valid = np.zeros(count, dtype=bool)
    if count == 0:
        return values, valid

    size = value_type.size
    dtype = value_type.dtype
    order = np.argsort(addresses, kind="stable")
    sorted_addresses = addresses[order]
    index = 0

    while index < count:
        _check_cancel(cancel)
        base = int(sorted_addresses[index])
        end_index = index
        while end_index + 1 < count:
            next_address = int(sorted_addresses[end_index + 1])
            if next_address - int(sorted_addresses[end_index]) > CLUSTER_GAP:
                break
            if next_address + size - base > MAX_CLUSTER_SPAN:
                break
            end_index += 1

        block_start = base - (base % size)
        block_end = int(sorted_addresses[end_index]) + size
        block_length = block_end - block_start
        data = process.read(block_start, block_length)

        if data:
            available = len(data) // size
            if available:
                array = np.frombuffer(data, dtype=dtype, count=available)
                slice_addresses = sorted_addresses[index : end_index + 1]
                offsets = (
                    slice_addresses - np.uint64(block_start)
                ) // np.uint64(size)
                aligned = (slice_addresses % np.uint64(size)) == 0
                in_range = offsets < np.uint64(available)
                good = aligned & in_range
                if good.any():
                    local = np.flatnonzero(good)
                    target = order[index + local]
                    values[target] = array[offsets[local].astype(np.intp)]
                    valid[target] = True

        if progress:
            progress(end_index + 1, count)
        index = end_index + 1

    # Rare fallback for unaligned or partially readable addresses.
    missing = np.flatnonzero(~valid)
    for position in missing:
        _check_cancel(cancel)
        address = int(addresses[position])
        data = process.read(address, size)
        if data and len(data) >= size:
            values[position] = struct.unpack(
                value_type.struct_fmt, data[:size]
            )[0]
            valid[position] = True

    return values, valid


def read_string_values(
    process: memcore.Process,
    addresses: np.ndarray,
    lengths: List[int],
    cancel: Optional[CancelEvent] = None,
) -> List[Optional[bytes]]:
    result: List[Optional[bytes]] = []
    for address, length in zip(addresses, lengths):
        _check_cancel(cancel)
        data = process.read(int(address), max(1, int(length)))
        result.append(data[:length] if data is not None else None)
    return result
