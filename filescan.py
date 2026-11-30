"""Scanning and editing values inside binary save files.

Works on any regular file (game saves such as ``.sav`` / ``.dat``, but also
plain binaries). The scanner reads the file in chunks, so it does not load
gigabytes into RAM. Edited values are written back with an optional ``.bak``
backup.
"""

from __future__ import annotations

import os
import shutil
import time
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Optional, Tuple

import numpy as np

from valuetypes import TYPE_BY_KEY, ValueType, decode_value, encode_value, format_value

FILE_CHUNK = 16 * 1024 * 1024
DEFAULT_MAX_RESULTS = 1_000_000

ProgressCallback = Callable[[int, int, int], None]
CancelEvent = Any


class FileScanError(RuntimeError):
    pass


class FileScanCancelled(RuntimeError):
    pass


@dataclass
class FileMatch:
    offset: int
    value: Any
    type_key: str

    @property
    def formatted(self) -> str:
        return format_value(self.type_key, self.value)


@dataclass
class FileScanStats:
    matches: List[FileMatch] = field(default_factory=list)
    scanned_bytes: int = 0
    total_bytes: int = 0
    elapsed: float = 0.0
    truncated: bool = False


def _check_cancel(cancel: Optional[CancelEvent]) -> None:
    if cancel is not None and cancel.is_set():
        raise FileScanCancelled()


def _file_size(path: str) -> int:
    try:
        return os.path.getsize(path)
    except OSError as exc:
        raise FileScanError(f"Не удалось прочитать файл: {exc}") from exc


def scan_file(
    path: str,
    type_key: str,
    mode: str,
    value: Optional[Any] = None,
    minimum: Optional[Any] = None,
    maximum: Optional[Any] = None,
    alignment: int = 1,
    max_results: int = DEFAULT_MAX_RESULTS,
    progress: Optional[ProgressCallback] = None,
    cancel: Optional[CancelEvent] = None,
) -> FileScanStats:
    """Search a file for a numeric value or a UTF-8 string.

    Offsets are absolute positions from the beginning of the file.
    ``alignment=1`` checks every byte, ``4`` only offsets divisible by 4, etc.
    """

    value_type = TYPE_BY_KEY.get(type_key)
    if value_type is None:
        raise FileScanError(f"Неизвестный тип значения: {type_key}")
    if mode not in ("exact", "between"):
        raise FileScanError("Поиск в файле поддерживает «Точное значение» и «В диапазоне»")
    if value_type.is_string and mode != "exact":
        raise FileScanError("Для строк доступен только точный поиск")
    if mode == "exact" and value is None:
        raise FileScanError("Введите значение для поиска")
    if mode == "between" and (minimum is None or maximum is None):
        raise FileScanError("Введите минимальное и максимальное значение")
    if mode == "between" and minimum > maximum:
        raise FileScanError("Минимум не может быть больше максимума")

    if not os.path.isfile(path):
        raise FileScanError(f"Файл не найден: {path}")

    started = time.monotonic()
    total = _file_size(path)
    alignment = max(1, int(alignment or 1))
    stats = FileScanStats(total_bytes=total)

    if value_type.is_string:
        stats.matches = _scan_string(
            path, bytes(value), max_results, progress, cancel, stats
        )
        stats.elapsed = time.monotonic() - started
        return stats

    size = value_type.size
    dtype = value_type.dtype
    matches: List[FileMatch] = []
    scanned = 0

    try:
        with open(path, "rb") as handle:
            base = 0
            while base < total:
                _check_cancel(cancel)
                chunk_len = min(FILE_CHUNK, total - base)
                # Read a little further so windows crossing the chunk edge work.
                handle.seek(base)
                data = handle.read(chunk_len + size - 1)
                usable = len(data)
                if usable < size:
                    break

                for phase in range(size):
                    if phase >= usable:
                        break
                    count = (usable - phase) // size
                    if count <= 0:
                        continue
                    array = np.frombuffer(
                        data, dtype=dtype, count=count, offset=phase
                    )
                    offsets = phase + np.arange(count, dtype=np.int64) * size
                    if alignment > 1:
                        keep = (offsets % alignment) == 0
                        if not keep.any():
                            continue
                        array = array[keep]
                        offsets = offsets[keep]
                    # Only positions whose value starts inside this chunk.
                    inside = offsets < chunk_len
                    if not inside.all():
                        array = array[inside]
                        offsets = offsets[inside]
                    if array.size == 0:
                        continue

                    if mode == "exact":
                        mask = array == value
                    else:
                        mask = (array >= minimum) & (array <= maximum)
                    indices = np.flatnonzero(mask)
                    if indices.size == 0:
                        continue

                    remaining = max_results - len(matches)
                    if indices.size > remaining:
                        indices = indices[:remaining]
                        stats.truncated = True
                    for index in indices:
                        offset = base + int(offsets[index])
                        raw = data[
                            int(offsets[index]) : int(offsets[index]) + size
                        ]
                        try:
                            decoded = decode_value(type_key, raw)
                        except Exception:
                            decoded = array[index].item()
                        matches.append(FileMatch(offset, decoded, type_key))
                    if len(matches) >= max_results:
                        stats.truncated = True
                        break

                scanned += chunk_len
                if progress:
                    progress(scanned, total, len(matches))
                base += chunk_len
                if len(matches) >= max_results:
                    break
    except OSError as exc:
        raise FileScanError(f"Ошибка чтения файла: {exc}") from exc

    stats.matches = matches
    stats.scanned_bytes = scanned
    stats.elapsed = time.monotonic() - started
    if progress:
        progress(total, total, len(matches))
    return stats


def _scan_string(
    path: str,
    needle: bytes,
    max_results: int,
    progress: Optional[ProgressCallback],
    cancel: Optional[CancelEvent],
    stats: FileScanStats,
) -> List[FileMatch]:
    if not needle:
        raise FileScanError("Введите непустую строку")
    extra = len(needle) - 1
    matches: List[FileMatch] = []
    total = stats.total_bytes
    scanned = 0
    try:
        with open(path, "rb") as handle:
            base = 0
            while base < total:
                _check_cancel(cancel)
                chunk_len = min(FILE_CHUNK, total - base)
                handle.seek(base)
                data = handle.read(chunk_len + extra)
                if not data:
                    break
                position = 0
                while True:
                    position = data.find(needle, position)
                    if position < 0:
                        break
                    if position < chunk_len:
                        matches.append(
                            FileMatch(base + position, needle, "string")
                        )
                        if len(matches) >= max_results:
                            stats.truncated = True
                            break
                    position += 1
                scanned += chunk_len
                if progress:
                    progress(scanned, total, len(matches))
                base += chunk_len
                if stats.truncated:
                    break
    except OSError as exc:
        raise FileScanError(f"Ошибка чтения файла: {exc}") from exc
    stats.scanned_bytes = scanned
    return matches


def read_file_value(path: str, offset: int, type_key: str) -> Any:
    value_type = TYPE_BY_KEY.get(type_key)
    if value_type is None:
        raise FileScanError(f"Неизвестный тип значения: {type_key}")
    size = value_type.size
    if offset < 0:
        raise FileScanError("Отрицательное смещение")
    try:
        with open(path, "rb") as handle:
            handle.seek(offset)
            data = handle.read(size)
    except OSError as exc:
        raise FileScanError(f"Не удалось прочитать файл: {exc}") from exc
    if len(data) < size:
        raise FileScanError("Значение выходит за конец файла")
    return decode_value(type_key, data)


def preview_bytes(path: str, offset: int, size: int = 24) -> str:
    try:
        with open(path, "rb") as handle:
            handle.seek(max(0, offset))
            data = handle.read(size)
    except OSError:
        return ""
    return data.hex(" ")


def write_file_values(
    path: str,
    changes: Dict[int, Tuple[str, Any]],
    make_backup: bool = True,
) -> Tuple[str, Optional[str]]:
    """Write ``{offset: (type_key, value)}`` into *path*.

    Returns ``(written_count_text, backup_path)``. A single ``.bak`` copy is
    created before the first modification (it is not overwritten on later
    saves, so it always keeps the original file).
    """

    if not changes:
        raise FileScanError("Нет изменений для записи")
    if not os.path.isfile(path):
        raise FileScanError(f"Файл не найден: {path}")

    prepared: List[Tuple[int, bytes]] = []
    for offset, (type_key, value) in sorted(changes.items()):
        value_type = TYPE_BY_KEY.get(type_key)
        if value_type is None:
            raise FileScanError(f"Неизвестный тип значения: {type_key}")
        if offset < 0:
            raise FileScanError("Отрицательное смещение")
        try:
            data = encode_value(type_key, value)
        except ValueError as exc:
            raise FileScanError(str(exc)) from exc
        if not value_type.is_string and len(data) != value_type.size:
            raise FileScanError("Неверный размер значения")
        prepared.append((offset, data))

    file_size = _file_size(path)
    for offset, data in prepared:
        if offset + len(data) > file_size:
            raise FileScanError(
                f"Значение по смещению 0x{offset:X} выходит за конец файла"
            )

    backup_path: Optional[str] = None
    if make_backup:
        candidate = path + ".bak"
        if not os.path.exists(candidate):
            try:
                shutil.copy2(path, candidate)
                backup_path = candidate
            except OSError as exc:
                raise FileScanError(f"Не удалось создать резервную копию: {exc}") from exc
        else:
            backup_path = candidate

    try:
        with open(path, "r+b") as handle:
            for offset, data in prepared:
                handle.seek(offset)
                handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
    except OSError as exc:
        raise FileScanError(f"Ошибка записи файла: {exc}") from exc

    return f"{len(prepared)}", backup_path
