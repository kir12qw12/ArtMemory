"""Supported value types, parsing and formatting helpers."""

from __future__ import annotations

import struct
from dataclasses import dataclass
from typing import Any, Dict, List, Optional, Union

import numpy as np


@dataclass(frozen=True)
class ValueType:
    key: str
    label: str
    size: int
    kind: str  # "int" | "uint" | "float" | "string"
    dtype: Optional[np.dtype] = None
    struct_fmt: Optional[str] = None

    @property
    def is_numeric(self) -> bool:
        return self.kind != "string"

    @property
    def is_string(self) -> bool:
        return self.kind == "string"


def _t(key: str, label: str, size: int, kind: str, dtype: str, fmt: str) -> ValueType:
    return ValueType(key, label, size, kind, np.dtype(dtype), fmt)


VALUE_TYPES: List[ValueType] = [
    _t("int32", "4 байта (Int32)", 4, "int", "<i4", "<i"),
    _t("int64", "8 байт (Int64)", 8, "int", "<i8", "<q"),
    _t("int16", "2 байта (Int16)", 2, "int", "<i2", "<h"),
    _t("int8", "1 байт (Int8)", 1, "int", "<i1", "<b"),
    _t("uint32", "4 байта (UInt32)", 4, "uint", "<u4", "<I"),
    _t("uint64", "8 байт (UInt64)", 8, "uint", "<u8", "<Q"),
    _t("uint16", "2 байта (UInt16)", 2, "uint", "<u2", "<H"),
    _t("uint8", "1 байт (UInt8)", 1, "uint", "<u1", "<B"),
    _t("float32", "Float (4 байта)", 4, "float", "<f4", "<f"),
    _t("float64", "Double (8 байт)", 8, "float", "<f8", "<d"),
    ValueType("string", "Строка (UTF-8)", 1, "string"),
]

TYPE_BY_KEY: Dict[str, ValueType] = {t.key: t for t in VALUE_TYPES}
TYPE_BY_LABEL: Dict[str, ValueType] = {t.label: t for t in VALUE_TYPES}

DEFAULT_TYPE = "int32"
DEFAULT_LABEL = TYPE_BY_KEY[DEFAULT_TYPE].label


def parse_value(type_key: str, text: str) -> Any:
    """Parse user input into a Python value (bytes for strings)."""

    value_type = TYPE_BY_KEY.get(type_key)
    if value_type is None:
        raise ValueError(f"Неизвестный тип значения: {type_key}")

    text = text.strip()
    if not text:
        raise ValueError("Введите значение")

    if value_type.is_string:
        data = text.encode("utf-8")
        if not data:
            raise ValueError("Пустая строка")
        return data

    if value_type.kind in ("int", "uint"):
        try:
            number = int(text, 16) if text.lower().startswith(("0x", "-0x")) else int(text, 10)
        except ValueError as exc:
            raise ValueError("Введите целое число (например 100 или 0x64)") from exc
        info = np.iinfo(value_type.dtype)
        if number < int(info.min) or number > int(info.max):
            raise ValueError(
                f"Число вне диапазона для {value_type.label}: "
                f"{int(info.min)}..{int(info.max)}"
            )
        return number

    # float
    try:
        number = float(text.replace(",", "."))
    except ValueError as exc:
        raise ValueError("Введите число с плавающей точкой") from exc
    if not np.isfinite(number):
        raise ValueError("Значение должно быть конечным числом")
    return number


def encode_value(type_key: str, value: Any) -> bytes:
    """Encode a value into raw little-endian bytes."""

    value_type = TYPE_BY_KEY[type_key]
    if value_type.is_string:
        if isinstance(value, bytes):
            return value
        return str(value).encode("utf-8")
    try:
        return struct.pack(value_type.struct_fmt, value)
    except (struct.error, OverflowError) as exc:
        raise ValueError(f"Не удалось записать значение: {exc}") from exc


def decode_value(type_key: str, data: bytes) -> Any:
    """Decode raw bytes into a Python value."""

    value_type = TYPE_BY_KEY[type_key]
    if value_type.is_string:
        return bytes(data)
    if len(data) < value_type.size:
        raise ValueError("Недостаточно данных")
    return struct.unpack(value_type.struct_fmt, data[: value_type.size])[0]


def format_value(type_key: str, value: Any, max_string: int = 80) -> str:
    """Human friendly representation for the results table."""

    value_type = TYPE_BY_KEY[type_key]
    if value is None:
        return "—"
    if value_type.is_string:
        if isinstance(value, str):
            text = value
        else:
            text = bytes(value).decode("utf-8", errors="replace")
        text = text.replace("\r", "\\r").replace("\n", "\\n").replace("\t", " ")
        if len(text) > max_string:
            text = text[:max_string] + "…"
        return text
    if value_type.kind == "float":
        number = float(value)
        if not np.isfinite(number):
            return str(number)
        if value_type.key == "float32":
            return f"{number:.7g}"
        return f"{number:.12g}"
    return str(int(value))


def cast_to_type(type_key: str, value: Any) -> Any:
    """Cast a decoded value back to the exact numpy/Python type."""

    value_type = TYPE_BY_KEY[type_key]
    if value_type.is_string:
        return bytes(value)
    if value_type.kind == "float":
        return float(value)
    return int(value)


def align_up(address: int, alignment: int) -> int:
    if alignment <= 1:
        return address
    return (address + alignment - 1) // alignment * alignment
