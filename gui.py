"""ArtMemory — ArtMoney-like memory scanner GUI built with CustomTkinter."""

from __future__ import annotations

import json
import os
import queue
import threading
import time
import tkinter as tk
from dataclasses import dataclass
from tkinter import filedialog, messagebox, ttk
from typing import Any, Callable, Dict, List, Optional, Tuple

import base64
import numpy as np
import customtkinter as ctk

import debugger
import filescan
import formula as formula_engine
import memcore
import scanner as scan_engine
import stealth
from scanner import (
    ScanCancelled,
    Scanner,
    ScanStats,
    StructFieldSpec,
    find_pointers,
    format_pointer_chain,
    pointer_chain_to_expression,
    read_numeric_values,
    read_string_values,
)
from valuetypes import (
    DEFAULT_LABEL,
    TYPE_BY_KEY,
    TYPE_BY_LABEL,
    VALUE_TYPES,
    cast_to_type,
    decode_value,
    encode_value,
    format_value,
    parse_value,
)

APP_TITLE = "ArtMemory — сканер памяти"
PAGE_SIZE = 200
REFRESH_MS = 800
FREEZE_INTERVAL = 0.12
HISTORY_LIMIT = 5
HISTORY_MAX_BYTES = 256 * 1024 * 1024

MODE_ORDER = [
    ("exact", "Точное значение"),
    ("between", "В диапазоне"),
    ("unknown", "Неизвестное значение"),
    ("changed", "Изменилось"),
    ("unchanged", "Не изменилось"),
    ("increased", "Увеличилось"),
    ("decreased", "Уменьшилось"),
]
MODE_BY_LABEL = {label: key for key, label in MODE_ORDER}
LABEL_BY_MODE = {key: label for key, label in MODE_ORDER}

ALIGNMENT_ORDER = [
    ("Авто", 0),
    ("1", 1),
    ("2", 2),
    ("4", 4),
    ("8", 8),
]
ALIGNMENT_BY_LABEL = {label: value for label, value in ALIGNMENT_ORDER}

FONT = ("Segoe UI", 13)
FONT_SMALL = ("Segoe UI", 11)
FONT_BOLD = ("Segoe UI", 13, "bold")
FONT_TITLE = ("Segoe UI", 20, "bold")

COLOR_MUTED = "#8b98a8"
COLOR_ACCENT = "#1f6aa5"
COLOR_DANGER = "#8a3030"
COLOR_WARN = "#c9a227"


@dataclass
class SavedEntry:
    address: int
    type_key: str
    value: Any
    note: str = ""


@dataclass
class FrozenValue:
    type_key: str
    value: Any
    origin: str  # "scan" | "saved"
    failures: int = 0


# ---------------------------------------------------------------------------
# Address editor dialog
# ---------------------------------------------------------------------------


class AddressDialog(ctk.CTkToplevel):
    def __init__(
        self,
        master: "App",
        title: str,
        process: Optional[memcore.Process],
        type_keys: List[str],
        on_submit: Callable[[int, str, str, bool, str], None],
        *,
        address: Optional[int] = None,
        type_key: Optional[str] = None,
        value_text: str = "",
        frozen: bool = False,
        address_locked: bool = False,
        type_locked: bool = False,
        show_note: bool = False,
        note: str = "",
        allow_read: bool = True,
        show_freeze: bool = True,
    ):
        super().__init__(master)
        self.process = process
        self.on_submit = on_submit
        self.show_note = show_note
        self.allow_read = allow_read and process is not None and process.alive
        self._type_by_label = {
            TYPE_BY_KEY[key].label: key for key in type_keys if key in TYPE_BY_KEY
        }

        self.title(title)
        self.resizable(False, False)
        self.transient(master)
        self.grab_set()
        self.grid_columnconfigure(1, weight=1)

        height = 420 if show_note else 370
        self.geometry(f"540x{height}")
        self.after(60, self._center_over_master)

        pad = {"padx": 14, "pady": 8}
        row = 0

        ctk.CTkLabel(self, text="Адрес (hex)", font=FONT).grid(
            row=row, column=0, sticky="w", **pad
        )
        self.address_entry = ctk.CTkEntry(self, font=FONT, placeholder_text="0x7FF6...")
        self.address_entry.grid(row=row, column=1, sticky="ew", padx=(0, 14), pady=8)
        if address is not None:
            self.address_entry.insert(0, f"0x{address:X}")
        if address_locked:
            self.address_entry.configure(state="disabled")
        row += 1

        ctk.CTkLabel(self, text="Тип", font=FONT).grid(
            row=row, column=0, sticky="w", **pad
        )
        labels = list(self._type_by_label.keys())
        label = TYPE_BY_KEY[type_key].label if type_key in TYPE_BY_KEY else labels[0]
        self.type_menu = ctk.CTkOptionMenu(
            self,
            values=labels,
            font=FONT,
            command=self._on_type_change,
        )
        self.type_menu.set(label)
        self.type_menu.grid(row=row, column=1, sticky="ew", padx=(0, 14), pady=8)
        if type_locked or len(labels) == 1:
            self.type_menu.configure(state="disabled")
        row += 1

        ctk.CTkLabel(self, text="Значение", font=FONT).grid(
            row=row, column=0, sticky="w", **pad
        )
        self.value_entry = ctk.CTkEntry(self, font=FONT)
        self.value_entry.grid(row=row, column=1, sticky="ew", padx=(0, 14), pady=8)
        if value_text:
            self.value_entry.insert(0, value_text)
        row += 1

        self.read_button = ctk.CTkButton(
            self,
            text="Прочитать из памяти",
            font=FONT,
            width=180,
            command=self._read_current,
            state="normal" if self.allow_read else "disabled",
        )
        self.read_button.grid(row=row, column=1, sticky="e", padx=(0, 14), pady=(0, 4))
        row += 1

        self.freeze_switch: Optional[ctk.CTkSwitch] = None
        if show_freeze:
            self.freeze_switch = ctk.CTkSwitch(
                self, text="Заморозить (постоянно записывать)", font=FONT
            )
            self.freeze_switch.grid(
                row=row, column=0, columnspan=2, sticky="w", padx=14, pady=8
            )
            if frozen:
                self.freeze_switch.select()
            row += 1

        self.note_entry: Optional[ctk.CTkEntry] = None
        if show_note:
            ctk.CTkLabel(self, text="Комментарий", font=FONT).grid(
                row=row, column=0, sticky="w", **pad
            )
            self.note_entry = ctk.CTkEntry(self, font=FONT)
            self.note_entry.grid(
                row=row, column=1, sticky="ew", padx=(0, 14), pady=8
            )
            if note:
                self.note_entry.insert(0, note)
            row += 1

        hint = ctk.CTkLabel(
            self,
            text="Адрес вводится в шестнадцатеричном виде. "
            "Пустое значение при добавлении = прочитать текущее из памяти.",
            font=FONT_SMALL,
            text_color=COLOR_MUTED,
            justify="left",
            wraplength=500,
        )
        hint.grid(row=row, column=0, columnspan=2, sticky="w", padx=14, pady=(0, 4))
        row += 1

        buttons = ctk.CTkFrame(self, fg_color="transparent")
        buttons.grid(row=row, column=0, columnspan=2, sticky="e", padx=14, pady=12)
        ctk.CTkButton(
            buttons, text="Отмена", font=FONT, width=110, command=self.destroy
        ).pack(side="left", padx=4)
        ctk.CTkButton(
            buttons, text="OK", font=FONT, width=110, command=self._ok
        ).pack(side="left", padx=4)

        self._on_type_change(self.type_menu.get())
        self.bind("<Return>", lambda _e: self._ok())
        self.bind("<Escape>", lambda _e: self.destroy())

    # ------------------------------------------------------------------

    def _center_over_master(self) -> None:
        try:
            self.update_idletasks()
            master = self.master
            x = master.winfo_rootx() + max(0, (master.winfo_width() - self.winfo_width()) // 2)
            y = master.winfo_rooty() + max(0, (master.winfo_height() - self.winfo_height()) // 2)
            self.geometry(f"+{x}+{y}")
        except Exception:
            pass

    def _selected_type_key(self) -> str:
        return self._type_by_label[self.type_menu.get()]

    def _on_type_change(self, _label: str) -> None:
        value_type = TYPE_BY_KEY[self._selected_type_key()]
        if self.freeze_switch is not None:
            if value_type.is_string:
                if self.freeze_switch.get():
                    self.freeze_switch.deselect()
                self.freeze_switch.configure(state="disabled")
            else:
                self.freeze_switch.configure(state="normal")

    def _parse_address(self) -> int:
        text = self.address_entry.get().strip().lower()
        if text.startswith("0x"):
            text = text[2:]
        if not text:
            raise ValueError("Введите адрес")
        try:
            address = int(text, 16)
        except ValueError as exc:
            raise ValueError("Некорректный hex-адрес") from exc
        if address <= 0 or address > 0x7FFFFFFFFFFF:
            raise ValueError("Адрес вне допустимого диапазона")
        return address

    def _read_current(self) -> None:
        try:
            address = self._parse_address()
            type_key = self._selected_type_key()
            value_type = TYPE_BY_KEY[type_key]
            if self.process is None or not self.process.alive:
                raise ValueError("Процесс не открыт")
            if value_type.is_string:
                data = self.process.read(address, 256)
                if data is None:
                    raise ValueError("Не удалось прочитать память по этому адресу")
                text = data.split(b"\x00", 1)[0].decode("utf-8", errors="replace")
            else:
                data = self.process.read(address, value_type.size)
                if data is None or len(data) < value_type.size:
                    raise ValueError("Не удалось прочитать память по этому адресу")
                value = decode_value(type_key, data)
                if value_type.kind == "float":
                    text = repr(float(value))
                else:
                    text = format_value(type_key, value, max_string=200)
        except Exception as exc:
            messagebox.showerror("Ошибка чтения", str(exc), parent=self)
            return
        self.value_entry.delete(0, "end")
        self.value_entry.insert(0, text)

    def _ok(self) -> None:
        try:
            address = self._parse_address()
            type_key = self._selected_type_key()
            value_text = self.value_entry.get()
            frozen = bool(self.freeze_switch.get()) if self.freeze_switch else False
            note = self.note_entry.get() if self.note_entry else ""
        except Exception as exc:
            messagebox.showerror("Ошибка", str(exc), parent=self)
            return
        try:
            self.on_submit(address, type_key, value_text, frozen, note)
        except Exception as exc:
            messagebox.showerror("Ошибка", str(exc), parent=self)
            return
        self.destroy()


# ---------------------------------------------------------------------------
# Main window
# ---------------------------------------------------------------------------


def _center_over(widget: tk.Misc, master: tk.Misc) -> None:
    try:
        widget.update_idletasks()
        x = master.winfo_rootx() + max(0, (master.winfo_width() - widget.winfo_width()) // 2)
        y = master.winfo_rooty() + max(0, (master.winfo_height() - widget.winfo_height()) // 3)
        widget.geometry(f"+{x}+{y}")
    except Exception:
        pass


class SimpleValueDialog(ctk.CTkToplevel):
    """Small one-field editor (used by the file scanner)."""

    def __init__(
        self,
        master: "App",
        title: str,
        type_label: str,
        value_text: str,
        on_submit: Callable[[str], None],
        hint: str = "",
    ) -> None:
        super().__init__(master)
        self.on_submit = on_submit
        self.title(title)
        self.resizable(False, False)
        self.transient(master)
        self.grab_set()
        self.geometry("480x230")
        self.after(60, lambda: _center_over(self, master))
        self.grid_columnconfigure(1, weight=1)

        ctk.CTkLabel(self, text="Тип", font=FONT).grid(
            row=0, column=0, sticky="w", padx=14, pady=(18, 8)
        )
        ctk.CTkLabel(
            self, text=type_label, font=FONT_BOLD, text_color=COLOR_MUTED
        ).grid(row=0, column=1, sticky="w", padx=(0, 14), pady=(18, 8))

        ctk.CTkLabel(self, text="Значение", font=FONT).grid(
            row=1, column=0, sticky="w", padx=14, pady=8
        )
        self.value_entry = ctk.CTkEntry(self, font=FONT)
        self.value_entry.grid(row=1, column=1, sticky="ew", padx=(0, 14), pady=8)
        self.value_entry.insert(0, value_text)

        if hint:
            ctk.CTkLabel(
                self,
                text=hint,
                font=FONT_SMALL,
                text_color=COLOR_MUTED,
                justify="left",
                wraplength=430,
            ).grid(row=2, column=0, columnspan=2, sticky="w", padx=14, pady=4)

        buttons = ctk.CTkFrame(self, fg_color="transparent")
        buttons.grid(row=3, column=0, columnspan=2, sticky="e", padx=14, pady=14)
        ctk.CTkButton(
            buttons, text="Отмена", font=FONT, width=100, command=self.destroy
        ).pack(side="left", padx=4)
        ctk.CTkButton(
            buttons, text="OK", font=FONT_BOLD, width=110, command=self._ok
        ).pack(side="left", padx=4)
        self.bind("<Return>", lambda _e: self._ok())
        self.bind("<Escape>", lambda _e: self.destroy())

    def _ok(self) -> None:
        try:
            self.on_submit(self.value_entry.get())
        except Exception as exc:
            messagebox.showerror("Ошибка", str(exc), parent=self)
            return
        self.destroy()


class FormulaDialog(ctk.CTkToplevel):
    """Formula input for the formula scan."""

    EXAMPLES = [
        "x * 2 == 100",
        "x + 10 == 500",
        "x + y == 50",
        "x > y",
        "x == 1000 and y < 10",
    ]

    def __init__(
        self,
        master: "App",
        type_label: str,
        on_submit: Callable[[str, int], None],
    ) -> None:
        super().__init__(master)
        self.on_submit = on_submit
        self.title("Поиск по формуле")
        self.resizable(False, False)
        self.transient(master)
        self.grab_set()
        self.geometry("560x430")
        self.after(60, lambda: _center_over(self, master))
        self.grid_columnconfigure(1, weight=1)

        ctk.CTkLabel(
            self,
            text=f"Тип значений: {type_label}",
            font=FONT_BOLD,
            anchor="w",
        ).grid(row=0, column=0, columnspan=2, sticky="w", padx=14, pady=(16, 4))

        ctk.CTkLabel(
            self,
            text=(
                "x — проверяемое значение.\n"
                "y — значение по адресу x + смещение (второе поле).\n"
                "Формула должна давать «истина» для нужных адресов."
            ),
            font=FONT_SMALL,
            text_color=COLOR_MUTED,
            justify="left",
            wraplength=520,
        ).grid(row=1, column=0, columnspan=2, sticky="w", padx=14, pady=(0, 8))

        ctk.CTkLabel(self, text="Формула", font=FONT).grid(
            row=2, column=0, sticky="w", padx=14, pady=8
        )
        self.formula_entry = ctk.CTkEntry(
            self, font=("Consolas", 13), placeholder_text="x * 2 == 100"
        )
        self.formula_entry.grid(row=2, column=1, sticky="ew", padx=(0, 14), pady=8)
        self.formula_entry.insert(0, "x * 2 == 100")

        ctk.CTkLabel(self, text="Смещение y", font=FONT).grid(
            row=3, column=0, sticky="w", padx=14, pady=8
        )
        y_frame = ctk.CTkFrame(self, fg_color="transparent")
        y_frame.grid(row=3, column=1, sticky="w", padx=(0, 14), pady=8)
        self.y_entry = ctk.CTkEntry(y_frame, font=FONT, width=110)
        self.y_entry.insert(0, "4")
        self.y_entry.pack(side="left")
        ctk.CTkLabel(
            y_frame,
            text=" байт (0x80 = 128, если y дальше в структуре)",
            font=FONT_SMALL,
            text_color=COLOR_MUTED,
        ).pack(side="left")

        examples = ctk.CTkFrame(self, fg_color="transparent")
        examples.grid(row=4, column=0, columnspan=2, sticky="w", padx=14, pady=(2, 0))
        ctk.CTkLabel(
            examples, text="Примеры:", font=FONT_SMALL, text_color=COLOR_MUTED
        ).pack(side="left", padx=(0, 6))
        for example in self.EXAMPLES:
            ctk.CTkButton(
                examples,
                text=example,
                font=("Consolas", 10),
                width=110,
                height=24,
                fg_color="#333a43",
                command=lambda value=example: self._use_example(value),
            ).pack(side="left", padx=2)

        self.error_label = ctk.CTkLabel(
            self,
            text="",
            font=FONT_SMALL,
            text_color="#e08b8b",
            justify="left",
            wraplength=510,
            anchor="w",
        )
        self.error_label.grid(
            row=5, column=0, columnspan=2, sticky="w", padx=14, pady=(8, 0)
        )

        buttons = ctk.CTkFrame(self, fg_color="transparent")
        buttons.grid(row=6, column=0, columnspan=2, sticky="e", padx=14, pady=14)
        ctk.CTkButton(
            buttons, text="Отмена", font=FONT, width=100, command=self.destroy
        ).pack(side="left", padx=4)
        ctk.CTkButton(
            buttons, text="Сканировать", font=FONT_BOLD, width=140, command=self._ok
        ).pack(side="left", padx=4)
        self.bind("<Return>", lambda _e: self._ok())
        self.bind("<Escape>", lambda _e: self.destroy())

    def _use_example(self, value: str) -> None:
        self.formula_entry.delete(0, "end")
        self.formula_entry.insert(0, value)

    def _ok(self) -> None:
        expression = self.formula_entry.get().strip()
        try:
            formula_engine.validate_formula(expression)
            y_text = self.y_entry.get().strip()
            y_offset = int(y_text, 16) if y_text.lower().startswith("0x") else int(y_text)
            if y_offset < 0:
                raise ValueError("Смещение y не может быть отрицательным")
        except Exception as exc:
            self.error_label.configure(text=str(exc))
            return
        self.on_submit(expression, y_offset)
        self.destroy()


class PointerDialog(ctk.CTkToplevel):
    """Pointer scan settings."""

    def __init__(
        self,
        master: "App",
        address: int,
        on_submit: Callable[[int, int, int], None],
    ) -> None:
        super().__init__(master)
        self.on_submit = on_submit
        self.title("Поиск указателей")
        self.resizable(False, False)
        self.transient(master)
        self.grab_set()
        self.geometry("520x320")
        self.after(60, lambda: _center_over(self, master))
        self.grid_columnconfigure(1, weight=1)

        ctk.CTkLabel(
            self, text=f"Целевой адрес: 0x{address:X}", font=FONT_BOLD
        ).grid(row=0, column=0, columnspan=2, sticky="w", padx=14, pady=(16, 8))

        ctk.CTkLabel(self, text="Уровней", font=FONT).grid(
            row=1, column=0, sticky="w", padx=14, pady=8
        )
        self.level_menu = ctk.CTkOptionMenu(
            self, values=[str(i) for i in range(1, 7)], font=FONT
        )
        self.level_menu.set("4")
        self.level_menu.grid(row=1, column=1, sticky="w", padx=(0, 14), pady=8)

        ctk.CTkLabel(self, text="Макс. смещение", font=FONT).grid(
            row=2, column=0, sticky="w", padx=14, pady=8
        )
        self.offset_entry = ctk.CTkEntry(self, font=FONT)
        self.offset_entry.insert(0, "1000")
        self.offset_entry.grid(row=2, column=1, sticky="ew", padx=(0, 14), pady=8)

        ctk.CTkLabel(self, text="Макс. цепочек", font=FONT).grid(
            row=3, column=0, sticky="w", padx=14, pady=8
        )
        self.results_entry = ctk.CTkEntry(self, font=FONT)
        self.results_entry.insert(0, "200")
        self.results_entry.grid(row=3, column=1, sticky="ew", padx=(0, 14), pady=8)

        ctk.CTkLabel(
            self,
            text=(
                "Поиск читает память несколько раз и может занять несколько "
                "секунд. Смещение — допуск в байтах: ищутся указатели на "
                "target − смещение (0x1000 покрывает поля структур)."
            ),
            font=FONT_SMALL,
            text_color=COLOR_MUTED,
            justify="left",
            wraplength=470,
        ).grid(row=4, column=0, columnspan=2, sticky="w", padx=14, pady=6)

        buttons = ctk.CTkFrame(self, fg_color="transparent")
        buttons.grid(row=5, column=0, columnspan=2, sticky="e", padx=14, pady=14)
        ctk.CTkButton(
            buttons, text="Отмена", font=FONT, width=100, command=self.destroy
        ).pack(side="left", padx=4)
        ctk.CTkButton(
            buttons, text="Искать", font=FONT_BOLD, width=120, command=self._ok
        ).pack(side="left", padx=4)
        self.bind("<Return>", lambda _e: self._ok())
        self.bind("<Escape>", lambda _e: self.destroy())

    def _ok(self) -> None:
        try:
            level = int(self.level_menu.get())
            offset_text = self.offset_entry.get().strip()
            max_offset = (
                int(offset_text, 16)
                if offset_text.lower().startswith("0x")
                else int(offset_text)
            )
            max_results = int(self.results_entry.get().strip())
            if max_offset < 0:
                raise ValueError("Смещение не может быть отрицательным")
            if max_results <= 0:
                raise ValueError("Число цепочек должно быть больше нуля")
        except Exception as exc:
            messagebox.showerror("Проверьте параметры", str(exc), parent=self)
            return
        self.on_submit(level, max_offset, max_results)
        self.destroy()


class TextResultWindow(ctk.CTkToplevel):
    """Shared read-only text window with copy buttons."""

    def __init__(
        self,
        master: "App",
        title: str,
        initial_text: str = "",
        width: int = 760,
        height: int = 460,
    ) -> None:
        super().__init__(master)
        self.title(title)
        self.geometry(f"{width}x{height}")
        self.minsize(520, 320)
        self.grid_rowconfigure(0, weight=1)
        self.grid_columnconfigure(0, weight=1)
        self.after(60, lambda: _center_over(self, master))

        frame = ctk.CTkFrame(self, fg_color="transparent")
        frame.grid(row=0, column=0, sticky="nsew", padx=10, pady=(10, 4))
        frame.grid_rowconfigure(0, weight=1)
        frame.grid_columnconfigure(0, weight=1)

        self.text = tk.Text(
            frame,
            bg="#1c1f24",
            fg="#d8e2ec",
            insertbackground="#d8e2ec",
            font=("Consolas", 10),
            wrap="word",
            relief="flat",
            padx=10,
            pady=8,
        )
        self.text.grid(row=0, column=0, sticky="nsew")
        scrollbar = tk.Scrollbar(frame, command=self.text.yview)
        scrollbar.grid(row=0, column=1, sticky="ns")
        self.text.configure(yscrollcommand=scrollbar.set)
        if initial_text:
            self.text.insert("1.0", initial_text)

        buttons = ctk.CTkFrame(self, fg_color="transparent")
        buttons.grid(row=1, column=0, sticky="ew", padx=10, pady=(0, 10))
        self.buttons = buttons

    def _copy(self, text: str) -> None:
        self.clipboard_clear()
        self.clipboard_append(text)

    def append(self, text: str) -> None:
        self.text.insert("end", text)
        self.text.see("end")


class PointerResultWindow(TextResultWindow):
    def __init__(self, master: "App", address: int, chains: List[List[Any]]) -> None:
        lines = [f"Целевой адрес: 0x{address:X}", f"Найдено цепочек: {len(chains)}", ""]
        for index, chain in enumerate(chains, start=1):
            lines.append(f"{index:3d}. {format_pointer_chain(chain)}")
            lines.append(f"      {pointer_chain_to_expression(chain)}")
        if not chains:
            lines.append(
                "Цепочки не найдены. Попробуйте увеличить число уровней или "
                "максимальное смещение."
            )
        super().__init__(
            master,
            f"Указатели → 0x{address:X}",
            "\n".join(lines),
            width=820,
            height=520,
        )
        self.chains = chains
        self.address = address
        ctk.CTkButton(
            self.buttons,
            text="Копировать всё",
            font=FONT,
            width=140,
            command=lambda: self._copy(self.text.get("1.0", "end-1c")),
        ).pack(side="left", padx=4)
        ctk.CTkButton(
            self.buttons,
            text="Копировать строку",
            font=FONT,
            width=160,
            command=self._copy_selected,
        ).pack(side="left", padx=4)
        ctk.CTkButton(
            self.buttons,
            text="Закрыть",
            font=FONT,
            width=100,
            command=self.destroy,
        ).pack(side="right", padx=4)

    def _copy_selected(self) -> None:
        try:
            selected = self.text.get("sel.first", "sel.last")
        except tk.TclError:
            selected = ""
        if selected:
            self._copy(selected.strip())


class WriteWatchWindow(TextResultWindow):
    """Live log for the hardware write watcher."""

    def __init__(
        self,
        master: "App",
        address: int,
        on_stop: Callable[[], None],
    ) -> None:
        super().__init__(
            master,
            f"Кто пишет в 0x{address:X}",
            (
                f"Целевой адрес: 0x{address:X}\n"
                "Ожидание записи… Процесс подключён отладчиком; при первом "
                "совпадении здесь появится инструкция.\n\n"
            ),
            width=820,
            height=520,
        )
        self.address = address
        self.on_stop = on_stop
        self._closed = False
        ctk.CTkButton(
            self.buttons,
            text="Остановить",
            font=FONT,
            width=120,
            fg_color=COLOR_DANGER,
            command=self._stop,
        ).pack(side="left", padx=4)
        ctk.CTkButton(
            self.buttons,
            text="Копировать всё",
            font=FONT,
            width=140,
            command=lambda: self._copy(self.text.get("1.0", "end-1c")),
        ).pack(side="left", padx=4)
        ctk.CTkButton(
            self.buttons,
            text="Закрыть",
            font=FONT,
            width=100,
            command=self._close,
        ).pack(side="right", padx=4)
        self.protocol("WM_DELETE_WINDOW", self._close)

    def _stop(self) -> None:
        try:
            self.on_stop()
        except Exception:
            pass

    def _close(self) -> None:
        self._closed = True
        self._stop()
        self.destroy()

    def add_hit(self, hit: debugger.WriteHit, number: int) -> None:
        if self._closed:
            return
        self.append(f"\n[{number}] {hit.instruction or '(нет дизассемблера)'}\n")
        self.append(
            f"     адрес: 0x{hit.address:X} · IP: 0x{hit.ip:X} · "
            f"поток {hit.thread_id}\n"
        )
        if hit.instruction_bytes:
            self.append(f"     байты: {hit.instruction_bytes}\n")
        regs = " ".join(
            f"{name.upper()}=0x{hit.registers[name]:X}"
            for name in ("rax", "rbx", "rcx", "rdx", "rsi", "rdi")
            if name in hit.registers
        )
        if regs:
            self.append(f"     {regs}\n")

    def add_error(self, message: str) -> None:
        if not self._closed:
            self.append(f"\n[ОШИБКА] {message}\n")

    def finish(self, reason: str) -> None:
        if not self._closed:
            self.append(f"\n— {reason} —\n")


# ---------------------------------------------------------------------------
# Main window
# ---------------------------------------------------------------------------


class App(ctk.CTk):
    def __init__(self) -> None:
        super().__init__()

        ctk.set_appearance_mode("dark")
        ctk.set_default_color_theme("blue")

        self.title(APP_TITLE)
        self.geometry("1320x860")
        self.minsize(1160, 740)

        self.process: Optional[memcore.Process] = None
        self.scanner = Scanner()
        self.saved_entries: List[SavedEntry] = []
        self.frozen: Dict[Tuple[int, str], FrozenValue] = {}
        self.history: List[scan_engine.ScanState] = []
        self.processes: List[memcore.ProcessInfo] = []
        self.scan_queue: "queue.Queue[Tuple[str, Any]]" = queue.Queue()
        self.scanning = False
        self.cancel_event = threading.Event()
        self.process_lock = threading.RLock()
        self._freeze_stop = threading.Event()
        self.closing = False
        self.page = 0
        self._dialog: Optional[AddressDialog] = None
        self._scan_thread: Optional[threading.Thread] = None
        self._progress_last = 0.0

        # Advanced features
        self.watcher: Optional[debugger.HardwareWriteWatcher] = None
        self._hw_window: Optional["WriteWatchWindow"] = None
        self._pointer_window: Optional["PointerResultWindow"] = None
        self._stealth_applied = False
        self._stealth_original_title = ""
        self.file_path: Optional[str] = None
        self.file_matches: List[filescan.FileMatch] = []
        self.file_pending: Dict[int, Tuple[str, Any]] = {}
        self.struct_rows: List[Dict[str, Any]] = []
        self.struct_bases: List[int] = []
        self._complex_thread: Optional[threading.Thread] = None

        self._setup_ttk_style()
        self.grid_columnconfigure(0, weight=0)
        self.grid_columnconfigure(1, weight=1)
        self.grid_rowconfigure(0, weight=1)

        self._build_sidebar()
        self._build_content()
        self._bind_shortcuts()

        self.protocol("WM_DELETE_WINDOW", self._on_close)
        self._freeze_thread = threading.Thread(
            target=self._freeze_loop, name="freeze", daemon=True
        )
        self._freeze_thread.start()
        self.after(100, self.refresh_process_list)
        self.after(80, self._poll_events)
        self.after(REFRESH_MS, self._refresh_live)
        self._update_scan_buttons()
        self._update_frozen_label()
        self._set_status("Выберите процесс слева и нажмите «Открыть процесс».")

    # ------------------------------------------------------------------
    # UI construction
    # ------------------------------------------------------------------

    def _setup_ttk_style(self) -> None:
        style = ttk.Style(self)
        try:
            style.theme_use("clam")
        except tk.TclError:
            pass
        style.configure(
            "Treeview",
            background="#242424",
            fieldbackground="#242424",
            foreground="#dde3ea",
            rowheight=27,
            borderwidth=0,
            font=FONT_SMALL,
        )
        style.map(
            "Treeview",
            background=[("selected", COLOR_ACCENT)],
            foreground=[("selected", "#ffffff")],
        )
        style.configure(
            "Treeview.Heading",
            background="#1b1d20",
            foreground="#aeb9c6",
            relief="flat",
            font=("Segoe UI", 10, "bold"),
        )
        style.map("Treeview.Heading", background=[("active", "#2a2d31")])

    def _build_sidebar(self) -> None:
        sidebar = ctk.CTkFrame(self, width=300, corner_radius=0)
        sidebar.grid(row=0, column=0, sticky="nsw")
        sidebar.grid_propagate(False)
        sidebar.grid_rowconfigure(3, weight=1)
        sidebar.grid_columnconfigure(0, weight=1)

        ctk.CTkLabel(
            sidebar, text="ArtMemory", font=FONT_TITLE, anchor="w"
        ).grid(row=0, column=0, sticky="ew", padx=16, pady=(18, 2))
        ctk.CTkLabel(
            sidebar,
            text="Сканер памяти в стиле ArtMoney",
            font=FONT_SMALL,
            text_color=COLOR_MUTED,
            anchor="w",
        ).grid(row=1, column=0, sticky="ew", padx=16, pady=(0, 12))

        search_frame = ctk.CTkFrame(sidebar, fg_color="transparent")
        search_frame.grid(row=2, column=0, sticky="ew", padx=12, pady=(0, 8))
        search_frame.grid_columnconfigure(0, weight=1)
        self.search_entry = ctk.CTkEntry(
            search_frame, placeholder_text="Поиск процесса…", font=FONT_SMALL
        )
        self.search_entry.grid(row=0, column=0, sticky="ew", padx=(0, 6))
        self.search_entry.bind("<KeyRelease>", lambda _e: self._render_process_list())
        self.refresh_button = ctk.CTkButton(
            search_frame,
            text="⟳",
            width=34,
            height=28,
            font=("Segoe UI", 15),
            command=self.refresh_process_list,
        )
        self.refresh_button.grid(row=0, column=1)

        tree_frame = ctk.CTkFrame(sidebar, fg_color="transparent")
        tree_frame.grid(row=3, column=0, sticky="nsew", padx=(12, 6), pady=(0, 8))
        tree_frame.grid_rowconfigure(0, weight=1)
        tree_frame.grid_columnconfigure(0, weight=1)

        self.process_tree = ttk.Treeview(
            tree_frame, columns=("name", "pid"), show="headings", selectmode="browse"
        )
        self.process_tree.heading("name", text="Процесс")
        self.process_tree.heading("pid", text="PID")
        self.process_tree.column("name", width=190, minwidth=120, stretch=True)
        self.process_tree.column("pid", width=60, minwidth=50, stretch=False, anchor="e")
        self.process_tree.grid(row=0, column=0, sticky="nsew")
        process_scroll = ctk.CTkScrollbar(
            tree_frame, command=self.process_tree.yview, width=14
        )
        process_scroll.grid(row=0, column=1, sticky="ns")
        self.process_tree.configure(yscrollcommand=process_scroll.set)
        self.process_tree.bind("<Double-1>", self._attach_process_from_event)
        self.process_tree.bind("<Return>", lambda _e: self._attach_selected_process())

        self.open_button = ctk.CTkButton(
            sidebar,
            text="Открыть процесс",
            font=FONT_BOLD,
            height=38,
            command=self._attach_selected_process,
        )
        self.open_button.grid(row=4, column=0, sticky="ew", padx=12, pady=(0, 8))
        self.stealth_button = ctk.CTkButton(
            sidebar,
            text="Стелс-режим",
            font=FONT_SMALL,
            height=32,
            fg_color="#3a4048",
            hover_color="#4a5058",
            command=self._toggle_stealth,
        )
        self.stealth_button.grid(row=5, column=0, sticky="ew", padx=12, pady=(0, 8))
        ctk.CTkLabel(
            sidebar,
            text="Совет: для защищённых игр запустите\nпрограмму от имени администратора.",
            font=FONT_SMALL,
            text_color=COLOR_MUTED,
            justify="left",
            anchor="w",
        ).grid(row=6, column=0, sticky="ew", padx=16, pady=(0, 14))

    def _build_content(self) -> None:
        content = ctk.CTkFrame(self, corner_radius=0, fg_color="transparent")
        content.grid(row=0, column=1, sticky="nsew", padx=12, pady=12)
        content.grid_columnconfigure(0, weight=1)
        content.grid_rowconfigure(2, weight=1)

        info = ctk.CTkFrame(content, height=54)
        info.grid(row=0, column=0, sticky="ew")
        info.grid_columnconfigure(0, weight=1)
        self.process_info = ctk.CTkLabel(
            info, text="Процесс не выбран", font=FONT_BOLD, anchor="w"
        )
        self.process_info.grid(row=0, column=0, sticky="w", padx=14, pady=12)
        self.mem_info = ctk.CTkLabel(
            info, text="", font=FONT_SMALL, text_color=COLOR_MUTED, anchor="e"
        )
        self.mem_info.grid(row=0, column=1, sticky="e", padx=14, pady=12)

        self._build_scan_panel(content)

        self.tabs = ctk.CTkTabview(content)
        self.tabs.grid(row=2, column=0, sticky="nsew", pady=(10, 8))
        self.scan_tab = self.tabs.add("Результаты сканирования")
        self.saved_tab = self.tabs.add("Список адресов")
        self.files_tab = self.tabs.add("Файлы")
        self.struct_tab = self.tabs.add("Структуры")
        self._build_scan_tab()
        self._build_saved_tab()
        self._build_file_tab()
        self._build_structure_tab()
        self._build_status_bar(content)

    def _build_scan_panel(self, parent: ctk.CTkFrame) -> None:
        panel = ctk.CTkFrame(parent)
        panel.grid(row=1, column=0, sticky="ew", pady=(10, 0))
        panel.grid_columnconfigure(0, weight=1)

        fields = ctk.CTkFrame(panel, fg_color="transparent")
        fields.grid(row=0, column=0, sticky="ew", padx=12, pady=(12, 6))

        type_label = ctk.CTkLabel(fields, text="Тип", font=FONT_SMALL)
        type_label.grid(row=0, column=0, sticky="w", padx=(0, 6))
        self.type_menu = ctk.CTkOptionMenu(
            fields,
            values=[t.label for t in VALUE_TYPES],
            width=160,
            font=FONT_SMALL,
            command=self._on_type_change,
        )
        self.type_menu.set(DEFAULT_LABEL)
        self.type_menu.grid(row=0, column=1, sticky="w", padx=(0, 14))

        mode_label = ctk.CTkLabel(fields, text="Режим", font=FONT_SMALL)
        mode_label.grid(row=0, column=2, sticky="w", padx=(0, 6))
        self.mode_menu = ctk.CTkOptionMenu(
            fields,
            values=[label for _, label in MODE_ORDER],
            width=190,
            font=FONT_SMALL,
            command=self._on_mode_change,
        )
        self.mode_menu.set(LABEL_BY_MODE["exact"])
        self.mode_menu.grid(row=0, column=3, sticky="w", padx=(0, 14))

        self.value_label = ctk.CTkLabel(fields, text="Значение", font=FONT_SMALL)
        self.value_label.grid(row=0, column=4, sticky="w", padx=(0, 6))
        self.value_entry = ctk.CTkEntry(fields, width=130, font=FONT_SMALL)
        self.value_entry.grid(row=0, column=5, sticky="w", padx=(0, 14))

        self.min_label = ctk.CTkLabel(fields, text="Мин", font=FONT_SMALL)
        self.min_label.grid(row=0, column=6, sticky="w", padx=(0, 6))
        self.min_entry = ctk.CTkEntry(fields, width=95, font=FONT_SMALL)
        self.min_entry.grid(row=0, column=7, sticky="w", padx=(0, 14))

        self.max_label = ctk.CTkLabel(fields, text="Макс", font=FONT_SMALL)
        self.max_label.grid(row=0, column=8, sticky="w", padx=(0, 6))
        self.max_entry = ctk.CTkEntry(fields, width=95, font=FONT_SMALL)
        self.max_entry.grid(row=0, column=9, sticky="w", padx=(0, 10))

        buttons = ctk.CTkFrame(panel, fg_color="transparent")
        buttons.grid(row=1, column=0, sticky="ew", padx=12, pady=(2, 4))

        self.btn_first = ctk.CTkButton(
            buttons,
            text="Новое сканирование",
            font=FONT_BOLD,
            width=170,
            height=34,
            fg_color=COLOR_ACCENT,
            command=self._start_first_scan,
        )
        self.btn_first.pack(side="left", padx=(0, 6))
        self.btn_next = ctk.CTkButton(
            buttons,
            text="Следующее сканирование",
            font=FONT,
            width=185,
            height=34,
            command=self._start_next_scan,
        )
        self.btn_next.pack(side="left", padx=(0, 6))
        self.btn_undo = ctk.CTkButton(
            buttons,
            text="Отменить",
            font=FONT,
            width=95,
            height=34,
            command=self._undo,
        )
        self.btn_undo.pack(side="left", padx=(0, 6))
        self.btn_cancel = ctk.CTkButton(
            buttons,
            text="Стоп",
            font=FONT,
            width=70,
            height=34,
            fg_color=COLOR_DANGER,
            command=self._cancel_scan,
        )
        self.btn_cancel.pack(side="left", padx=(0, 16))

        advanced = ctk.CTkFrame(panel, fg_color="transparent")
        advanced.grid(row=2, column=0, sticky="ew", padx=12, pady=(0, 4))

        ctk.CTkLabel(advanced, text="Выравн.", font=FONT_SMALL).grid(
            row=0, column=0, sticky="w", padx=(0, 6)
        )
        self.alignment_menu = ctk.CTkOptionMenu(
            advanced,
            values=[label for label, _ in ALIGNMENT_ORDER],
            width=64,
            font=FONT_SMALL,
        )
        self.alignment_menu.set("Авто")
        self.alignment_menu.grid(row=0, column=1, sticky="w", padx=(0, 14))

        ctk.CTkLabel(advanced, text="Макс. рез.", font=FONT_SMALL).grid(
            row=0, column=2, sticky="w", padx=(0, 6)
        )
        self.limit_entry = ctk.CTkEntry(advanced, width=95, font=FONT_SMALL)
        self.limit_entry.insert(0, str(scan_engine.DEFAULT_MAX_RESULTS))
        self.limit_entry.grid(row=0, column=3, sticky="w", padx=(0, 14))

        ctk.CTkLabel(advanced, text="Снимок, МБ", font=FONT_SMALL).grid(
            row=0, column=4, sticky="w", padx=(0, 6)
        )
        self.snapshot_entry = ctk.CTkEntry(advanced, width=74, font=FONT_SMALL)
        self.snapshot_entry.insert(0, str(scan_engine.DEFAULT_MAX_SNAPSHOT // 1024 // 1024))
        self.snapshot_entry.grid(row=0, column=5, sticky="w", padx=(0, 18))

        self.writable_switch = ctk.CTkSwitch(
            advanced, text="Изменяемая память", font=FONT_SMALL
        )
        self.writable_switch.grid(row=0, column=6, sticky="w", padx=(0, 14))
        self.module_switch = ctk.CTkSwitch(
            advanced, text="Только модули", font=FONT_SMALL
        )
        self.module_switch.grid(row=0, column=7, sticky="w")

        self.hint_label = ctk.CTkLabel(
            panel,
            text="",
            font=FONT_SMALL,
            text_color=COLOR_MUTED,
            anchor="w",
            justify="left",
        )
        self.hint_label.grid(
            row=3, column=0, sticky="ew", padx=14, pady=(0, 10)
        )

        self._update_value_fields()

    def _build_scan_tab(self) -> None:
        tab = self.scan_tab
        tab.grid_columnconfigure(0, weight=1)
        tab.grid_rowconfigure(2, weight=1)

        toolbar = ctk.CTkFrame(tab, fg_color="transparent")
        toolbar.grid(row=0, column=0, sticky="ew", pady=(2, 4))
        self.results_label = ctk.CTkLabel(
            toolbar, text="Результатов: 0", font=FONT_BOLD
        )
        self.results_label.pack(side="left", padx=(8, 12))

        self.btn_add_to_list = self._small_button(
            toolbar, "В список", self._add_selected_to_saved, width=82
        )
        self.btn_freeze_scan = self._small_button(
            toolbar, "Заморозить", lambda: self._set_freeze_scan_selected(True), width=92
        )
        self.btn_unfreeze_scan = self._small_button(
            toolbar, "Разморозить", lambda: self._set_freeze_scan_selected(False), width=96
        )
        self.btn_edit_scan = self._small_button(
            toolbar, "Изменить", self._edit_scan_selected, width=82
        )
        self.btn_delete_scan = self._small_button(
            toolbar, "Удалить", self._delete_scan_selected, width=76
        )
        self.btn_clear_scan = self._small_button(
            toolbar, "Очистить", self._clear_scan, width=76
        )

        self.btn_page_next = self._small_button(
            toolbar, "▶", self._next_page, width=34
        )
        self.btn_page_next.pack(side="right", padx=(2, 8))
        self.page_label = ctk.CTkLabel(
            toolbar, text="1 / 1", font=FONT_SMALL, text_color=COLOR_MUTED, width=72
        )
        self.page_label.pack(side="right", padx=2)
        self.btn_page_prev = self._small_button(
            toolbar, "◀", self._prev_page, width=34
        )
        self.btn_page_prev.pack(side="right", padx=2)

        advanced_toolbar = ctk.CTkFrame(tab, fg_color="transparent")
        advanced_toolbar.grid(row=1, column=0, sticky="ew", pady=(0, 4))
        self.btn_formula = self._small_button(
            advanced_toolbar, "По формуле…", self._open_formula_dialog, width=118
        )
        self.btn_hwbp = self._small_button(
            advanced_toolbar, "Кто пишет…", self._watch_writer, width=108
        )
        self.btn_pointer = self._small_button(
            advanced_toolbar, "Найти указатель…", self._find_pointer, width=138
        )
        ctk.CTkLabel(
            advanced_toolbar,
            text="  Аппаратная точка останова вредит только этому процессу до нажатия «Стоп».",
            font=FONT_SMALL,
            text_color=COLOR_MUTED,
        ).pack(side="left", padx=4)

        tree_frame = ctk.CTkFrame(tab, fg_color="transparent")
        tree_frame.grid(row=2, column=0, sticky="nsew")
        tree_frame.grid_rowconfigure(0, weight=1)
        tree_frame.grid_columnconfigure(0, weight=1)

        columns = (
            ("lock", "F", 34, "center", False),
            ("address", "Адрес", 150, "w", False),
            ("type", "Тип", 120, "w", False),
            ("value", "Значение", 150, "w", True),
            ("previous", "Предыдущее", 150, "w", True),
            ("module", "Модуль", 210, "w", True),
        )
        self.scan_tree = self._make_tree(tree_frame, columns)
        self.scan_tree.tag_configure("frozen", background="#3b3420")
        self.scan_tree.bind("<Button-1>", self._on_scan_click, add="+")
        self.scan_tree.bind("<Double-1>", self._on_scan_double)
        self._scan_menu = self._make_scan_menu()
        self.scan_tree.bind(
            "<Button-3>",
            lambda e: self._popup_menu(e, self.scan_tree, self._scan_menu),
        )

    def _build_saved_tab(self) -> None:
        tab = self.saved_tab
        tab.grid_columnconfigure(0, weight=1)
        tab.grid_rowconfigure(1, weight=1)

        toolbar = ctk.CTkFrame(tab, fg_color="transparent")
        toolbar.grid(row=0, column=0, sticky="ew", pady=(2, 4))

        self.btn_save_table = self._small_button(
            toolbar, "Сохранить…", self._save_table, width=92
        )
        self.btn_save_table.pack(side="right", padx=(2, 8))
        self.btn_load_table = self._small_button(
            toolbar, "Загрузить…", self._load_table, width=92
        )
        self.btn_load_table.pack(side="right", padx=2)

        self.btn_add_saved = self._small_button(
            toolbar, "Добавить", self._add_saved_entry, width=82
        )
        self.btn_edit_saved = self._small_button(
            toolbar, "Изменить", self._edit_saved_selected, width=82
        )
        self.btn_remove_saved = self._small_button(
            toolbar, "Удалить", self._remove_saved_selected, width=78
        )
        self.btn_freeze_saved = self._small_button(
            toolbar, "Заморозить", lambda: self._set_freeze_saved_selected(True), width=92
        )
        self.btn_unfreeze_saved = self._small_button(
            toolbar, "Разморозить", lambda: self._set_freeze_saved_selected(False), width=96
        )
        self.btn_write_saved = self._small_button(
            toolbar, "Записать", self._write_all_saved, width=80
        )

        tree_frame = ctk.CTkFrame(tab, fg_color="transparent")
        tree_frame.grid(row=1, column=0, sticky="nsew")
        tree_frame.grid_rowconfigure(0, weight=1)
        tree_frame.grid_columnconfigure(0, weight=1)

        columns = (
            ("lock", "F", 34, "center", False),
            ("address", "Адрес", 150, "w", False),
            ("type", "Тип", 120, "w", False),
            ("value", "Значение", 160, "w", True),
            ("module", "Модуль", 210, "w", True),
            ("note", "Комментарий", 170, "w", True),
        )
        self.saved_tree = self._make_tree(tree_frame, columns)
        self.saved_tree.tag_configure("frozen", background="#3b3420")
        self.saved_tree.bind("<Button-1>", self._on_saved_click, add="+")
        self.saved_tree.bind("<Double-1>", self._on_saved_double)
        self._saved_menu = self._make_saved_menu()
        self.saved_tree.bind(
            "<Button-3>",
            lambda e: self._popup_menu(e, self.saved_tree, self._saved_menu),
        )

    def _build_file_tab(self) -> None:
        tab = self.files_tab
        tab.grid_columnconfigure(0, weight=1)
        tab.grid_rowconfigure(3, weight=1)

        top = ctk.CTkFrame(tab, fg_color="transparent")
        top.grid(row=0, column=0, sticky="ew", pady=(2, 4))
        self.btn_open_file = self._small_button(
            top, "Открыть файл…", self._open_file, width=130
        )
        self.file_label = ctk.CTkLabel(
            top,
            text="Файл не открыт",
            font=FONT_SMALL,
            text_color=COLOR_MUTED,
            anchor="w",
        )
        self.file_label.pack(side="left", padx=(8, 4))

        params = ctk.CTkFrame(tab, fg_color="transparent")
        params.grid(row=1, column=0, sticky="ew", pady=(0, 4))

        ctk.CTkLabel(params, text="Тип", font=FONT_SMALL).grid(
            row=0, column=0, sticky="w", padx=(0, 6)
        )
        self.file_type_menu = ctk.CTkOptionMenu(
            params,
            values=[t.label for t in VALUE_TYPES],
            width=160,
            font=FONT_SMALL,
            command=lambda _v: self._update_file_fields(),
        )
        self.file_type_menu.set(DEFAULT_LABEL)
        self.file_type_menu.grid(row=0, column=1, sticky="w", padx=(0, 14))

        ctk.CTkLabel(params, text="Режим", font=FONT_SMALL).grid(
            row=0, column=2, sticky="w", padx=(0, 6)
        )
        self.file_mode_menu = ctk.CTkOptionMenu(
            params,
            values=["Точное значение", "В диапазоне"],
            width=150,
            font=FONT_SMALL,
            command=lambda _v: self._update_file_fields(),
        )
        self.file_mode_menu.set("Точное значение")
        self.file_mode_menu.grid(row=0, column=3, sticky="w", padx=(0, 14))

        self.file_value_label = ctk.CTkLabel(params, text="Значение", font=FONT_SMALL)
        self.file_value_label.grid(row=0, column=4, sticky="w", padx=(0, 6))
        self.file_value_entry = ctk.CTkEntry(params, width=130, font=FONT_SMALL)
        self.file_value_entry.grid(row=0, column=5, sticky="w", padx=(0, 14))

        self.file_min_label = ctk.CTkLabel(params, text="Мин", font=FONT_SMALL)
        self.file_min_label.grid(row=0, column=6, sticky="w", padx=(0, 6))
        self.file_min_entry = ctk.CTkEntry(params, width=100, font=FONT_SMALL)
        self.file_min_entry.grid(row=0, column=7, sticky="w", padx=(0, 10))

        self.file_max_label = ctk.CTkLabel(params, text="Макс", font=FONT_SMALL)
        self.file_max_label.grid(row=0, column=8, sticky="w", padx=(0, 6))
        self.file_max_entry = ctk.CTkEntry(params, width=100, font=FONT_SMALL)
        self.file_max_entry.grid(row=0, column=9, sticky="w", padx=(0, 10))

        ctk.CTkLabel(params, text="Выравн.", font=FONT_SMALL).grid(
            row=0, column=10, sticky="w", padx=(0, 6)
        )
        self.file_alignment_menu = ctk.CTkOptionMenu(
            params, values=["1", "2", "4", "8"], width=64, font=FONT_SMALL
        )
        self.file_alignment_menu.set("1")
        self.file_alignment_menu.grid(row=0, column=11, sticky="w")

        buttons = ctk.CTkFrame(tab, fg_color="transparent")
        buttons.grid(row=2, column=0, sticky="ew", pady=(0, 4))
        self.btn_file_scan = self._small_button(
            buttons, "Сканировать файл", self._start_file_scan, width=145
        )
        self.btn_file_edit = self._small_button(
            buttons, "Изменить значение", self._edit_file_selected, width=145
        )
        self.btn_file_write = self._small_button(
            buttons, "Записать в файл", self._write_file, width=135
        )
        self.file_results_label = ctk.CTkLabel(
            buttons,
            text="Совпадений: 0",
            font=FONT_SMALL,
            text_color=COLOR_MUTED,
        )
        self.file_results_label.pack(side="left", padx=(10, 4))

        tree_frame = ctk.CTkFrame(tab, fg_color="transparent")
        tree_frame.grid(row=3, column=0, sticky="nsew")
        tree_frame.grid_rowconfigure(0, weight=1)
        tree_frame.grid_columnconfigure(0, weight=1)
        columns = (
            ("offset", "Смещение", 130, "w", False),
            ("type", "Тип", 120, "w", False),
            ("value", "Значение", 170, "w", True),
            ("bytes", "Байты", 260, "w", True),
        )
        self.file_tree = self._make_tree(tree_frame, columns)
        self.file_tree.tag_configure("pending", background="#3b3420")
        self.file_tree.bind("<Double-1>", lambda _e: self._edit_file_selected())

        ctk.CTkLabel(
            tab,
            text=(
                "Смещения абсолютные (от начала файла). «Изменить значение» "
                "готовит правку, «Записать в файл» сохраняет её и создаёт "
                "резервную копию .bak. Для строк длина может измениться."
            ),
            font=FONT_SMALL,
            text_color=COLOR_MUTED,
            anchor="w",
            justify="left",
        ).grid(row=4, column=0, sticky="ew", pady=(4, 2))

        self._update_file_fields()

    def _build_structure_tab(self) -> None:
        tab = self.struct_tab
        tab.grid_columnconfigure(0, weight=1)
        tab.grid_rowconfigure(3, weight=1)

        params = ctk.CTkFrame(tab, fg_color="transparent")
        params.grid(row=0, column=0, sticky="ew", pady=(2, 4))
        ctk.CTkLabel(params, text="Выравн.", font=FONT_SMALL).grid(
            row=0, column=0, sticky="w", padx=(0, 6)
        )
        self.struct_alignment_menu = ctk.CTkOptionMenu(
            params, values=["Авто", "1", "2", "4", "8"], width=74, font=FONT_SMALL
        )
        self.struct_alignment_menu.set("Авто")
        self.struct_alignment_menu.grid(row=0, column=1, sticky="w", padx=(0, 14))
        self.struct_writable_switch = ctk.CTkSwitch(
            params, text="Изменяемая память", font=FONT_SMALL
        )
        self.struct_writable_switch.grid(row=0, column=2, sticky="w", padx=(0, 14))
        self.struct_module_switch = ctk.CTkSwitch(
            params, text="Только модули", font=FONT_SMALL
        )
        self.struct_module_switch.grid(row=0, column=3, sticky="w")

        self.struct_rows_frame = ctk.CTkScrollableFrame(tab, height=155)
        self.struct_rows_frame.grid(row=1, column=0, sticky="ew", pady=(0, 4))
        self.struct_rows_frame.grid_columnconfigure(0, weight=0)
        self.struct_rows_frame.grid_columnconfigure(1, weight=0)
        self.struct_rows_frame.grid_columnconfigure(2, weight=1)

        buttons = ctk.CTkFrame(tab, fg_color="transparent")
        buttons.grid(row=2, column=0, sticky="ew", pady=(0, 4))
        self.btn_struct_add = self._small_button(
            buttons, "Добавить поле", self._add_struct_row_clicked, width=120
        )
        self.btn_struct_scan = self._small_button(
            buttons, "Сканировать структуру", self._start_struct_scan, width=165
        )
        self.btn_struct_copy = self._small_button(
            buttons, "Копировать базу", self._copy_struct_base, width=130
        )
        self.btn_struct_pointer = self._small_button(
            buttons, "Найти указатель…", self._struct_find_pointer, width=138
        )
        self.struct_results_label = ctk.CTkLabel(
            buttons,
            text="Баз: 0",
            font=FONT_SMALL,
            text_color=COLOR_MUTED,
        )
        self.struct_results_label.pack(side="left", padx=(10, 4))

        tree_frame = ctk.CTkFrame(tab, fg_color="transparent")
        tree_frame.grid(row=3, column=0, sticky="nsew")
        tree_frame.grid_rowconfigure(0, weight=1)
        tree_frame.grid_columnconfigure(0, weight=1)
        columns = (
            ("base", "Базовый адрес", 170, "w", False),
            ("module", "Модуль", 260, "w", True),
        )
        self.struct_tree = self._make_tree(tree_frame, columns)

        ctk.CTkLabel(
            tab,
            text=(
                "Укажите хотя бы одно значение — оно станет опорным. Пустое "
                "поле считается шаблоном (*). Смещения вводятся в байтах "
                "(0x80 = 128)."
            ),
            font=FONT_SMALL,
            text_color=COLOR_MUTED,
            anchor="w",
            justify="left",
        ).grid(row=4, column=0, sticky="ew", pady=(4, 2))

        self._add_struct_row("int32", 0, "")
        self._add_struct_row("int32", 4, "")

    def _build_status_bar(self, parent: ctk.CTkFrame) -> None:
        bar = ctk.CTkFrame(parent, fg_color="transparent")
        bar.grid(row=3, column=0, sticky="ew")
        bar.grid_columnconfigure(0, weight=1)
        self.status_label = ctk.CTkLabel(
            bar, text="", font=FONT_SMALL, anchor="w", text_color="#c8d1dc"
        )
        self.status_label.grid(row=0, column=0, sticky="w", padx=(4, 12))
        self.frozen_label = ctk.CTkLabel(
            bar, text="Заморожено: 0", font=FONT_SMALL, text_color=COLOR_MUTED
        )
        self.frozen_label.grid(row=0, column=1, sticky="e", padx=(6, 12))
        self.progress = ctk.CTkProgressBar(bar, width=220)
        self.progress.set(0)
        self.progress.grid(row=0, column=2, sticky="e", padx=(0, 4))

    def _small_button(
        self,
        parent: ctk.CTkFrame,
        text: str,
        command: Callable[[], None],
        width: int = 90,
    ) -> ctk.CTkButton:
        button = ctk.CTkButton(
            parent, text=text, command=command, width=width, height=28, font=FONT_SMALL
        )
        button.pack(side="left", padx=3, pady=4)
        return button

    def _make_tree(
        self,
        parent: ctk.CTkFrame,
        columns: Tuple[Tuple[str, str, int, str, bool], ...],
    ) -> ttk.Treeview:
        tree = ttk.Treeview(
            parent,
            columns=[column[0] for column in columns],
            show="headings",
            selectmode="extended",
        )
        for key, title, width, anchor, stretch in columns:
            tree.heading(key, text=title)
            tree.column(
                key,
                width=width,
                minwidth=max(30, width // 2),
                anchor=anchor,
                stretch=stretch,
            )
        tree.grid(row=0, column=0, sticky="nsew")
        scrollbar = ctk.CTkScrollbar(parent, command=tree.yview, width=14)
        scrollbar.grid(row=0, column=1, sticky="ns")
        tree.configure(yscrollcommand=scrollbar.set)
        return tree

    def _make_scan_menu(self) -> tk.Menu:
        menu = tk.Menu(self, tearoff=0)
        menu.add_command(label="Изменить значение", command=self._edit_scan_selected)
        menu.add_command(
            label="Заморозить / разморозить", command=self._toggle_freeze_scan_selected
        )
        menu.add_command(
            label="Добавить в список адресов", command=self._add_selected_to_saved
        )
        menu.add_separator()
        menu.add_command(label="Копировать адрес", command=self._copy_scan_address)
        menu.add_command(label="Удалить", command=self._delete_scan_selected)
        return menu

    def _make_saved_menu(self) -> tk.Menu:
        menu = tk.Menu(self, tearoff=0)
        menu.add_command(label="Изменить значение", command=self._edit_saved_selected)
        menu.add_command(
            label="Заморозить / разморозить", command=self._toggle_freeze_saved_selected
        )
        menu.add_command(label="Записать значение", command=self._write_selected_saved)
        menu.add_separator()
        menu.add_command(label="Копировать адрес", command=self._copy_saved_address)
        menu.add_command(label="Удалить", command=self._remove_saved_selected)
        return menu

    def _bind_shortcuts(self) -> None:
        self.bind("<F5>", lambda _e: self._start_next_scan())
        self.bind("<Control-n>", lambda _e: self._start_first_scan())
        self.bind("<Control-z>", lambda _e: self._undo())
        self.bind("<Escape>", lambda _e: self._cancel_scan())

    # ------------------------------------------------------------------
    # Process list / attach
    # ------------------------------------------------------------------

    def refresh_process_list(self) -> None:
        try:
            self.processes = memcore.list_processes()
        except Exception as exc:
            self._set_status(f"Не удалось получить список процессов: {exc}")
            return
        self._render_process_list()
        self._set_status(f"Процессов найдено: {len(self.processes)}")

    def _render_process_list(self) -> None:
        query = self.search_entry.get().strip().casefold() if hasattr(self, "search_entry") else ""
        tree = self.process_tree
        tree.delete(*tree.get_children())
        shown = 0
        for proc in self.processes:
            if query and query not in proc.name.casefold() and query not in str(proc.pid):
                continue
            tree.insert("", "end", iid=str(proc.pid), values=(proc.name, proc.pid))
            shown += 1
        if hasattr(self, "results_label"):
            self._set_status(f"Показано процессов: {shown}")

    def _attach_process_from_event(self, event: tk.Event) -> None:
        row = self.process_tree.identify_row(event.y)
        if row:
            self.process_tree.selection_set(row)
            self._attach_pid(int(row))

    def _attach_selected_process(self) -> None:
        selection = self.process_tree.selection()
        if not selection:
            messagebox.showinfo(
                "Процесс не выбран",
                "Выберите процесс в списке слева (двойной клик).",
                parent=self,
            )
            return
        self._attach_pid(int(selection[0]))

    def _attach_pid(self, pid: int) -> None:
        if self.scanning:
            messagebox.showinfo(
                "Идёт сканирование",
                "Дождитесь окончания сканирования или нажмите «Стоп».",
                parent=self,
            )
            return
        try:
            new_process = memcore.Process(pid)
        except Exception as exc:
            messagebox.showerror("Ошибка открытия процесса", str(exc), parent=self)
            return

        with self.process_lock:
            old_process = self.process
            self.process = new_process
            if old_process is not None:
                old_process.close()

        self.scanner.reset()
        self.history.clear()
        self.frozen.clear()
        self.page = 0
        self._update_frozen_label()
        self._render_scan_page()
        self._render_saved()
        self._update_scan_buttons()

        try:
            readable = new_process.readable_bytes()
            modules = new_process.modules()
            mem_text = (
                f"{readable / 1024 / 1024:.0f} МБ доступно · модулей: {len(modules)}"
            )
        except Exception:
            mem_text = ""
        self.process_info.configure(
            text=f"{new_process.name} · PID {new_process.pid} · {new_process.arch}"
        )
        self.mem_info.configure(text=mem_text)
        self._set_status(
            f"Процесс открыт: {new_process.name}. Список адресов сохранён, "
            "заморозка снята."
        )

    # ------------------------------------------------------------------
    # Scan controls
    # ------------------------------------------------------------------

    def _on_type_change(self, label: str) -> None:
        value_type = TYPE_BY_LABEL.get(label)
        if value_type is None:
            return
        if self.scanner.type_key is not None and self.scanner.type_key != value_type.key:
            self._clear_frozen_origin("scan")
            self.scanner.reset()
            self.history.clear()
            self.page = 0
            self._render_scan_page()
            self._update_scan_buttons()
        if value_type.is_string:
            self.mode_menu.configure(state="disabled")
            self.mode_menu.set(LABEL_BY_MODE["exact"])
            self.alignment_menu.configure(state="disabled")
        else:
            self.mode_menu.configure(state="normal")
            self.alignment_menu.configure(state="normal")
        self._update_value_fields()

    def _on_mode_change(self, label: str) -> None:
        self._update_value_fields()

    def _current_mode(self) -> str:
        return MODE_BY_LABEL.get(self.mode_menu.get(), "exact")

    def _update_value_fields(self) -> None:
        if not hasattr(self, "value_entry"):
            return
        mode = self._current_mode()
        if mode == "exact":
            self.value_label.grid()
            self.value_entry.grid()
            self.min_label.grid_remove()
            self.min_entry.grid_remove()
            self.max_label.grid_remove()
            self.max_entry.grid_remove()
            hint = "Введите значение, которое сейчас есть в программе."
        elif mode == "between":
            self.value_label.grid_remove()
            self.value_entry.grid_remove()
            self.min_label.grid()
            self.min_entry.grid()
            self.max_label.grid()
            self.max_entry.grid()
            hint = "Будут найдены значения в указанном диапазоне (включительно)."
        elif mode == "unknown":
            self.value_label.grid_remove()
            self.value_entry.grid_remove()
            self.min_label.grid_remove()
            self.min_entry.grid_remove()
            self.max_label.grid_remove()
            self.max_entry.grid_remove()
            hint = (
                "Сначала снимок памяти, затем измените значение в программе "
                "и нажмите «Следующее сканирование»."
            )
        else:
            self.value_label.grid_remove()
            self.value_entry.grid_remove()
            self.min_label.grid_remove()
            self.min_entry.grid_remove()
            self.max_label.grid_remove()
            self.max_entry.grid_remove()
            hint = "Сравнение с результатами предыдущего сканирования."
        if hasattr(self, "hint_label"):
            self.hint_label.configure(text=hint)

    def _parse_positive_int(self, text: str, default: int) -> int:
        text = text.strip().replace(" ", "").replace("_", "")
        if not text:
            return default
        try:
            value = int(text)
        except ValueError:
            return default
        return value if value > 0 else default

    def _collect_scan_params(self, first: bool) -> Dict[str, Any]:
        value_type = TYPE_BY_LABEL[self.type_menu.get()]
        mode = self._current_mode()
        if value_type.is_string and mode != "exact":
            raise ValueError("Для строк доступен только точный поиск")
        if first and mode not in ("exact", "between", "unknown"):
            raise ValueError(
                "Для первого сканирования выберите «Точное значение», "
                "«В диапазоне» или «Неизвестное значение»"
            )
        if not first and mode == "unknown":
            raise ValueError("«Неизвестное значение» используется только при первом сканировании")

        value = minimum = maximum = None
        if mode == "exact":
            value = parse_value(value_type.key, self.value_entry.get())
        elif mode == "between":
            minimum = parse_value(value_type.key, self.min_entry.get())
            maximum = parse_value(value_type.key, self.max_entry.get())
            if minimum > maximum:
                raise ValueError("Минимум не может быть больше максимума")

        alignment = ALIGNMENT_BY_LABEL.get(self.alignment_menu.get(), 0)
        max_results = self._parse_positive_int(
            self.limit_entry.get(), scan_engine.DEFAULT_MAX_RESULTS
        )
        max_snapshot_mb = self._parse_positive_int(
            self.snapshot_entry.get(),
            scan_engine.DEFAULT_MAX_SNAPSHOT // 1024 // 1024,
        )
        return {
            "type_key": value_type.key,
            "mode": mode,
            "value": value,
            "minimum": minimum,
            "maximum": maximum,
            "alignment": alignment,
            "writable_only": bool(self.writable_switch.get()),
            "module_only": bool(self.module_switch.get()),
            "max_results": max_results,
            "max_snapshot": max_snapshot_mb * 1024 * 1024,
        }

    def _start_first_scan(self) -> None:
        if self.scanning:
            return
        if self.process is None or not self.process.alive:
            messagebox.showinfo("Процесс не открыт", "Сначала откройте процесс.", parent=self)
            return
        try:
            params = self._collect_scan_params(first=True)
        except Exception as exc:
            messagebox.showerror("Проверьте параметры", str(exc), parent=self)
            return

        self._clear_frozen_origin("scan")
        self._render_scan_page()
        self._push_history()
        self._begin_scan(first=True, params=params)

    def _start_next_scan(self) -> None:
        if self.scanning:
            return
        if self.process is None or not self.process.alive:
            messagebox.showinfo("Процесс не открыт", "Сначала откройте процесс.", parent=self)
            return
        if not self.scanner.can_continue:
            messagebox.showinfo(
                "Нет результатов",
                "Сначала выполните первое сканирование.",
                parent=self,
            )
            return
        try:
            params = self._collect_scan_params(first=False)
        except Exception as exc:
            messagebox.showerror("Проверьте параметры", str(exc), parent=self)
            return

        if self.scanner.type_key != params["type_key"]:
            messagebox.showinfo(
                "Тип значения изменён",
                "Начните новое сканирование с выбранным типом.",
                parent=self,
            )
            return

        self._push_history()
        self._begin_scan(first=False, params=params)

    def _push_history(self) -> None:
        state = self.scanner.save_state()
        if state.nbytes > HISTORY_MAX_BYTES:
            return
        self.history.append(state)
        while len(self.history) > HISTORY_LIMIT:
            self.history.pop(0)

    def _begin_scan(self, first: bool, params: Dict[str, Any]) -> None:
        self.scanning = True
        self.cancel_event = threading.Event()
        self._progress_last = 0.0
        self.progress.set(0)
        self._update_scan_buttons()
        self._set_status("Сканирование…")
        process = self.process
        assert process is not None
        thread = threading.Thread(
            target=self._scan_worker,
            args=(first, process, params),
            name="scanner",
            daemon=True,
        )
        self._scan_thread = thread
        thread.start()

    def _scan_worker(
        self,
        first: bool,
        process: memcore.Process,
        params: Dict[str, Any],
    ) -> None:
        def progress_callback(done: int, total: int, found: int) -> None:
            now = time.monotonic()
            if now - self._progress_last >= 0.08 or done >= total:
                self._progress_last = now
                self.scan_queue.put(("progress", (done, total, found)))

        try:
            if first:
                stats = self.scanner.first_scan(
                    process,
                    params["type_key"],
                    params["mode"],
                    value=params["value"],
                    minimum=params["minimum"],
                    maximum=params["maximum"],
                    alignment=params["alignment"],
                    writable_only=params["writable_only"],
                    module_only=params["module_only"],
                    max_results=params["max_results"],
                    max_snapshot=params["max_snapshot"],
                    progress=progress_callback,
                    cancel=self.cancel_event,
                )
            else:
                stats = self.scanner.next_scan(
                    process,
                    params["mode"],
                    value=params["value"],
                    minimum=params["minimum"],
                    maximum=params["maximum"],
                    max_results=params["max_results"],
                    progress=progress_callback,
                    cancel=self.cancel_event,
                )
            self.scan_queue.put(("done", (first, stats)))
        except ScanCancelled:
            self.scan_queue.put(("cancelled", None))
        except Exception as exc:
            self.scan_queue.put(("error", str(exc)))

    def _cancel_scan(self) -> None:
        if self.scanning:
            self.cancel_event.set()
            self._set_status("Остановка сканирования…")

    def _undo(self) -> None:
        if self.scanning or not self.history:
            return
        state = self.history.pop()
        self.scanner.restore_state(state)
        self.page = 0
        self._render_scan_page()
        self._update_scan_buttons()
        self._update_frozen_label()
        self._set_status("Предыдущее состояние сканирования восстановлено.")

    def _reset_scan(self) -> None:
        self._clear_frozen_origin("scan")
        self.scanner.reset()
        self.history.clear()
        self.page = 0
        self._render_scan_page()
        self._update_scan_buttons()
        self._update_frozen_label()

    def _update_scan_buttons(self) -> None:
        has_process = self.process is not None and self.process.alive
        idle = not self.scanning
        self._set_button_state(
            self.btn_first, has_process and idle, COLOR_ACCENT
        )
        self._set_button_state(
            self.btn_next,
            has_process and idle and self.scanner.can_continue,
            "#2d7d5a",
        )
        self._set_button_state(
            self.btn_undo, idle and bool(self.history), "#4a5058"
        )
        self._set_button_state(self.btn_cancel, self.scanning, COLOR_DANGER)
        self._set_button_state(
            self.btn_page_prev, self.page > 0, "#3a4048"
        )
        total_pages = max(1, (self.scanner.result_count + PAGE_SIZE - 1) // PAGE_SIZE)
        self._set_button_state(
            self.btn_page_next, self.page + 1 < total_pages, "#3a4048"
        )
        self._set_button_state(
            self.btn_add_to_list,
            self.scanner.result_count > 0,
            "#1f6aa5",
        )
        has_results = self.scanner.result_count > 0
        for button in (
            self.btn_freeze_scan,
            self.btn_unfreeze_scan,
            self.btn_edit_scan,
            self.btn_delete_scan,
        ):
            self._set_button_state(button, has_results, "#1f6aa5")
        self._set_button_state(
            self.btn_clear_scan, self.scanner.can_continue, "#1f6aa5"
        )

        has_saved = bool(self.saved_entries)
        self._set_button_state(self.btn_add_saved, has_process, "#1f6aa5")
        self._set_button_state(self.btn_edit_saved, has_saved, "#1f6aa5")
        self._set_button_state(self.btn_remove_saved, has_saved, "#1f6aa5")
        self._set_button_state(
            self.btn_freeze_saved, has_saved and has_process, "#1f6aa5"
        )
        self._set_button_state(
            self.btn_unfreeze_saved, has_saved and has_process, "#1f6aa5"
        )
        self._set_button_state(
            self.btn_write_saved, has_saved and has_process, "#1f6aa5"
        )
        self._set_button_state(self.btn_save_table, has_saved, "#1f6aa5")
        self._set_button_state(self.open_button, idle, "#1f6aa5")

        has_selection = bool(self._selected_scan_indices()) or bool(
            self._selected_saved_indices()
        )
        if hasattr(self, "btn_formula"):
            self._set_button_state(self.btn_formula, has_process and idle, "#1f6aa5")
            self._set_button_state(
                self.btn_hwbp, has_process and idle and has_selection, "#1f6aa5"
            )
            self._set_button_state(
                self.btn_pointer, has_process and idle and has_selection, "#1f6aa5"
            )
            self._set_button_state(self.stealth_button, idle, "#3a4048")

        if hasattr(self, "btn_file_scan"):
            has_file = bool(self.file_path)
            has_file_selection = bool(self.file_tree.selection())
            self._set_button_state(self.btn_open_file, idle, "#1f6aa5")
            self._set_button_state(
                self.btn_file_scan, idle and has_file, "#1f6aa5"
            )
            self._set_button_state(
                self.btn_file_edit,
                idle and has_file and bool(self.file_matches) and has_file_selection,
                "#1f6aa5",
            )
            self._set_button_state(
                self.btn_file_write, idle and bool(self.file_pending), "#2d7d5a"
            )
            self._set_button_state(self.btn_struct_add, idle, "#1f6aa5")
            self._set_button_state(
                self.btn_struct_scan, has_process and idle, "#1f6aa5"
            )
            struct_selected = self._selected_struct_base() is not None
            self._set_button_state(
                self.btn_struct_copy, struct_selected, "#1f6aa5"
            )
            self._set_button_state(
                self.btn_struct_pointer,
                has_process and idle and struct_selected,
                "#1f6aa5",
            )

    def _set_button_state(
        self, button: ctk.CTkButton, enabled: bool, enabled_color: str
    ) -> None:
        button.configure(
            state="normal" if enabled else "disabled",
            fg_color=enabled_color if enabled else "#2a2f36",
            text_color_disabled="#6d7681",
        )

    # ------------------------------------------------------------------
    # Scan result rendering / paging
    # ------------------------------------------------------------------

    def _render_scan_page(self) -> None:
        tree = self.scan_tree
        tree.delete(*tree.get_children())
        total = self.scanner.result_count
        total_pages = max(1, (total + PAGE_SIZE - 1) // PAGE_SIZE)
        self.page = max(0, min(self.page, total_pages - 1))
        self.page_label.configure(text=f"{self.page + 1} / {total_pages}")
        self.results_label.configure(text=f"Результатов: {total:,}".replace(",", " "))
        self._update_scan_buttons()

        if total == 0 or self.scanner.type_key is None:
            return

        value_type = TYPE_BY_KEY[self.scanner.type_key]
        start = self.page * PAGE_SIZE
        end = min(total, start + PAGE_SIZE)
        addresses = self.scanner.addresses[start:end]
        for offset, address in enumerate(addresses):
            index = start + offset
            address = int(address)
            key = (address, value_type.key)
            frozen = key in self.frozen
            value_text = self._scan_value_text(index)
            previous_text = self._scan_previous_text(index)
            tree.insert(
                "",
                "end",
                iid=str(index),
                values=(
                    "X" if frozen else "",
                    self._format_address(address),
                    value_type.label,
                    value_text,
                    previous_text,
                    self._module_text(address),
                ),
                tags=("frozen",) if frozen else (),
            )

    def _scan_value_text(self, index: int) -> str:
        if self.scanner.type_key is None:
            return "—"
        value_type = TYPE_BY_KEY[self.scanner.type_key]
        if value_type.is_string:
            values = self.scanner.string_values or []
            if index < len(values):
                return format_value(value_type.key, values[index])
            return "—"
        if self.scanner.values is not None and index < self.scanner.values.size:
            return format_value(value_type.key, self.scanner.values[index])
        return "—"

    def _scan_previous_text(self, index: int) -> str:
        if self.scanner.type_key is None:
            return "—"
        value_type = TYPE_BY_KEY[self.scanner.type_key]
        if value_type.is_string:
            values = self.scanner.previous_string_values
            if values and index < len(values):
                return format_value(value_type.key, values[index])
            return "—"
        if (
            self.scanner.previous_values is not None
            and index < self.scanner.previous_values.size
        ):
            return format_value(value_type.key, self.scanner.previous_values[index])
        return "—"

    def _render_saved(self) -> None:
        tree = self.saved_tree
        tree.delete(*tree.get_children())
        for index, entry in enumerate(self.saved_entries):
            value_type = TYPE_BY_KEY.get(entry.type_key)
            if value_type is None:
                continue
            key = (entry.address, entry.type_key)
            frozen = key in self.frozen
            tree.insert(
                "",
                "end",
                iid=str(index),
                values=(
                    "X" if frozen else "",
                    self._format_address(entry.address),
                    value_type.label,
                    format_value(entry.type_key, entry.value),
                    self._module_text(entry.address),
                    entry.note,
                ),
                tags=("frozen",) if frozen else (),
            )
        self._update_scan_buttons()

    def _prev_page(self) -> None:
        if self.page > 0:
            self.page -= 1
            self._render_scan_page()

    def _next_page(self) -> None:
        total_pages = max(1, (self.scanner.result_count + PAGE_SIZE - 1) // PAGE_SIZE)
        if self.page + 1 < total_pages:
            self.page += 1
            self._render_scan_page()

    def _format_address(self, address: int) -> str:
        return f"0x{address:X}"

    def _edit_value_text(self, type_key: str, value: Any) -> str:
        value_type = TYPE_BY_KEY[type_key]
        if value_type.is_string:
            if isinstance(value, (bytes, bytearray)):
                return bytes(value).decode("utf-8", errors="replace")
            return str(value)
        if value_type.key == "float32":
            return format(float(value), ".9g")
        if value_type.key == "float64":
            return repr(float(value))
        return str(int(value))

    def _module_text(self, address: int) -> str:
        process = self.process
        if process is None or not process.alive:
            return "—"
        try:
            module = process.module_for(address)
        except Exception:
            return "—"
        if module is None:
            return "—"
        return f"{module.name}+0x{address - module.base:X}"

    # ------------------------------------------------------------------
    # Live refresh
    # ------------------------------------------------------------------

    def _refresh_live(self) -> None:
        if self.closing:
            return
        if not self.scanning and self.process is not None and self.process.alive:
            try:
                self._refresh_scan_values()
            except Exception:
                pass
            try:
                self._refresh_saved_values()
            except Exception:
                pass
        self.after(REFRESH_MS, self._refresh_live)

    def _refresh_scan_values(self) -> None:
        if self.scanner.type_key is None or self.scanner.result_count == 0:
            return
        value_type = TYPE_BY_KEY[self.scanner.type_key]
        start = self.page * PAGE_SIZE
        end = min(self.scanner.result_count, start + PAGE_SIZE)
        if start >= end:
            return
        addresses = self.scanner.addresses[start:end]
        if value_type.is_string:
            strings = self.scanner.string_values or []
            lengths = [len(v) for v in strings[start:end]]
            results = read_string_values(self.process, addresses, lengths)  # type: ignore[arg-type]
            for offset, data in enumerate(results):
                iid = str(start + offset)
                if data is not None and self.scan_tree.exists(iid):
                    self.scan_tree.set(
                        iid, "value", format_value(value_type.key, data)
                    )
        else:
            values, valid = read_numeric_values(
                self.process, addresses, value_type  # type: ignore[arg-type]
            )
            for offset in range(end - start):
                if valid[offset]:
                    iid = str(start + offset)
                    if self.scan_tree.exists(iid):
                        self.scan_tree.set(
                            iid,
                            "value",
                            format_value(value_type.key, values[offset]),
                        )

    def _refresh_saved_values(self) -> None:
        if not self.saved_entries or self.process is None:
            return
        groups: Dict[str, List[int]] = {}
        for index, entry in enumerate(self.saved_entries):
            value_type = TYPE_BY_KEY.get(entry.type_key)
            if value_type is None:
                continue
            groups.setdefault(entry.type_key, []).append(index)

        for type_key, indices in groups.items():
            value_type = TYPE_BY_KEY[type_key]
            addresses = np.asarray(
                [self.saved_entries[index].address for index in indices],
                dtype=np.uint64,
            )
            if value_type.is_string:
                lengths = [
                    len(self.saved_entries[index].value)
                    if isinstance(self.saved_entries[index].value, (bytes, bytearray))
                    else 1
                    for index in indices
                ]
                results = read_string_values(self.process, addresses, lengths)
                for local, index in enumerate(indices):
                    data = results[local]
                    if data is None:
                        continue
                    entry = self.saved_entries[index]
                    entry.value = bytes(data)
                    iid = str(index)
                    if self.saved_tree.exists(iid):
                        self.saved_tree.set(
                            iid, "value", format_value(type_key, entry.value)
                        )
            else:
                values, valid = read_numeric_values(self.process, addresses, value_type)
                for local, index in enumerate(indices):
                    if not valid[local]:
                        continue
                    entry = self.saved_entries[index]
                    entry.value = cast_to_type(type_key, values[local])
                    iid = str(index)
                    if self.saved_tree.exists(iid):
                        self.saved_tree.set(
                            iid, "value", format_value(type_key, entry.value)
                        )

    # ------------------------------------------------------------------
    # Event pump
    # ------------------------------------------------------------------

    def _poll_events(self) -> None:
        if self.closing:
            return
        try:
            while True:
                kind, payload = self.scan_queue.get_nowait()
                try:
                    if kind == "progress":
                        self._handle_progress(*payload)
                    elif kind == "done":
                        self._on_scan_done(*payload)
                    elif kind == "error":
                        self._on_scan_error(str(payload))
                    elif kind == "cancelled":
                        self._on_scan_cancelled()
                    elif kind == "freeze_lost":
                        self._on_freeze_lost(int(payload))
                    elif kind == "hw_hit":
                        self._on_hw_hit(payload)
                    elif kind == "hw_error":
                        self._on_hw_error(str(payload))
                    elif kind == "hw_finish":
                        self._on_hw_finish(str(payload))
                    elif kind == "file_done":
                        self._on_file_done(payload)
                    elif kind == "file_error":
                        self._on_file_error(str(payload))
                    elif kind == "file_cancelled":
                        self._on_file_cancelled()
                    elif kind == "struct_done":
                        self._on_struct_done(payload)
                    elif kind == "struct_error":
                        self._on_struct_error(str(payload))
                    elif kind == "struct_cancelled":
                        self._on_struct_cancelled()
                    elif kind == "pointer_done":
                        self._on_pointer_done(*payload)
                    elif kind == "pointer_error":
                        self._on_pointer_error(str(payload))
                    elif kind == "pointer_cancelled":
                        self._on_pointer_cancelled()
                except Exception as exc:
                    self._set_status(f"Внутренняя ошибка: {exc}")
        except queue.Empty:
            pass
        self.after(80, self._poll_events)

    def _handle_progress(self, done: int, total: int, found: int) -> None:
        fraction = min(1.0, done / total) if total > 0 else 0.0
        self.progress.set(fraction)
        found_text = f"{found:,}".replace(",", " ")
        self._set_status(
            f"Сканирование… {fraction * 100:.0f}% · найдено: {found_text}"
        )

    def _on_scan_done(self, first: bool, stats: ScanStats) -> None:
        self.scanning = False
        self.progress.set(1.0)
        self.page = 0
        self._render_scan_page()
        self._update_scan_buttons()
        self._update_frozen_label()

        if first and stats.snapshot_bytes:
            self._set_mode("changed")
            mb = stats.snapshot_bytes / 1024 / 1024
            self._set_status(
                f"Снимок памяти создан ({mb:.0f} МБ). Измените значение в программе "
                "и нажмите «Следующее сканирование»."
            )
        elif stats.found == 0:
            self._set_status(
                "Совпадений не найдено. Измените условия или начните новое сканирование."
            )
        else:
            found_text = f"{stats.found:,}".replace(",", " ")
            message = f"Найдено: {found_text} · {stats.elapsed:.2f} с"
            if stats.truncated:
                message += " · достигнут лимит результатов"
            self._set_status(message)
        self.after(1200, self._clear_progress_if_idle)

    def _clear_progress_if_idle(self) -> None:
        if not self.closing and not self.scanning:
            self.progress.set(0)

    def _set_mode(self, mode: str) -> None:
        self.mode_menu.set(LABEL_BY_MODE[mode])
        self._update_value_fields()

    def _on_scan_error(self, message: str) -> None:
        self.scanning = False
        self.progress.set(0)
        self.page = 0
        self._render_scan_page()
        self._update_scan_buttons()
        self._set_status(f"Ошибка сканирования: {message}")
        messagebox.showerror("Ошибка сканирования", message, parent=self)

    def _on_scan_cancelled(self) -> None:
        self.scanning = False
        self.progress.set(0)
        self.page = 0
        self._render_scan_page()
        self._update_scan_buttons()
        self._set_status("Сканирование остановлено.")

    # ------------------------------------------------------------------
    # Advanced feature events
    # ------------------------------------------------------------------

    def _hw_window_alive(self) -> Optional["WriteWatchWindow"]:
        window = self._hw_window
        try:
            if window is not None and window.winfo_exists():
                return window
        except Exception:
            pass
        self._hw_window = None
        return None

    def _on_hw_hit(self, hit: debugger.WriteHit) -> None:
        window = self._hw_window_alive()
        if window is not None:
            window.add_hit(hit, self.watcher.hits if self.watcher else 1)
        instruction = hit.instruction or "(нет дизассемблера)"
        self._set_status(
            f"Запись в 0x{hit.address:X}: {instruction} (IP 0x{hit.ip:X})"
        )

    def _on_hw_error(self, message: str) -> None:
        window = self._hw_window_alive()
        if window is not None:
            window.add_error(message)
        self._set_status(f"Наблюдение: {message}")

    def _on_hw_finish(self, reason: str) -> None:
        window = self._hw_window_alive()
        if window is not None:
            window.finish(reason)
        self.watcher = None
        self._set_status(f"Наблюдение завершено: {reason}")
        self._update_scan_buttons()

    def _on_file_error(self, message: str) -> None:
        self.scanning = False
        self.progress.set(0)
        self._complex_thread = None
        self._update_scan_buttons()
        self._set_status(f"Ошибка сканирования файла: {message}")
        messagebox.showerror("Ошибка файла", message, parent=self)

    def _on_file_cancelled(self) -> None:
        self.scanning = False
        self.progress.set(0)
        self._complex_thread = None
        self._update_scan_buttons()
        self._set_status("Сканирование файла остановлено.")

    def _on_struct_error(self, message: str) -> None:
        self.scanning = False
        self.progress.set(0)
        self._complex_thread = None
        self._update_scan_buttons()
        self._set_status(f"Ошибка поиска структур: {message}")
        messagebox.showerror("Ошибка структуры", message, parent=self)

    def _on_struct_cancelled(self) -> None:
        self.scanning = False
        self.progress.set(0)
        self._complex_thread = None
        self._update_scan_buttons()
        self._set_status("Поиск структур остановлен.")

    def _on_pointer_error(self, message: str) -> None:
        self.scanning = False
        self.progress.set(0)
        self._complex_thread = None
        self._update_scan_buttons()
        self._set_status(f"Ошибка поиска указателей: {message}")
        messagebox.showerror("Ошибка указателей", message, parent=self)

    def _on_pointer_cancelled(self) -> None:
        self.scanning = False
        self.progress.set(0)
        self._complex_thread = None
        self._update_scan_buttons()
        self._set_status("Поиск указателей остановлен.")

    def _on_freeze_lost(self, count: int) -> None:
        self._update_frozen_label()
        self._render_scan_page()
        self._render_saved()
        self._set_status(
            f"Не удалось записать {count} замороженных значений (адрес стал недоступен)."
        )

    # ------------------------------------------------------------------
    # Selection helpers, freeze, delete, edit
    # ------------------------------------------------------------------

    def _selected_scan_indices(self) -> List[int]:
        result = []
        for iid in self.scan_tree.selection():
            try:
                result.append(int(iid))
            except ValueError:
                continue
        return result

    def _selected_saved_indices(self) -> List[int]:
        result = []
        for iid in self.saved_tree.selection():
            try:
                result.append(int(iid))
            except ValueError:
                continue
        return sorted(set(result))

    def _on_scan_click(self, event: tk.Event) -> None:
        if self.scan_tree.identify_region(event.x, event.y) != "cell":
            return
        if self.scan_tree.identify_column(event.x) != "#1":
            return
        row = self.scan_tree.identify_row(event.y)
        if row:
            try:
                self._toggle_freeze_scan(int(row))
            except Exception as exc:
                self._set_status(f"Ошибка заморозки: {exc}")

    def _on_scan_double(self, event: tk.Event) -> None:
        if self.scan_tree.identify_column(event.x) == "#1":
            return
        row = self.scan_tree.identify_row(event.y)
        if row:
            self.scan_tree.selection_set(row)
            self._edit_scan_row(int(row))

    def _on_saved_click(self, event: tk.Event) -> None:
        if self.saved_tree.identify_region(event.x, event.y) != "cell":
            return
        if self.saved_tree.identify_column(event.x) != "#1":
            return
        row = self.saved_tree.identify_row(event.y)
        if row:
            try:
                self._toggle_freeze_saved(int(row))
            except Exception as exc:
                self._set_status(f"Ошибка заморозки: {exc}")

    def _on_saved_double(self, event: tk.Event) -> None:
        if self.saved_tree.identify_column(event.x) == "#1":
            return
        row = self.saved_tree.identify_row(event.y)
        if row:
            self.saved_tree.selection_set(row)
            self._edit_saved_row(int(row))

    def _popup_menu(
        self, event: tk.Event, tree: ttk.Treeview, menu: tk.Menu
    ) -> None:
        row = tree.identify_row(event.y)
        if not row:
            return
        if row not in tree.selection():
            tree.selection_set(row)
        try:
            menu.tk_popup(event.x_root, event.y_root)
        finally:
            menu.grab_release()

    def _freeze_value_for_scan(self, index: int) -> Tuple[str, Any]:
        if self.scanner.type_key is None:
            raise ValueError("Нет типа значения")
        if index < 0 or index >= self.scanner.result_count:
            raise ValueError("Строка не найдена")
        value_type = TYPE_BY_KEY[self.scanner.type_key]
        if value_type.is_string:
            raise ValueError("Строковые значения нельзя замораживать")
        address = int(self.scanner.addresses[index])
        value = None
        if self.process is not None and self.process.alive:
            values, valid = read_numeric_values(
                self.process,
                np.asarray([address], dtype=np.uint64),
                value_type,
            )
            if valid[0]:
                value = cast_to_type(value_type.key, values[0])
        if value is None and self.scanner.values is not None:
            value = cast_to_type(value_type.key, self.scanner.values[index])
        if value is None:
            raise ValueError("Не удалось прочитать значение")
        return value_type.key, value

    def _freeze_origin_for(self, key: Tuple[int, str]) -> str:
        for entry in self.saved_entries:
            if (entry.address, entry.type_key) == key:
                return "saved"
        return "scan"

    def _toggle_freeze_scan(self, index: int) -> None:
        if self.scanner.type_key is None:
            return
        address = int(self.scanner.addresses[index])
        key = (address, self.scanner.type_key)
        if key in self.frozen:
            del self.frozen[key]
        else:
            type_key, value = self._freeze_value_for_scan(index)
            self.frozen[key] = FrozenValue(
                type_key, value, self._freeze_origin_for(key)
            )
        self._refresh_lock_row(self.scan_tree, str(index), key)
        self._update_frozen_label()

    def _set_freeze_scan_selected(self, freeze: bool) -> None:
        indices = self._selected_scan_indices()
        if not indices:
            return
        if self.scanner.type_key is None:
            return
        for index in indices:
            address = int(self.scanner.addresses[index])
            key = (address, self.scanner.type_key)
            if freeze and key not in self.frozen:
                try:
                    type_key, value = self._freeze_value_for_scan(index)
                except Exception as exc:
                    self._set_status(f"Ошибка заморозки: {exc}")
                    continue
                self.frozen[key] = FrozenValue(
                    type_key, value, self._freeze_origin_for(key)
                )
            elif not freeze and key in self.frozen:
                del self.frozen[key]
            self._refresh_lock_row(self.scan_tree, str(index), key)
        self._update_frozen_label()

    def _toggle_freeze_scan_selected(self) -> None:
        indices = self._selected_scan_indices()
        if not indices or self.scanner.type_key is None:
            return
        first_key = (int(self.scanner.addresses[indices[0]]), self.scanner.type_key)
        self._set_freeze_scan_selected(first_key not in self.frozen)

    def _toggle_freeze_saved(self, index: int) -> None:
        if index < 0 or index >= len(self.saved_entries):
            return
        entry = self.saved_entries[index]
        value_type = TYPE_BY_KEY.get(entry.type_key)
        if value_type is None or value_type.is_string:
            raise ValueError("Строковые значения нельзя замораживать")
        key = (entry.address, entry.type_key)
        if key in self.frozen:
            del self.frozen[key]
        else:
            self.frozen[key] = FrozenValue(
                entry.type_key, cast_to_type(entry.type_key, entry.value), "saved"
            )
        self._refresh_lock_row(self.saved_tree, str(index), key)
        self._update_frozen_label()

    def _set_freeze_saved_selected(self, freeze: bool) -> None:
        indices = self._selected_saved_indices()
        if not indices:
            return
        for index in indices:
            if index >= len(self.saved_entries):
                continue
            entry = self.saved_entries[index]
            value_type = TYPE_BY_KEY.get(entry.type_key)
            if value_type is None or value_type.is_string:
                continue
            key = (entry.address, entry.type_key)
            if freeze:
                self.frozen[key] = FrozenValue(
                    entry.type_key, cast_to_type(entry.type_key, entry.value), "saved"
                )
            else:
                self.frozen.pop(key, None)
            self._refresh_lock_row(self.saved_tree, str(index), key)
        self._update_frozen_label()

    def _toggle_freeze_saved_selected(self) -> None:
        indices = self._selected_saved_indices()
        if not indices:
            return
        first = self.saved_entries[indices[0]]
        key = (first.address, first.type_key)
        self._set_freeze_saved_selected(key not in self.frozen)

    def _refresh_lock_row(
        self, tree: ttk.Treeview, iid: str, key: Tuple[int, str]
    ) -> None:
        if not tree.exists(iid):
            return
        frozen = key in self.frozen
        tree.set(iid, "lock", "X" if frozen else "")
        tree.item(iid, tags=("frozen",) if frozen else ())

    def _delete_scan_selected(self) -> None:
        indices = self._selected_scan_indices()
        if not indices or self.scanner.type_key is None:
            return
        keep = np.ones(self.scanner.result_count, dtype=bool)
        keep[indices] = False
        value_type = TYPE_BY_KEY[self.scanner.type_key]
        for index in indices:
            address = int(self.scanner.addresses[index])
            key = (address, self.scanner.type_key)
            frozen = self.frozen.get(key)
            if frozen is not None and frozen.origin == "scan":
                del self.frozen[key]
        self.scanner.addresses = self.scanner.addresses[keep]
        if value_type.is_string:
            strings = self.scanner.string_values or []
            self.scanner.string_values = [
                value for value, keep_it in zip(strings, keep) if keep_it
            ]
            previous = self.scanner.previous_string_values
            if previous is not None:
                self.scanner.previous_string_values = [
                    value for value, keep_it in zip(previous, keep) if keep_it
                ]
        else:
            if self.scanner.values is not None:
                self.scanner.values = self.scanner.values[keep]
            if self.scanner.previous_values is not None:
                self.scanner.previous_values = self.scanner.previous_values[keep]
        self._render_scan_page()
        self._set_status(f"Удалено строк: {len(indices)}")
        self._update_frozen_label()

    def _clear_scan(self) -> None:
        if self.scanner.result_count == 0 and not self.scanner.has_snapshot:
            return
        if not messagebox.askyesno(
            "Очистить результаты",
            "Удалить все результаты текущего сканирования?",
            parent=self,
        ):
            return
        self._reset_scan()
        self._set_status("Результаты очищены.")

    def _add_selected_to_saved(self) -> None:
        indices = self._selected_scan_indices()
        if not indices or self.scanner.type_key is None:
            return
        if self.scanner.type_key is None:
            return
        added = 0
        for index in indices:
            address = int(self.scanner.addresses[index])
            type_key = self.scanner.type_key
            value_type = TYPE_BY_KEY[type_key]
            if value_type.is_string:
                strings = self.scanner.string_values or []
                value = strings[index] if index < len(strings) else b""
            else:
                value = (
                    cast_to_type(type_key, self.scanner.values[index])
                    if self.scanner.values is not None
                    else 0
                )
            self._add_or_update_saved(address, type_key, value)
            key = (address, type_key)
            if key in self.frozen:
                self.frozen[key].origin = "saved"
            added += 1
        self._render_saved()
        self._set_status(f"Добавлено в список адресов: {added}")
        self.tabs.set("Список адресов")

    def _add_or_update_saved(self, address: int, type_key: str, value: Any) -> None:
        for entry in self.saved_entries:
            if entry.address == address and entry.type_key == type_key:
                entry.value = value
                return
        self.saved_entries.append(SavedEntry(address, type_key, value))

    def _edit_scan_selected(self) -> None:
        indices = self._selected_scan_indices()
        if indices:
            self._edit_scan_row(indices[0])

    def _edit_scan_row(self, index: int) -> None:
        if self.scanner.type_key is None or index < 0 or index >= self.scanner.result_count:
            return
        type_key = self.scanner.type_key
        value_type = TYPE_BY_KEY[type_key]
        address = int(self.scanner.addresses[index])
        current = self._scan_value_text(index)
        if value_type.is_string:
            strings = self.scanner.string_values or []
            if index < len(strings):
                current = self._edit_value_text(type_key, strings[index])
        elif self.scanner.values is not None and index < self.scanner.values.size:
            current = self._edit_value_text(type_key, self.scanner.values[index])
        key = (address, type_key)

        def on_submit(
            addr: int, chosen_type: str, value_text: str, frozen: bool, _note: str
        ) -> None:
            value = parse_value(chosen_type, value_text)
            if self.process is None or not self.process.alive:
                raise ValueError("Процесс не открыт")
            if not self.process.write(addr, encode_value(chosen_type, value)):
                raise ValueError("Не удалось записать значение в память")
            if value_type.is_numeric and self.scanner.values is not None:
                self.scanner.values[index] = value
            elif value_type.is_string:
                strings = self.scanner.string_values or []
                if index < len(strings):
                    strings[index] = value
                self.scanner.string_values = strings
            if frozen:
                self.frozen[key] = FrozenValue(
                    chosen_type,
                    cast_to_type(chosen_type, value),
                    self._freeze_origin_for(key),
                )
            else:
                self.frozen.pop(key, None)
            self._render_scan_page()
            self._update_frozen_label()
            self._set_status(f"Значение записано по адресу {self._format_address(addr)}.")

        self._show_dialog(
            title="Изменить значение",
            process=self.process,
            type_keys=[type_key],
            on_submit=on_submit,
            address=address,
            type_key=type_key,
            value_text=current,
            frozen=key in self.frozen,
            address_locked=True,
            type_locked=True,
            show_note=False,
        )

    def _add_saved_entry(self) -> None:
        if self.process is None or not self.process.alive:
            messagebox.showinfo("Процесс не открыт", "Сначала откройте процесс.", parent=self)
            return

        def on_submit(
            address: int, type_key: str, value_text: str, frozen: bool, note: str
        ) -> None:
            value_type = TYPE_BY_KEY[type_key]
            if value_text.strip():
                value = parse_value(type_key, value_text)
            else:
                if value_type.is_string:
                    data = self.process.read(address, 256)  # type: ignore[union-attr]
                    if data is None:
                        raise ValueError("Не удалось прочитать память по этому адресу")
                    value = data.split(b"\x00", 1)[0]
                else:
                    data = self.process.read(address, value_type.size)  # type: ignore[union-attr]
                    if data is None or len(data) < value_type.size:
                        raise ValueError("Не удалось прочитать память по этому адресу")
                    value = cast_to_type(
                        type_key, decode_value(type_key, data)
                    )
            if frozen:
                if value_type.is_string:
                    raise ValueError("Строковые значения нельзя замораживать")
                assert self.process is not None
                if not self.process.write(address, encode_value(type_key, value)):
                    raise ValueError("Не удалось записать значение в память")
            self._add_or_update_saved(address, type_key, value)
            for entry in self.saved_entries:
                if entry.address == address and entry.type_key == type_key:
                    entry.note = note
                    break
            key = (address, type_key)
            if frozen:
                self.frozen[key] = FrozenValue(
                    type_key, cast_to_type(type_key, value), "saved"
                )
            else:
                self.frozen.pop(key, None)
            self._render_saved()
            self._update_frozen_label()
            self._set_status(f"Адрес добавлен: {self._format_address(address)}")

        self._show_dialog(
            title="Добавить адрес",
            process=self.process,
            type_keys=[t.key for t in VALUE_TYPES],
            on_submit=on_submit,
            value_text="",
            show_note=True,
            allow_read=True,
        )

    def _edit_saved_selected(self) -> None:
        indices = self._selected_saved_indices()
        if indices:
            self._edit_saved_row(indices[0])

    def _edit_saved_row(self, index: int) -> None:
        if index < 0 or index >= len(self.saved_entries):
            return
        entry = self.saved_entries[index]
        type_key = entry.type_key
        value_type = TYPE_BY_KEY[type_key]
        if value_type.is_string:
            value_text = (
                entry.value.decode("utf-8", errors="replace")
                if isinstance(entry.value, (bytes, bytearray))
                else str(entry.value)
            )
        else:
            value_text = self._edit_value_text(type_key, entry.value)
        key = (entry.address, type_key)

        def on_submit(
            addr: int, chosen_type: str, text: str, frozen: bool, note: str
        ) -> None:
            value = parse_value(chosen_type, text)
            if self.process is None or not self.process.alive:
                raise ValueError("Процесс не открыт")
            if not self.process.write(addr, encode_value(chosen_type, value)):
                raise ValueError("Не удалось записать значение в память")
            entry.value = value
            entry.note = note
            if frozen:
                self.frozen[key] = FrozenValue(
                    chosen_type, cast_to_type(chosen_type, value), "saved"
                )
            else:
                self.frozen.pop(key, None)
            self._render_saved()
            self._update_frozen_label()
            self._set_status(f"Значение записано: {self._format_address(addr)}")

        self._show_dialog(
            title="Изменить адрес",
            process=self.process,
            type_keys=[type_key],
            on_submit=on_submit,
            address=entry.address,
            type_key=type_key,
            value_text=value_text,
            frozen=key in self.frozen,
            address_locked=True,
            type_locked=True,
            show_note=True,
            note=entry.note,
        )

    def _write_selected_saved(self) -> None:
        indices = self._selected_saved_indices()
        if not indices:
            return
        if self.process is None or not self.process.alive:
            return
        written = 0
        for index in indices:
            if index >= len(self.saved_entries):
                continue
            entry = self.saved_entries[index]
            if TYPE_BY_KEY[entry.type_key].is_string:
                continue
            if self.process.write(entry.address, encode_value(entry.type_key, entry.value)):
                written += 1
                key = (entry.address, entry.type_key)
                if key in self.frozen:
                    self.frozen[key].value = cast_to_type(entry.type_key, entry.value)
        self._set_status(f"Записано значений: {written}")

    def _write_all_saved(self) -> None:
        if not self.saved_entries:
            return
        if self.process is None or not self.process.alive:
            messagebox.showinfo("Процесс не открыт", "Сначала откройте процесс.", parent=self)
            return
        written = 0
        failed = 0
        for entry in self.saved_entries:
            if self.process.write(entry.address, encode_value(entry.type_key, entry.value)):
                written += 1
                key = (entry.address, entry.type_key)
                if key in self.frozen:
                    self.frozen[key].value = cast_to_type(entry.type_key, entry.value)
            else:
                failed += 1
        self._refresh_saved_values()
        self._set_status(
            f"Записано: {written}" + (f" · ошибок: {failed}" if failed else "")
        )

    def _remove_saved_selected(self) -> None:
        indices = self._selected_saved_indices()
        if not indices:
            if self.saved_entries and messagebox.askyesno(
                "Очистить список",
                "Ничего не выбрано. Очистить весь список адресов?",
                parent=self,
            ):
                for entry in self.saved_entries:
                    key = (entry.address, entry.type_key)
                    frozen = self.frozen.get(key)
                    if frozen is not None and frozen.origin == "saved":
                        del self.frozen[key]
                self.saved_entries.clear()
                self._render_saved()
                self._update_frozen_label()
            return
        for index in sorted(indices, reverse=True):
            if index >= len(self.saved_entries):
                continue
            entry = self.saved_entries.pop(index)
            key = (entry.address, entry.type_key)
            frozen = self.frozen.get(key)
            if frozen is not None and frozen.origin == "saved":
                del self.frozen[key]
        self._render_saved()
        self._update_frozen_label()

    def _copy_scan_address(self) -> None:
        indices = self._selected_scan_indices()
        if not indices or self.scanner.type_key is None:
            return
        address = int(self.scanner.addresses[indices[0]])
        self.clipboard_clear()
        self.clipboard_append(self._format_address(address))
        self._set_status(f"Адрес скопирован: {self._format_address(address)}")

    def _copy_saved_address(self) -> None:
        indices = self._selected_saved_indices()
        if not indices:
            return
        address = self.saved_entries[indices[0]].address
        self.clipboard_clear()
        self.clipboard_append(self._format_address(address))
        self._set_status(f"Адрес скопирован: {self._format_address(address)}")

    # ------------------------------------------------------------------
    # Formula scan
    # ------------------------------------------------------------------

    def _open_formula_dialog(self) -> None:
        if self.scanning:
            return
        if self.process is None or not self.process.alive:
            messagebox.showinfo("Процесс не открыт", "Сначала откройте процесс.", parent=self)
            return
        value_type = TYPE_BY_LABEL.get(self.type_menu.get())
        if value_type is None:
            return
        if value_type.is_string:
            messagebox.showinfo(
                "Строки",
                "Поиск по формуле работает только с числами. Выберите "
                "числовой тип в панели сканирования.",
                parent=self,
            )
            return
        FormulaDialog(self, value_type.label, self._start_formula_scan)

    def _start_formula_scan(self, expression: str, y_offset: int) -> None:
        if self.scanning:
            return
        if self.process is None or not self.process.alive:
            return
        value_type = TYPE_BY_LABEL.get(self.type_menu.get())
        if value_type is None:
            return
        self.scanning = True
        self.cancel_event = threading.Event()
        self.progress.set(0)
        self._update_scan_buttons()
        self._set_status(f"Поиск по формуле «{expression}»…")
        self._scan_thread = threading.Thread(
            target=self._formula_worker,
            args=(
                self.process,
                value_type.key,
                expression,
                y_offset,
                ALIGNMENT_BY_LABEL.get(self.alignment_menu.get(), 0),
                bool(self.writable_switch.get()),
                bool(self.module_switch.get()),
                self._parse_positive_int(
                    self.limit_entry.get(), scan_engine.DEFAULT_MAX_RESULTS
                ),
            ),
            name="formula",
            daemon=True,
        )
        self._scan_thread.start()

    def _formula_worker(
        self,
        process: memcore.Process,
        type_key: str,
        expression: str,
        y_offset: int,
        alignment: int,
        writable_only: bool,
        module_only: bool,
        max_results: int,
    ) -> None:
        def progress_callback(done: int, total: int, found: int) -> None:
            now = time.monotonic()
            if now - self._progress_last >= 0.08 or done >= total:
                self._progress_last = now
                self.scan_queue.put(("progress", (done, total, found)))

        try:
            stats = self.scanner.formula_scan(
                process,
                type_key,
                expression,
                y_offset=y_offset,
                alignment=alignment,
                writable_only=writable_only,
                module_only=module_only,
                max_results=max_results,
                progress=progress_callback,
                cancel=self.cancel_event,
            )
            self.scan_queue.put(("done", (True, stats)))
        except ScanCancelled:
            self.scan_queue.put(("cancelled", None))
        except Exception as exc:
            self.scan_queue.put(("error", str(exc)))

    # ------------------------------------------------------------------
    # Hardware write breakpoint
    # ------------------------------------------------------------------

    def _selected_address(self) -> Optional[int]:
        indices = self._selected_scan_indices()
        if indices and self.scanner.type_key is not None:
            if 0 <= indices[0] < self.scanner.result_count:
                return int(self.scanner.addresses[indices[0]])
        saved = self._selected_saved_indices()
        if saved and saved[0] < len(self.saved_entries):
            return self.saved_entries[saved[0]].address
        return None

    def _watch_writer(self) -> None:
        if self.process is None or not self.process.alive:
            messagebox.showinfo("Процесс не открыт", "Сначала откройте процесс.", parent=self)
            return
        if self.watcher is not None and self.watcher.running:
            messagebox.showinfo(
                "Наблюдение уже идёт",
                "Остановите текущее наблюдение в окне «Кто пишет…».",
                parent=self,
            )
            return
        address = self._selected_address()
        if address is None:
            messagebox.showinfo(
                "Адрес не выбран",
                "Выберите строку в результатах сканирования или в списке адресов.",
                parent=self,
            )
            return
        if not messagebox.askyesno(
            "Аппаратная точка останова",
            "ArtMemory подключится к процессу отладчиком и поставит аппаратную "
            "точку останова на запись.\n\n"
            "Процесс может на мгновение замереть. Для защищённых игр нужны "
            "права администратора. Продолжить?",
            parent=self,
        ):
            return

        if self._hw_window is not None and self._hw_window.winfo_exists():
            self._hw_window.destroy()
        window = WriteWatchWindow(self, address, self._stop_hw_watcher)
        self._hw_window = window

        def on_hit(hit: debugger.WriteHit) -> None:
            self.scan_queue.put(("hw_hit", hit))

        def on_error(message: str) -> None:
            self.scan_queue.put(("hw_error", message))

        def on_finish(reason: str) -> None:
            self.scan_queue.put(("hw_finish", reason))

        self.watcher = debugger.HardwareWriteWatcher(
            self.process.pid,
            address,
            is_64=self.process.arch != "x86",
            on_hit=on_hit,
            on_error=on_error,
            on_finish=on_finish,
            max_hits=100,
        )
        try:
            self.watcher.start()
        except Exception as exc:
            self.watcher = None
            window.add_error(str(exc))
            messagebox.showerror("Ошибка наблюдения", str(exc), parent=self)
            return
        self._set_status(
            f"Наблюдение за записью в 0x{address:X}. Измените значение в игре."
        )
        self._update_scan_buttons()

    def _stop_hw_watcher(self) -> None:
        if self.watcher is not None:
            self.watcher.stop()

    # ------------------------------------------------------------------
    # Pointer scan
    # ------------------------------------------------------------------

    def _find_pointer(self) -> None:
        address = self._selected_address()
        if address is None:
            messagebox.showinfo(
                "Адрес не выбран",
                "Выберите строку в результатах сканирования или в списке адресов.",
                parent=self,
            )
            return
        PointerDialog(
            self,
            address,
            lambda level, offset, results: self._start_pointer_scan(
                address, level, offset, results
            ),
        )

    def _start_pointer_scan(
        self, address: int, max_level: int, max_offset: int, max_results: int
    ) -> None:
        if self.scanning:
            messagebox.showinfo(
                "Идёт операция",
                "Дождитесь окончания текущего сканирования или нажмите «Стоп».",
                parent=self,
            )
            return
        if self.process is None or not self.process.alive:
            messagebox.showinfo("Процесс не открыт", "Сначала откройте процесс.", parent=self)
            return
        self.scanning = True
        self.cancel_event = threading.Event()
        self.progress.set(0)
        self._update_scan_buttons()
        self._set_status(
            f"Поиск указателей на 0x{address:X} (уровней: {max_level})…"
        )
        self._complex_thread = threading.Thread(
            target=self._pointer_worker,
            args=(self.process, address, max_level, max_offset, max_results),
            name="pointers",
            daemon=True,
        )
        self._complex_thread.start()

    def _pointer_worker(
        self,
        process: memcore.Process,
        address: int,
        max_level: int,
        max_offset: int,
        max_results: int,
    ) -> None:
        try:
            chains = find_pointers(
                process,
                address,
                max_level=max_level,
                max_offset=max_offset,
                max_results=max_results,
                cancel=self.cancel_event,
            )
            self.scan_queue.put(("pointer_done", (address, chains)))
        except ScanCancelled:
            self.scan_queue.put(("pointer_cancelled", None))
        except Exception as exc:
            self.scan_queue.put(("pointer_error", str(exc)))

    def _on_pointer_done(self, address: int, chains: List[List[Any]]) -> None:
        self.scanning = False
        self.progress.set(0)
        self._complex_thread = None
        self._update_scan_buttons()
        if self._pointer_window is not None and self._pointer_window.winfo_exists():
            self._pointer_window.destroy()
        self._pointer_window = PointerResultWindow(self, address, chains)
        self._set_status(
            f"Указателей найдено: {len(chains)} (адрес 0x{address:X})."
        )

    # ------------------------------------------------------------------
    # File scanner
    # ------------------------------------------------------------------

    def _update_file_fields(self) -> None:
        if not hasattr(self, "file_value_entry"):
            return
        value_type = TYPE_BY_LABEL.get(self.file_type_menu.get())
        if value_type is not None and value_type.is_string:
            self.file_mode_menu.configure(state="disabled")
            self.file_mode_menu.set("Точное значение")
        else:
            self.file_mode_menu.configure(state="normal")
        mode = self.file_mode_menu.get()
        if mode == "Точное значение":
            self.file_value_label.grid()
            self.file_value_entry.grid()
            self.file_min_label.grid_remove()
            self.file_min_entry.grid_remove()
            self.file_max_label.grid_remove()
            self.file_max_entry.grid_remove()
        else:
            self.file_value_label.grid_remove()
            self.file_value_entry.grid_remove()
            self.file_min_label.grid()
            self.file_min_entry.grid()
            self.file_max_label.grid()
            self.file_max_entry.grid()

    def _open_file(self) -> None:
        if self.scanning:
            return
        path = filedialog.askopenfilename(
            parent=self,
            title="Открыть файл сохранения",
            filetypes=[
                ("Сохранения и бинарные файлы", "*.sav *.dat *.bin"),
                ("Все файлы", "*.*"),
            ],
        )
        if not path:
            return
        self.file_path = path
        self.file_matches = []
        self.file_pending = {}
        try:
            size = os.path.getsize(path)
            size_text = f"{size / 1024 / 1024:.1f} МБ"
        except OSError:
            size_text = "?"
        self.file_label.configure(
            text=f"{os.path.basename(path)} · {size_text}"
        )
        self.file_tree.delete(*self.file_tree.get_children())
        self.file_results_label.configure(text="Совпадений: 0")
        self._update_scan_buttons()
        self._set_status(f"Файл открыт: {path}")

    def _start_file_scan(self) -> None:
        if self.scanning:
            return
        if not self.file_path:
            messagebox.showinfo("Файл не открыт", "Сначала откройте файл.", parent=self)
            return
        try:
            value_type = TYPE_BY_LABEL[self.file_type_menu.get()]
            mode_label = self.file_mode_menu.get()
            mode = "exact" if mode_label == "Точное значение" else "between"
            value = minimum = maximum = None
            if mode == "exact":
                value = parse_value(value_type.key, self.file_value_entry.get())
            else:
                minimum = parse_value(value_type.key, self.file_min_entry.get())
                maximum = parse_value(value_type.key, self.file_max_entry.get())
                if minimum > maximum:
                    raise ValueError("Минимум не может быть больше максимума")
            alignment = int(self.file_alignment_menu.get())
        except Exception as exc:
            messagebox.showerror("Проверьте параметры", str(exc), parent=self)
            return
        if self.file_pending and not messagebox.askyesno(
            "Несохранённые правки",
            "Есть несохранённые изменения. Начать новое сканирование и "
            "потерять их?",
            parent=self,
        ):
            return

        self.file_pending = {}
        self.scanning = True
        self.cancel_event = threading.Event()
        self._progress_last = 0.0
        self.progress.set(0)
        self._update_scan_buttons()
        self._set_status("Сканирование файла…")
        self._complex_thread = threading.Thread(
            target=self._file_scan_worker,
            args=(
                self.file_path,
                value_type.key,
                mode,
                value,
                minimum,
                maximum,
                alignment,
            ),
            name="file-scan",
            daemon=True,
        )
        self._complex_thread.start()

    def _file_scan_worker(
        self,
        path: str,
        type_key: str,
        mode: str,
        value: Any,
        minimum: Any,
        maximum: Any,
        alignment: int,
    ) -> None:
        def progress_callback(done: int, total: int, found: int) -> None:
            now = time.monotonic()
            if now - self._progress_last >= 0.08 or done >= total:
                self._progress_last = now
                self.scan_queue.put(("progress", (done, total, found)))

        try:
            stats = filescan.scan_file(
                path,
                type_key,
                mode,
                value=value,
                minimum=minimum,
                maximum=maximum,
                alignment=alignment,
                max_results=filescan.DEFAULT_MAX_RESULTS,
                progress=progress_callback,
                cancel=self.cancel_event,
            )
            self.scan_queue.put(("file_done", stats))
        except filescan.FileScanCancelled:
            self.scan_queue.put(("file_cancelled", None))
        except Exception as exc:
            self.scan_queue.put(("file_error", str(exc)))

    def _on_file_done(self, stats: filescan.FileScanStats) -> None:
        self.scanning = False
        self.progress.set(0)
        self.file_matches = stats.matches
        self.file_pending.clear()
        self._render_file_matches()
        self._update_scan_buttons()
        message = (
            f"Файл: найдено {len(stats.matches):,} за {stats.elapsed:.2f} с"
        ).replace(",", " ")
        if stats.truncated:
            message += " · достигнут лимит"
        self._set_status(message)

    def _render_file_matches(self) -> None:
        tree = self.file_tree
        tree.delete(*tree.get_children())
        shown = self.file_matches[:2000]
        for index, match in enumerate(shown):
            pending = self.file_pending.get(match.offset)
            if pending and pending[0] == match.type_key:
                value_text = format_value(match.type_key, pending[1])
                tags = ("pending",)
            else:
                value_text = match.formatted
                tags = ()
            try:
                preview = filescan.preview_bytes(self.file_path or "", match.offset, 24)
            except Exception:
                preview = ""
            tree.insert(
                "",
                "end",
                iid=str(index),
                values=(
                    f"0x{match.offset:X}",
                    TYPE_BY_KEY[match.type_key].label,
                    value_text,
                    preview,
                ),
                tags=tags,
            )
        total = len(self.file_matches)
        note = f"Совпадений: {total:,}".replace(",", " ")
        if total > len(shown):
            note += f" (показаны первые {len(shown)})"
        if self.file_pending:
            note += f" · правок: {len(self.file_pending)}"
        self.file_results_label.configure(text=note)

    def _edit_file_selected(self) -> None:
        if not self.file_path:
            return
        selection = self.file_tree.selection()
        if not selection:
            return
        try:
            index = int(selection[0])
        except ValueError:
            return
        if index < 0 or index >= len(self.file_matches):
            return
        match = self.file_matches[index]
        pending = self.file_pending.get(match.offset)
        current = pending[1] if pending else match.value
        value_type = TYPE_BY_KEY[match.type_key]
        text = (
            current.decode("utf-8", errors="replace")
            if isinstance(current, (bytes, bytearray))
            else self._edit_value_text(match.type_key, current)
        )

        def on_submit(value_text: str) -> None:
            value = parse_value(match.type_key, value_text)
            self.file_pending[match.offset] = (match.type_key, value)
            self._render_file_matches()
            self._update_scan_buttons()
            self._set_status(
                f"Подготовлено изменение по смещению 0x{match.offset:X}. "
                "Нажмите «Записать в файл»."
            )

        SimpleValueDialog(
            self,
            f"Изменить значение · 0x{match.offset:X}",
            value_type.label,
            text,
            on_submit,
            hint="Изменение применится к файлу только после «Записать в файл».",
        )

    def _write_file(self) -> None:
        if not self.file_path:
            return
        if not self.file_pending:
            messagebox.showinfo(
                "Нет изменений",
                "Сначала измените хотя бы одно значение («Изменить значение»).",
                parent=self,
            )
            return
        if not messagebox.askyesno(
            "Записать в файл",
            f"Записать {len(self.file_pending)} изменений в "
            f"«{os.path.basename(self.file_path)}»?\n\n"
            "Будет создана резервная копия .bak (если её ещё нет).",
            parent=self,
        ):
            return
        try:
            _count, backup = filescan.write_file_values(
                self.file_path, self.file_pending
            )
        except Exception as exc:
            messagebox.showerror("Ошибка записи", str(exc), parent=self)
            return
        for match in self.file_matches:
            pending = self.file_pending.get(match.offset)
            if pending and pending[0] == match.type_key:
                match.value = pending[1]
        self.file_pending.clear()
        self._render_file_matches()
        self._update_scan_buttons()
        extra = f" · резервная копия: {os.path.basename(backup)}" if backup else ""
        self._set_status(f"Файл сохранён{extra}")

    # ------------------------------------------------------------------
    # Structure search
    # ------------------------------------------------------------------

    def _add_struct_row_clicked(self) -> None:
        offset = 0
        try:
            for row in self.struct_rows:
                field_type = TYPE_BY_LABEL[row["type"].get()]
                text = row["offset"].get().strip()
                value = int(text, 16) if text.lower().startswith("0x") else int(text)
                offset = max(offset, value + field_type.size)
        except Exception:
            offset = 0
        self._add_struct_row("int32", offset, "")

    def _add_struct_row(
        self, type_key: str, offset: int, value_text: str
    ) -> None:
        frame = ctk.CTkFrame(self.struct_rows_frame, fg_color="transparent")
        frame.grid(
            row=len(self.struct_rows),
            column=0,
            columnspan=4,
            sticky="ew",
            pady=1,
        )
        frame.grid_columnconfigure(2, weight=1)

        type_menu = ctk.CTkOptionMenu(
            frame,
            values=[t.label for t in VALUE_TYPES],
            width=150,
            font=FONT_SMALL,
            command=lambda _v: None,
        )
        type_menu.set(TYPE_BY_KEY[type_key].label)
        type_menu.grid(row=0, column=0, sticky="w", padx=(2, 6))

        offset_entry = ctk.CTkEntry(
            frame, width=90, font=FONT_SMALL, placeholder_text="смещение"
        )
        offset_entry.insert(0, str(offset))
        offset_entry.grid(row=0, column=1, sticky="w", padx=(0, 6))

        value_entry = ctk.CTkEntry(
            frame, font=FONT_SMALL, placeholder_text="значение (пусто = *)"
        )
        if value_text:
            value_entry.insert(0, value_text)
        value_entry.grid(row=0, column=2, sticky="ew", padx=(0, 6))

        row_data = {
            "frame": frame,
            "type": type_menu,
            "offset": offset_entry,
            "value": value_entry,
        }
        remove = ctk.CTkButton(
            frame,
            text="✕",
            width=30,
            height=26,
            font=FONT_SMALL,
            fg_color="#4a3030",
            hover_color="#663b3b",
            command=lambda: self._remove_struct_row(row_data),
        )
        remove.grid(row=0, column=3, sticky="e", padx=(0, 2))
        row_data["remove"] = remove
        self.struct_rows.append(row_data)

    def _remove_struct_row(self, row_data: Dict[str, Any]) -> None:
        if row_data in self.struct_rows:
            self.struct_rows.remove(row_data)
        try:
            row_data["frame"].destroy()
        except Exception:
            pass

    def _collect_struct_fields(self) -> List[StructFieldSpec]:
        fields: List[StructFieldSpec] = []
        for index, row in enumerate(self.struct_rows, start=1):
            value_type = TYPE_BY_LABEL.get(row["type"].get())
            if value_type is None:
                raise ValueError(f"Поле {index}: выберите тип")
            text = row["offset"].get().strip()
            if not text:
                raise ValueError(f"Поле {index}: укажите смещение")
            offset = int(text, 16) if text.lower().startswith("0x") else int(text)
            if offset < 0:
                raise ValueError(f"Поле {index}: отрицательное смещение")
            raw_value = row["value"].get().strip()
            value = (
                parse_value(value_type.key, raw_value) if raw_value else None
            )
            fields.append(
                StructFieldSpec(value_type.key, offset, value, f"Поле {index}")
            )
        if not fields:
            raise ValueError("Добавьте хотя бы одно поле")
        if not any(field.value is not None for field in fields):
            raise ValueError(
                "Укажите значение хотя бы для одного поля — иначе структура "
                "совпадёт почти с любой памятью"
            )
        return fields

    def _start_struct_scan(self) -> None:
        if self.scanning:
            return
        if self.process is None or not self.process.alive:
            messagebox.showinfo("Процесс не открыт", "Сначала откройте процесс.", parent=self)
            return
        try:
            fields = self._collect_struct_fields()
        except Exception as exc:
            messagebox.showerror("Проверьте структуру", str(exc), parent=self)
            return
        alignment_text = self.struct_alignment_menu.get()
        alignment = ALIGNMENT_BY_LABEL.get(alignment_text, 0)
        self.scanning = True
        self.cancel_event = threading.Event()
        self._progress_last = 0.0
        self.progress.set(0)
        self._update_scan_buttons()
        self._set_status("Поиск структуры в памяти…")
        self._complex_thread = threading.Thread(
            target=self._struct_scan_worker,
            args=(
                self.process,
                fields,
                alignment,
                bool(self.struct_writable_switch.get()),
                bool(self.struct_module_switch.get()),
            ),
            name="structure",
            daemon=True,
        )
        self._complex_thread.start()

    def _struct_scan_worker(
        self,
        process: memcore.Process,
        fields: List[StructFieldSpec],
        alignment: int,
        writable_only: bool,
        module_only: bool,
    ) -> None:
        def progress_callback(done: int, total: int, found: int) -> None:
            now = time.monotonic()
            if now - self._progress_last >= 0.08 or done >= total:
                self._progress_last = now
                self.scan_queue.put(("progress", (done, total, found)))

        try:
            stats = self.scanner.scan_structure(
                process,
                fields,
                alignment=alignment,
                writable_only=writable_only,
                module_only=module_only,
                progress=progress_callback,
                cancel=self.cancel_event,
            )
            self.scan_queue.put(("struct_done", stats))
        except ScanCancelled:
            self.scan_queue.put(("struct_cancelled", None))
        except Exception as exc:
            self.scan_queue.put(("struct_error", str(exc)))

    def _on_struct_done(self, stats) -> None:
        self.scanning = False
        self.progress.set(0)
        self.struct_bases = [int(base) for base in stats.bases]
        self._render_struct_results()
        self._update_scan_buttons()
        message = (
            f"Структур найдено: {len(self.struct_bases):,} за {stats.elapsed:.2f} с"
        ).replace(",", " ")
        if stats.truncated:
            message += " · достигнут лимит"
        self._set_status(message)

    def _render_struct_results(self) -> None:
        tree = self.struct_tree
        tree.delete(*tree.get_children())
        for index, base in enumerate(self.struct_bases[:2000]):
            tree.insert(
                "",
                "end",
                iid=str(index),
                values=(f"0x{base:X}", self._module_text(base)),
            )
        self.struct_results_label.configure(
            text=f"Баз: {len(self.struct_bases)}"
        )

    def _selected_struct_base(self) -> Optional[int]:
        selection = self.struct_tree.selection()
        if not selection:
            return None
        try:
            index = int(selection[0])
        except ValueError:
            return None
        if 0 <= index < len(self.struct_bases):
            return self.struct_bases[index]
        return None

    def _copy_struct_base(self) -> None:
        base = self._selected_struct_base()
        if base is None:
            return
        self.clipboard_clear()
        self.clipboard_append(f"0x{base:X}")
        self._set_status(f"Базовый адрес скопирован: 0x{base:X}")

    def _struct_find_pointer(self) -> None:
        base = self._selected_struct_base()
        if base is None:
            messagebox.showinfo(
                "Строка не выбрана",
                "Выберите базовый адрес в результатах поиска структур.",
                parent=self,
            )
            return
        PointerDialog(
            self,
            base,
            lambda level, offset, results: self._start_pointer_scan(
                base, level, offset, results
            ),
        )

    # ------------------------------------------------------------------
    # Stealth mode
    # ------------------------------------------------------------------

    def _toggle_stealth(self) -> None:
        if self._stealth_applied:
            stealth.restore_window_title(self, self._stealth_original_title)
            self._stealth_applied = False
            self._set_status(
                "Заголовок окна восстановлен. Потоки остаются скрытыми от "
                "отладчика до завершения программы."
            )
            return
        if not messagebox.askyesno(
            "Стелс-режим",
            "Включить стелс-режим?\n\n"
            "• потоки ArtMemory будут скрыты от отладчика "
            "(ThreadHideFromDebugger, необратимо до выхода);\n"
            "• заголовок окна станет «System Configuration»;\n"
            "• окно исчезнет из панели задач/Alt+Tab;\n"
            "• консоль будет скрыта (если есть).\n\n"
            "Полностью убрать процесс из диспетчера задач из "
            "пользовательского режима невозможно.",
            parent=self,
        ):
            return
        report = stealth.apply_stealth(self, "System Configuration")
        self._stealth_original_title = str(report.get("old_title") or APP_TITLE)
        self._stealth_applied = True
        self._show_dialog_info("Стелс-режим", stealth.stealth_report_text(report))
        self._set_status("Стелс-режим включён.")

    def _show_dialog_info(self, title: str, text: str) -> None:
        messagebox.showinfo(title, text, parent=self)

    # ------------------------------------------------------------------
    # Freeze
    # ------------------------------------------------------------------

    def _clear_frozen_origin(self, origin: str) -> None:
        for key in [k for k, value in self.frozen.items() if value.origin == origin]:
            del self.frozen[key]
        self._update_frozen_label()

    def _update_frozen_label(self) -> None:
        if hasattr(self, "frozen_label"):
            self.frozen_label.configure(text=f"Заморожено: {len(self.frozen)}")

    def _freeze_loop(self) -> None:
        while not self._freeze_stop.is_set() and not self.closing:
            failed = 0
            with self.process_lock:
                process = self.process
                if process is not None and process.alive and self.frozen:
                    for key, frozen in list(self.frozen.items()):
                        try:
                            data = encode_value(frozen.type_key, frozen.value)
                        except Exception:
                            self.frozen.pop(key, None)
                            failed += 1
                            continue
                        try:
                            ok = process.write(key[0], data)
                        except Exception:
                            ok = False
                        if ok:
                            frozen.failures = 0
                        else:
                            frozen.failures += 1
                            if frozen.failures >= 10:
                                self.frozen.pop(key, None)
                                failed += 1
            if failed:
                self.scan_queue.put(("freeze_lost", failed))
            self._freeze_stop.wait(FREEZE_INTERVAL)

    # ------------------------------------------------------------------
    # Save / load address list
    # ------------------------------------------------------------------

    def _save_table(self) -> None:
        if not self.saved_entries:
            messagebox.showinfo(
                "Список пуст", "Добавьте адреса перед сохранением.", parent=self
            )
            return
        path = filedialog.asksaveasfilename(
            parent=self,
            title="Сохранить список адресов",
            defaultextension=".json",
            filetypes=[("ArtMemory table", "*.json"), ("All files", "*.*")],
        )
        if not path:
            return
        entries = []
        for entry in self.saved_entries:
            key = (entry.address, entry.type_key)
            frozen = key in self.frozen
            value = self.frozen[key].value if frozen else entry.value
            item: Dict[str, Any] = {
                "address": f"0x{entry.address:X}",
                "type": entry.type_key,
                "frozen": frozen,
                "note": entry.note,
            }
            if TYPE_BY_KEY[entry.type_key].is_string:
                data = value if isinstance(value, (bytes, bytearray)) else str(value).encode()
                item["text_b64"] = base64.b64encode(bytes(data)).decode("ascii")
            else:
                item["value"] = value if not isinstance(value, np.generic) else value.item()
            entries.append(item)
        payload = {
            "version": 1,
            "process": self.process.name if self.process else "",
            "entries": entries,
        }
        try:
            with open(path, "w", encoding="utf-8") as handle:
                json.dump(payload, handle, ensure_ascii=False, indent=2)
        except Exception as exc:
            messagebox.showerror("Ошибка сохранения", str(exc), parent=self)
            return
        self._set_status(f"Список сохранён: {os.path.basename(path)}")

    def _load_table(self) -> None:
        path = filedialog.askopenfilename(
            parent=self,
            title="Загрузить список адресов",
            filetypes=[("ArtMemory table", "*.json"), ("All files", "*.*")],
        )
        if not path:
            return
        try:
            with open(path, "r", encoding="utf-8") as handle:
                payload = json.load(handle)
            raw_entries = payload.get("entries", [])
            if not isinstance(raw_entries, list):
                raise ValueError("Некорректный формат файла")
        except Exception as exc:
            messagebox.showerror("Ошибка загрузки", str(exc), parent=self)
            return

        if self.saved_entries and not messagebox.askyesno(
            "Заменить список?",
            "Текущий список адресов будет заменён данными из файла. Продолжить?",
            parent=self,
        ):
            return

        saved_process = payload.get("process") or "?"
        if (
            self.process is not None
            and saved_process not in ("", "?")
            and saved_process.casefold() != self.process.name.casefold()
        ):
            if not messagebox.askyesno(
                "Другой процесс",
                f"Файл сохранён для «{saved_process}», а открыт "
                f"«{self.process.name}». Всё равно загрузить?",
                parent=self,
            ):
                return

        new_entries: List[SavedEntry] = []
        frozen_flags: List[bool] = []
        errors = 0
        for item in raw_entries:
            try:
                address = int(str(item["address"]), 16)
                type_key = str(item["type"])
                value_type = TYPE_BY_KEY[type_key]
                if value_type.is_string:
                    value = base64.b64decode(item.get("text_b64", ""))
                else:
                    raw_value = item.get("value")
                    value = cast_to_type(type_key, raw_value)
                new_entries.append(
                    SavedEntry(address, type_key, value, str(item.get("note", "")))
                )
                frozen_flags.append(bool(item.get("frozen")))
            except Exception:
                errors += 1

        for entry in self.saved_entries:
            key = (entry.address, entry.type_key)
            frozen = self.frozen.get(key)
            if frozen is not None and frozen.origin == "saved":
                del self.frozen[key]
        self.saved_entries = new_entries

        frozen_count = 0
        if self.process is not None and self.process.alive:
            for entry, was_frozen in zip(new_entries, frozen_flags):
                if not was_frozen:
                    continue
                if TYPE_BY_KEY[entry.type_key].is_string:
                    continue
                key = (entry.address, entry.type_key)
                self.frozen[key] = FrozenValue(
                    entry.type_key,
                    cast_to_type(entry.type_key, entry.value),
                    "saved",
                )
                try:
                    self.process.write(
                        entry.address, encode_value(entry.type_key, entry.value)
                    )
                    frozen_count += 1
                except Exception:
                    pass

        self._render_saved()
        self._update_frozen_label()
        message = f"Загружено адресов: {len(new_entries)}"
        if frozen_count:
            message += f" · заморожено: {frozen_count}"
        if errors:
            message += f" · пропущено: {errors}"
        self._set_status(message)

    # ------------------------------------------------------------------
    # Dialog helper / status / shutdown
    # ------------------------------------------------------------------

    def _show_dialog(self, **kwargs: Any) -> None:
        if self._dialog is not None and self._dialog.winfo_exists():
            self._dialog.destroy()
        self._dialog = AddressDialog(self, **kwargs)

    def _set_status(self, text: str) -> None:
        if hasattr(self, "status_label") and not self.closing:
            self.status_label.configure(text=text)

    def _on_close(self) -> None:
        if self.closing:
            return
        self.closing = True
        self.cancel_event.set()
        self._freeze_stop.set()
        if self.watcher is not None:
            try:
                self.watcher.stop(wait=False)
            except Exception:
                pass
            self.watcher = None
        if self.scanning and self._scan_thread is not None:
            try:
                self._scan_thread.join(timeout=1.5)
            except Exception:
                pass
        if self._complex_thread is not None:
            try:
                self._complex_thread.join(timeout=1.5)
            except Exception:
                pass
        if self._stealth_applied:
            try:
                stealth.restore_window_title(self, self._stealth_original_title)
            except Exception:
                pass
        with self.process_lock:
            if self.process is not None:
                self.process.close()
                self.process = None
        try:
            self.destroy()
        except Exception:
            pass


def run() -> None:
    app = App()
    app.mainloop()
