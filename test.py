"""Тренировочная цель для ArtMemory.

Запустите этот файл, затем откройте ArtMemory, найдите процесс python.exe
с указанным в заголовке PID и потренируйтесь на значениях ниже.
"""

from __future__ import annotations

import ctypes
import os
import random
import sys
import tkinter as tk
from typing import Any, Dict, List, Tuple

BG = "#1b1d21"
PANEL = "#252a31"
PANEL_ALT = "#2c323a"
FG = "#e7edf4"
MUTED = "#94a1b2"
ACCENT = "#2f7d5a"
BLUE = "#1f6aa5"
DANGER = "#8a3030"
WARN = "#b78b2a"

FONT = ("Segoe UI", 10)
FONT_BOLD = ("Segoe UI", 10, "bold")
FONT_TITLE = ("Segoe UI", 16, "bold")
FONT_MONO = ("Consolas", 10)

TEXT_BUFFER_SIZE = 64
INITIAL_TEXT = "ArtMoneyTestTarget"


class Target:
    """Values live in ctypes buffers with stable addresses."""

    def __init__(self) -> None:
        self.health = ctypes.c_int32(1337)
        self.money = ctypes.c_int32(500000)
        self.ammo = ctypes.c_int32(123)
        self.energy = ctypes.c_int32(777777)
        self.speed = ctypes.c_float(2.75)
        self.armor = ctypes.c_double(1234.5678)
        self.level = ctypes.c_uint8(42)
        self.name = ctypes.create_string_buffer(
            INITIAL_TEXT.encode("utf-8"), TEXT_BUFFER_SIZE
        )

    def reset(self) -> None:
        self.health.value = 1337
        self.money.value = 500000
        self.ammo.value = 123
        self.energy.value = 777777
        self.speed.value = 2.75
        self.armor.value = 1234.5678
        self.level.value = 42
        ctypes.memset(self.name, 0, TEXT_BUFFER_SIZE)
        self.name.value = INITIAL_TEXT.encode("utf-8")

    def address(self, field: str) -> int:
        return ctypes.addressof(getattr(self, field))


ROWS: List[Tuple[str, str, str, str]] = [
    ("health", "Здоровье", "Int32", "1337"),
    ("money", "Деньги", "Int32", "500000"),
    ("ammo", "Патроны", "Int32", "123"),
    ("energy", "Энергия", "Int32", "777777 · для «Неизвестного значения»"),
    ("speed", "Скорость", "Float", "2.75"),
    ("armor", "Броня", "Double", "1234.5678"),
    ("level", "Уровень", "UInt8", "42"),
    ("name", "Имя", "Строка UTF-8", "ArtMoneyTestTarget"),
]


class TestApp:
    def __init__(self) -> None:
        self.target = Target()
        self.root = tk.Tk()
        self.root.title(f"ArtMemory Test Target — PID {os.getpid()}")
        self.root.geometry("980x760")
        self.root.minsize(900, 700)
        self.root.configure(bg=BG)

        self.value_vars: Dict[str, tk.StringVar] = {}
        self.address_labels: Dict[str, tk.Label] = {}
        self.auto_var = tk.BooleanVar(value=False)
        self.topmost_var = tk.BooleanVar(value=False)
        self.status_var = tk.StringVar(value="Готово. Откройте ArtMemory и найдите этот PID.")

        self._build()
        self._refresh()
        self.root.after(120, self._refresh_loop)
        self.root.after(900, self._auto_loop)
        self.root.attributes("-topmost", False)

    # ------------------------------------------------------------------
    # UI
    # ------------------------------------------------------------------

    def _build(self) -> None:
        outer = tk.Frame(self.root, bg=BG)
        outer.pack(fill="both", expand=True, padx=14, pady=12)

        title = tk.Label(
            outer,
            text="ArtMemory Test Target",
            bg=BG,
            fg=FG,
            font=FONT_TITLE,
            anchor="w",
        )
        title.pack(fill="x")
        subtitle = tk.Label(
            outer,
            text=(
                f"PID {os.getpid()} · python.exe · "
                "адреса можно копировать кликом"
            ),
            bg=BG,
            fg=MUTED,
            font=FONT,
            anchor="w",
        )
        subtitle.pack(fill="x", pady=(0, 8))

        instructions = tk.Label(
            outer,
            text=(
                "1. Запустите ArtMemory и откройте процесс python.exe с этим PID.\n"
                "2. Int32: 1337 — здоровье, 500000 — деньги, 123 — патроны.\n"
                "3. Float: 2.75 — скорость; Double: 1234.5678 — броня; UInt8: 42 — уровень.\n"
                "4. Строка: ArtMoneyTestTarget.\n"
                "5. «Неизвестное значение»: энергия 777777 — измените её и нажмите "
                "«Следующее сканирование».\n"
                "6. Заморозка в ArtMemory (колонка F) перекрывает кнопки этого окна."
            ),
            bg=PANEL,
            fg="#cbd5e1",
            font=FONT,
            justify="left",
            anchor="w",
            padx=12,
            pady=10,
        )
        instructions.pack(fill="x", pady=(0, 10))

        table = tk.Frame(outer, bg=PANEL)
        table.pack(fill="x")
        table.grid_columnconfigure(0, weight=0)
        table.grid_columnconfigure(1, weight=0)
        table.grid_columnconfigure(2, weight=0)
        table.grid_columnconfigure(3, weight=1)
        table.grid_columnconfigure(4, weight=1)

        headers = ["Параметр", "Тип", "Значение", "Адрес", "Начальное значение"]
        for column, text in enumerate(headers):
            tk.Label(
                table,
                text=text,
                bg=PANEL,
                fg=MUTED,
                font=FONT_BOLD,
                anchor="w",
                padx=8,
                pady=7,
            ).grid(row=0, column=column, sticky="ew")

        for row_index, (field, title_text, type_text, initial) in enumerate(
            ROWS, start=1
        ):
            background = PANEL_ALT if row_index % 2 == 0 else PANEL
            tk.Label(
                table,
                text=title_text,
                bg=background,
                fg=FG,
                font=FONT_BOLD,
                anchor="w",
                padx=8,
                pady=5,
            ).grid(row=row_index, column=0, sticky="ew")
            tk.Label(
                table,
                text=type_text,
                bg=background,
                fg=MUTED,
                font=FONT,
                anchor="w",
                padx=8,
                pady=5,
            ).grid(row=row_index, column=1, sticky="ew")

            value_var = tk.StringVar()
            self.value_vars[field] = value_var
            tk.Label(
                table,
                textvariable=value_var,
                bg=background,
                fg="#7ee2b8",
                font=("Consolas", 12, "bold"),
                anchor="w",
                padx=8,
                pady=5,
            ).grid(row=row_index, column=2, sticky="ew")

            address_label = tk.Label(
                table,
                text=f"0x{self.target.address(field):X}",
                bg=background,
                fg="#8fc7ff",
                font=FONT_MONO,
                anchor="w",
                padx=8,
                pady=5,
                cursor="hand2",
            )
            address_label.grid(row=row_index, column=3, sticky="ew")
            address_label.bind(
                "<Button-1>",
                lambda _event, label=address_label: self._copy_address(label),
            )
            self.address_labels[field] = address_label

            tk.Label(
                table,
                text=initial,
                bg=background,
                fg="#aeb9c6",
                font=FONT,
                anchor="w",
                padx=8,
                pady=5,
            ).grid(row=row_index, column=4, sticky="ew")

        controls = tk.Frame(outer, bg=BG)
        controls.pack(fill="x", pady=(12, 2))

        self._button(controls, "Здоровье −7", lambda: self._change("health", -7), DANGER)
        self._button(controls, "Здоровье +10", lambda: self._change("health", 10), ACCENT)
        self._button(controls, "Деньги +100", lambda: self._change("money", 100), ACCENT)
        self._button(controls, "Деньги −50", lambda: self._change("money", -50), DANGER)
        self._button(controls, "Патроны −1", lambda: self._change("ammo", -1), DANGER)

        controls_more = tk.Frame(outer, bg=BG)
        controls_more.pack(fill="x", pady=(0, 2))
        self._button(controls_more, "Патроны +5", lambda: self._change("ammo", 5), ACCENT)
        self._button(controls_more, "Энергия ±", self._change_energy, BLUE)
        self._button(
            controls_more, "Скорость +0.25", lambda: self._change("speed", 0.25), BLUE
        )
        self._button(controls_more, "Броня +1.5", lambda: self._change("armor", 1.5), BLUE)
        self._button(controls_more, "Уровень +1", lambda: self._change("level", 1), BLUE)

        controls2 = tk.Frame(outer, bg=BG)
        controls2.pack(fill="x", pady=(0, 6))
        self._button(controls2, "Случайно всё", self._randomize, WARN)
        self._button(controls2, "Сбросить", self._reset, "#4a5058")

        name_label = tk.Label(controls2, text="  Строка:", bg=BG, fg=FG, font=FONT)
        name_label.pack(side="left", padx=(10, 4))
        self.name_entry = tk.Entry(
            controls2,
            bg=PANEL_ALT,
            fg=FG,
            insertbackground=FG,
            font=FONT,
            width=24,
        )
        self.name_entry.insert(0, INITIAL_TEXT)
        self.name_entry.pack(side="left", padx=4)
        self._button(controls2, "Записать", self._set_name, BLUE)

        toggles = tk.Frame(outer, bg=BG)
        toggles.pack(fill="x", pady=(2, 6))
        tk.Checkbutton(
            toggles,
            text="Авто-изменение значений (для «Изменилось»)",
            variable=self.auto_var,
            bg=BG,
            fg=FG,
            selectcolor=PANEL,
            activebackground=BG,
            activeforeground=FG,
            font=FONT,
            anchor="w",
        ).pack(side="left")
        tk.Checkbutton(
            toggles,
            text="Поверх окон",
            variable=self.topmost_var,
            command=self._toggle_topmost,
            bg=BG,
            fg=FG,
            selectcolor=PANEL,
            activebackground=BG,
            activeforeground=FG,
            font=FONT,
        ).pack(side="right")

        status = tk.Label(
            outer,
            textvariable=self.status_var,
            bg=PANEL,
            fg="#cbd5e1",
            font=FONT,
            anchor="w",
            padx=10,
            pady=7,
        )
        status.pack(fill="x", pady=(8, 0))

    def _button(
        self, parent: tk.Frame, text: str, command, color: str
    ) -> tk.Button:
        button = tk.Button(
            parent,
            text=text,
            command=command,
            bg=color,
            fg="#ffffff",
            activebackground=color,
            activeforeground="#ffffff",
            relief="flat",
            bd=0,
            font=FONT,
            padx=8,
            pady=5,
            cursor="hand2",
        )
        button.pack(side="left", padx=3, pady=3)
        return button

    # ------------------------------------------------------------------
    # Actions
    # ------------------------------------------------------------------

    def _copy_address(self, label: tk.Label) -> None:
        self.root.clipboard_clear()
        self.root.clipboard_append(label.cget("text"))
        self.status_var.set(f"Адрес скопирован: {label.cget('text')}")

    def _change(self, field: str, delta: Any) -> None:
        obj = getattr(self.target, field)
        if field == "level":
            obj.value = (int(obj.value) + int(delta)) % 256
        elif field in ("speed", "armor"):
            obj.value = obj.value + delta
        else:
            obj.value = obj.value + delta
            if field in ("health", "money", "ammo", "energy"):
                obj.value = max(0, obj.value)
        self._refresh()
        self.status_var.set(
            f"{field}: {self._display(field)} (измените значение и сделайте "
            "«Следующее сканирование» в ArtMemory)"
        )

    def _change_energy(self) -> None:
        self.target.energy.value = max(
            0, self.target.energy.value + random.randint(-15, 15)
        )
        self._refresh()
        self.status_var.set(
            f"Энергия: {self.target.energy.value} — хорошее значение для "
            "фильтра «Изменилось»/«Увеличилось»."
        )

    def _set_name(self) -> None:
        text = self.name_entry.get().strip()
        if not text:
            self.status_var.set("Строка не может быть пустой.")
            return
        data = text.encode("utf-8")[: TEXT_BUFFER_SIZE - 1]
        ctypes.memset(self.target.name, 0, TEXT_BUFFER_SIZE)
        self.target.name.value = data
        self._refresh()
        self.status_var.set(f"Строка изменена на «{text}».")

    def _randomize(self) -> None:
        self.target.health.value = random.randint(1, 2000)
        self.target.money.value = random.randint(0, 999999)
        self.target.ammo.value = random.randint(0, 500)
        self.target.energy.value = random.randint(0, 999999)
        self.target.speed.value = round(random.uniform(0.5, 9.5), 2)
        self.target.armor.value = round(random.uniform(0.0, 5000.0), 2)
        self.target.level.value = random.randint(0, 255)
        self._refresh()
        self.status_var.set("Все значения изменены случайно.")

    def _reset(self) -> None:
        self.target.reset()
        self._refresh()
        self.status_var.set("Значения сброшены к начальным.")

    def _toggle_topmost(self) -> None:
        self.root.attributes("-topmost", bool(self.topmost_var.get()))

    # ------------------------------------------------------------------
    # Timers
    # ------------------------------------------------------------------

    def _auto_loop(self) -> None:
        if self.auto_var.get():
            self.target.health.value = max(
                0, self.target.health.value - random.randint(0, 5)
            )
            self.target.money.value += random.randint(1, 75)
            self.target.ammo.value = max(0, self.target.ammo.value - random.randint(0, 2))
            self.target.energy.value = max(
                0, self.target.energy.value + random.randint(-10, 25)
            )
            self.target.speed.value = round(self.target.speed.value + 0.03, 3)
            self.target.armor.value = round(self.target.armor.value - 0.7, 3)
            if random.random() < 0.25:
                self.target.level.value = (self.target.level.value + 1) % 256
            self._refresh()
        self.root.after(900, self._auto_loop)

    def _refresh_loop(self) -> None:
        self._refresh()
        self.root.after(120, self._refresh_loop)

    # ------------------------------------------------------------------
    # Display
    # ------------------------------------------------------------------

    def _display(self, field: str) -> str:
        if field == "name":
            return self.target.name.value.decode("utf-8", errors="replace")
        if field in ("speed", "armor"):
            return f"{getattr(self.target, field).value:.4f}"
        return str(getattr(self.target, field).value)

    def _refresh(self) -> None:
        for field, _title, _type, _initial in ROWS:
            self.value_vars[field].set(self._display(field))

    def run(self) -> None:
        self.root.mainloop()


def main() -> None:
    if sys.platform != "win32":
        print("Этот тест предназначен для Windows (ArtMemory работает на Windows).")
    app = TestApp()
    print("ArtMemory Test Target")
    print(f"PID: {os.getpid()}")
    for field, title, type_text, initial in ROWS:
        print(
            f"  {title:10s} {type_text:14s} 0x{app.target.address(field):X}  {initial}"
        )
    print("\nИщите эти значения в процессе python.exe с указанным PID.")
    app.run()


if __name__ == "__main__":
    main()
