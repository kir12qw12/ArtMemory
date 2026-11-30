"""Safe mathematical formula parser for the "formula scan" feature.

The user writes an expression such as ``x * 2 == 100`` or ``x + y == 50`` and
the scanner evaluates it over a NumPy array of values:

* ``x`` — the value at the address being tested;
* ``y`` — the value stored at ``address + y_offset`` (second field).

Only a small, explicitly whitelisted subset of Python is allowed: arithmetic,
bit operations, comparisons, ``and``/``or``/``not`` and a few math functions.
There is no way to call arbitrary code, import modules or access attributes.
"""

from __future__ import annotations

import ast
from typing import Any, Callable, Dict

import numpy as np


class FormulaError(ValueError):
    """Raised for syntax errors or disallowed constructs."""


_ALLOWED_FUNCTIONS: Dict[str, Callable[..., Any]] = {
    "abs": np.abs,
    "min": np.minimum,
    "max": np.maximum,
    "round": np.round,
    "floor": np.floor,
    "ceil": np.ceil,
    "sqrt": np.sqrt,
    "sin": np.sin,
    "cos": np.cos,
    "tan": np.tan,
    "log": np.log,
    "log2": np.log2,
    "log10": np.log10,
    "exp": np.exp,
    "sign": np.sign,
}

_CONSTANTS: Dict[str, Any] = {"pi": np.pi, "e": np.e}

_ALLOWED_NODES = (
    ast.Expression,
    ast.BinOp,
    ast.UnaryOp,
    ast.BoolOp,
    ast.Compare,
    ast.Call,
    ast.Name,
    ast.Constant,
    ast.Load,
    ast.Add,
    ast.Sub,
    ast.Mult,
    ast.Div,
    ast.FloorDiv,
    ast.Mod,
    ast.Pow,
    ast.BitAnd,
    ast.BitOr,
    ast.BitXor,
    ast.LShift,
    ast.RShift,
    ast.UAdd,
    ast.USub,
    ast.Not,
    ast.Invert,
    ast.And,
    ast.Or,
    ast.Eq,
    ast.NotEq,
    ast.Lt,
    ast.LtE,
    ast.Gt,
    ast.GtE,
)


def _validate(node: ast.AST) -> None:
    if not isinstance(node, _ALLOWED_NODES):
        raise FormulaError(
            f"В формуле нельзя использовать «{type(node).__name__}». "
            "Разрешены числа, x, y, + − * / %, сравнения и функции "
            "abs/min/max/round/sqrt."
        )
    if isinstance(node, ast.Name):
        if node.id not in ("x", "y", *_ALLOWED_FUNCTIONS, *_CONSTANTS):
            raise FormulaError(
                f"Неизвестное имя «{node.id}». Используйте x, y и функции "
                "abs/min/max/round/sqrt."
            )
    if isinstance(node, ast.Call):
        if not isinstance(node.func, ast.Name):
            raise FormulaError("Можно вызывать только простые функции")
        if node.func.id not in _ALLOWED_FUNCTIONS:
            raise FormulaError(f"Неизвестная функция «{node.func.id}»")
        if node.keywords:
            raise FormulaError("Именованные аргументы в формулах не поддерживаются")
    for child in ast.iter_child_nodes(node):
        _validate(child)


def compile_formula(expression: str) -> Callable[[Any, Any], np.ndarray]:
    """Compile *expression* into a callable ``f(x, y) -> np.ndarray``.

    The returned array is boolean when the formula contains a comparison
    (the usual case) and numeric otherwise.
    """

    text = (expression or "").strip()
    if not text:
        raise FormulaError("Введите формулу, например: x * 2 == 100")
    if len(text) > 500:
        raise FormulaError("Слишком длинная формула (максимум 500 символов)")
    try:
        tree = ast.parse(text, mode="eval")
    except SyntaxError as exc:
        raise FormulaError(f"Синтаксическая ошибка: {exc.msg}") from exc
    _validate(tree)
    code = compile(tree, "<formula>", "eval")

    def evaluator(x: Any, y: Any = None) -> np.ndarray:
        env: Dict[str, Any] = {"__builtins__": {}}
        env.update(_CONSTANTS)
        env.update(_ALLOWED_FUNCTIONS)
        env["x"] = x
        env["y"] = 0 if y is None else y
        with np.errstate(all="ignore"):
            result = eval(code, env)  # noqa: S307 - AST is validated above
        return np.asarray(result)

    return evaluator


def validate_formula(expression: str) -> None:
    """Raise :class:`FormulaError` when *expression* cannot be used."""

    evaluator = compile_formula(expression)
    sample = np.array([1.0, 2.0, 3.0], dtype=np.float64)
    try:
        result = evaluator(sample, sample)
    except FormulaError:
        raise
    except Exception as exc:
        raise FormulaError(f"Формула не вычисляется: {exc}") from exc
    if result.shape not in ((), sample.shape):
        raise FormulaError("Формула должна возвращать одно значение на адрес")
