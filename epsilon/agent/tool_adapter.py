"""Convert typed Python callables into OpenAI-compatible JSON Schema tool definitions."""

from __future__ import annotations

import enum
import inspect
import typing
from typing import Any, Callable, Dict, get_args, get_origin, get_type_hints


def python_type_to_json_schema(annotation: Any) -> Dict[str, Any]:
    """Convert Python type annotations into JSON Schema."""
    if annotation is inspect.Parameter.empty:
        return {"type": "string"}

    origin = get_origin(annotation)
    args = get_args(annotation)

    if origin is typing.Union and type(None) in args:
        non_none = [a for a in args if a is not type(None)]
        return python_type_to_json_schema(non_none[0]) if non_none else {"type": "string"}

    if origin is typing.Literal:
        return {"enum": list(args)}

    if isinstance(annotation, type) and issubclass(annotation, enum.Enum):
        return {"type": "string", "enum": [e.value for e in annotation]}

    if origin in (list, typing.List):
        item_type = args[0] if args else str
        return {"type": "array", "items": python_type_to_json_schema(item_type)}

    if origin in (dict, typing.Dict):
        return {"type": "object", "additionalProperties": True}

    if annotation is str:
        return {"type": "string"}
    if annotation is int:
        return {"type": "integer"}
    if annotation is float:
        return {"type": "number"}
    if annotation is bool:
        return {"type": "boolean"}

    return {"type": "string"}


def function_to_openai_tool(func: Callable[..., Any]) -> Dict[str, Any]:
    """Build an OpenAI function-calling schema dictionary from a Python function."""
    sig = inspect.signature(func)
    try:
        hints = get_type_hints(func)
    except Exception:
        hints = {}

    properties: Dict[str, Any] = {}
    required: list[str] = []

    for name, param in sig.parameters.items():
        annotation = hints.get(name, param.annotation)
        schema = python_type_to_json_schema(annotation)
        if param.default is not inspect.Parameter.empty and param.default is not None:
            default_val = param.default.value if isinstance(param.default, enum.Enum) else param.default
            schema["default"] = default_val
        properties[name] = schema
        if param.default is inspect.Parameter.empty:
            required.append(name)

    doc = (func.__doc__ or "").strip().splitlines()[0] if func.__doc__ else "No description available."
    return {
        "type": "function",
        "function": {
            "name": func.__name__,
            "description": doc,
            "parameters": {
                "type": "object",
                "properties": properties,
                "required": required,
            },
        },
    }
