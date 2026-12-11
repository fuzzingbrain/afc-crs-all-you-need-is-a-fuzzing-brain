"""Execute a bounded bytes-to-bytes mutator inside the workspace container."""

import ast
import builtins
import importlib
import json
import sys
from pathlib import Path

MAX_BYTES = 8 * 1024 * 1024
MODULES = frozenset({"struct", "binascii", "zlib", "hashlib", "math"})
INTROSPECTION_PREFIXES = ("gi_", "cr_", "ag_", "f_", "tb_", "co_")


def validate_code(code):
    if not isinstance(code, str) or len(code) > 65536:
        raise ValueError("mutator code must be at most 64 KiB")
    tree = ast.parse(code)
    if not any(isinstance(n, ast.FunctionDef) and n.name == "mutate" for n in tree.body):
        raise ValueError("define mutate(seed: bytes) -> bytes")
    for node in ast.walk(tree):
        if isinstance(node, ast.Attribute) and (node.attr.startswith("_") or node.attr.startswith(INTROSPECTION_PREFIXES)):
            raise ValueError("private or interpreter attribute access is unavailable")
        if isinstance(node, ast.Attribute) and node.attr in ("format", "format_map"):
            raise ValueError("dynamic format fields are unavailable; use f-strings, percent formatting or struct.pack")
        if isinstance(node, ast.Name) and node.id.startswith("__"):
            raise ValueError("private names are unavailable")
        if isinstance(node, ast.alias) and node.asname and node.asname.startswith("__"):
            raise ValueError("private import aliases are unavailable")
        if isinstance(node, ast.Import) and any(n.name not in MODULES for n in node.names):
            raise ValueError("mutator imports are limited to " + ", ".join(sorted(MODULES)))
        if isinstance(node, ast.ImportFrom) and (node.level or node.module not in MODULES or
                any(n.name == "*" or n.name.startswith("_") for n in node.names)):
            raise ValueError("unsupported mutator import")
    return tree


def safe_import(name, globals=None, locals=None, fromlist=(), level=0):
    if level or name not in MODULES or any(item == "*" or item.startswith("_") for item in fromlist or ()):
        raise ImportError(name)
    return importlib.import_module(name)


def main():
    import resource
    script, seed, destination = map(Path, sys.argv[1:4])
    resource.setrlimit(resource.RLIMIT_AS, (512 << 20, 512 << 20))
    resource.setrlimit(resource.RLIMIT_CPU, (5, 5))
    runtime = {"python": sys.version.split()[0], "hash_randomization": sys.flags.hash_randomization}
    try:
        code = script.read_text()
        tree = validate_code(code)
        allowed = {name: getattr(builtins, name) for name in (
            "bytes", "bytearray", "memoryview", "len", "range", "enumerate", "zip", "int", "str", "bool",
            "min", "max", "abs", "sum", "sorted", "reversed", "list", "tuple", "dict", "set", "isinstance",
            "ord", "chr", "Exception", "ValueError", "IndexError", "OverflowError")}
        scope = {"__builtins__": {**allowed, "__import__": safe_import}}
        exec(compile(tree, "<mutator>", "exec"), scope)
        if seed.stat().st_size > MAX_BYTES:
            raise ValueError("seed exceeds 8 MiB")
        value = scope["mutate"](seed.read_bytes())
        if not isinstance(value, (bytes, bytearray, memoryview)) or len(value) > MAX_BYTES:
            raise ValueError("mutate must return at most 8 MiB of bytes")
        with destination.open("xb") as out:
            out.write(bytes(value))
        print(json.dumps({"ok": True, "size": len(value), **runtime}))
    except Exception as exc:
        print(json.dumps({"ok": False, "error": f"{type(exc).__name__}: {exc}", **runtime}))


if __name__ == "__main__":
    main()
