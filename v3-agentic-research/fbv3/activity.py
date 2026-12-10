"""Fixed, non-sensitive descriptions of agent shell work."""

import re
import shlex

LABELS = {"source": "Inspect or prepare source files", "build": "Compile the project",
          "configure": "Configure the build", "test": "Run project tests",
          "coverage": "Measure code coverage", "debug": "Inspect a failure in the debugger",
          "script": "Run an analysis script", "dependencies": "Prepare build dependencies"}


def command_kind(command: str) -> str:
    """Classify an executable, never return any part of its arguments."""
    if not isinstance(command, str) or len(command) > 65536:
        return ""
    try:
        lexer = shlex.shlex(command, posix=True, punctuation_chars=";&|()")
        lexer.whitespace_split = True
        tokens = list(lexer)
    except ValueError:
        return ""
    segments, current = [], []
    for token in tokens:
        if token and all(char in ";&|()" for char in token):
            if current:
                segments.append(current)
            current = []
        else:
            current.append(token)
    if current:
        segments.append(current)
    for words in segments:
        while words and (re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*=.*", words[0], re.S) or words[0] == "env"):
            words = words[1:]
        if not words:
            continue
        name = words[0].rsplit("/", 1)[-1]
        if name in ("cd", "set", "export"):
            continue
        if name in ("make", "gmake", "ninja"):
            return "test" if any(word in ("test", "check", "tests") for word in words[1:]) else "build"
        if name == "cmake":
            return "build" if "--build" in words[1:] else "configure"
        if re.fullmatch(r"(?:clang\+\+|clang|gcc|g\+\+|cc|c\+\+)(?:-[0-9]+)?", name):
            return "build"
        if name in ("ctest", "pytest", "meson-test"):
            return "test"
        if re.fullmatch(r"(?:llvm-cov|llvm-profdata|gcov)(?:-[0-9]+)?", name):
            return "coverage"
        if name in ("gdb", "lldb", "addr2line"):
            return "debug"
        if name in ("rg", "grep", "sed", "cat", "head", "tail", "find", "ls", "git", "awk", "wc", "file", "nm", "readelf"):
            return "source"
        if name in ("python", "python3", "perl", "ruby"):
            return "test" if words[1:3] == ["-m", "pytest"] else "script"
        if name in ("curl", "wget", "apt-get", "pkg-config"):
            return "dependencies"
        return ""
    return ""
