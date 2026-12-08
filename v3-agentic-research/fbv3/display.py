"""Copyable command hints for native and portable terminals."""

from __future__ import annotations

import ntpath
import os
import re
import shlex


def cli_command(*arguments: object) -> str:
    parts = ["fbv3", *(str(value) for value in arguments)]
    shell = os.environ.get("FBV3_COMMAND_SHELL", "")
    powershell = shell == "powershell" or (not shell and
        (os.name == "nt" or bool(ntpath.splitdrive(os.environ.get("FBV3_HOST_WORKSPACE", ""))[0])))
    if not powershell:
        return shlex.join(parts)
    # PowerShell literal strings double embedded apostrophes. POSIX's adjacent
    # single/double-quoted escape sequence does not work in Windows PowerShell.
    return " ".join(value if re.fullmatch(r"[A-Za-z0-9_@%+=:,./-]+", value) else
                    "'" + value.replace("'", "''") + "'" for value in parts)
