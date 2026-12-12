"""Versioned source-package matching for measured JVM class files."""
from __future__ import annotations

from pathlib import Path
import unicodedata

from fbv3.config import ConfigError

PATH_MAPPING = "path-v1"
LEGACY_PACKAGE_MAPPING = "package-v1"
PACKAGE_MAPPING = "package-v2"
PACKAGE_MAPPINGS = (LEGACY_PACKAGE_MAPPING, PACKAGE_MAPPING)
HEADER_LIMIT = 256 * 1024


def validate_mapping(value):
    if value not in (PATH_MAPPING, *PACKAGE_MAPPINGS):
        raise ConfigError("source_mapping must be path-v1, package-v1 or package-v2")
    return value


class _UnknownHeader(ValueError):
    pass


def _java_ignorable(char):
    number = ord(char)
    return number <= 8 or 14 <= number <= 27 or 127 <= number <= 159 or unicodedata.category(char) == "Cf"


def _java_start(char):
    return unicodedata.category(char) in ("Lu", "Ll", "Lt", "Lm", "Lo", "Nl", "Sc", "Pc")


def _java_part(char):
    return _java_start(char) or unicodedata.category(char) in ("Nd", "Mc", "Mn") or _java_ignorable(char)


def _identifier(value, kotlin, legacy):
    if kotlin or legacy:
        return bool(value) and value.replace("$", "_").isidentifier()
    return bool(value) and _java_start(value[0]) and all(_java_part(c) for c in value[1:])


def _translate_java(text, *, legacy=False):
    """Apply JLS 3.3 before recognizing comments or package identifiers."""
    if "\\u" not in text:
        return text
    output, pos, slashes, escaped_last = [], 0, 0, False
    while pos < len(text):
        char, translated = text[pos], False
        if char == "\\" and (escaped_last or slashes % 2 == 0) and text[pos + 1:pos + 2] == "u":
            end = pos + 2
            while end < len(text) and text[end] == "u":
                end += 1
            digits = text[end:end + 4]
            if len(digits) != 4 or any(c not in "0123456789abcdefABCDEF" for c in digits):
                # A truncated/invalid escape matters only if the header needs
                # to consume it. Earlier complete package declarations survive.
                output.append("\0" if legacy else "\ufffd")
                break
            char, pos, translated = chr(int(digits, 16)), end + 4, True
        else:
            pos += 1
        output.append(char)
        slashes = slashes + 1 if char == "\\" else 0
        escaped_last = translated
    return "".join(output).encode("utf-16-le", errors="surrogatepass").decode("utf-16-le", errors="surrogatepass")


def _tokens(text, kotlin, truncated, legacy):
    """Read only header tokens; string/comment contents cannot become names."""
    pos, size = 0, len(text)
    def complete(kind, value):
        if truncated and pos >= size:
            raise _UnknownHeader("header token continues beyond prefix")
        return kind, value
    if text.startswith("\ufeff"):
        pos = 1
    if kotlin and text[pos:].startswith("#!"):
        pos = text.find("\n", pos)
        if pos < 0:
            pos = size
    while pos < size:
        start, char = pos, text[pos]
        if char.isspace():
            if not kotlin and not legacy and char not in " \t\f\n":
                raise _UnknownHeader("unsupported Java header whitespace")
            pos += 1
            continue
        if text.startswith("//", pos):
            end = text.find("\n", pos + 2)
            pos = size if end < 0 else end
            continue
        if text.startswith("/*", pos):
            pos, depth = pos + 2, 1
            while depth and pos < size:
                if text.startswith("*/", pos):
                    depth, pos = depth - 1, pos + 2
                elif kotlin and text.startswith("/*", pos):
                    depth, pos = depth + 1, pos + 2
                else:
                    pos += 1
            if depth:
                raise _UnknownHeader("incomplete header comment")
            continue
        if text.startswith('"""', pos):
            pos += 3
            while True:
                end = text.find('"""', pos)
                if end < 0:
                    raise _UnknownHeader("incomplete text block")
                backslashes = len(text[:end]) - len(text[:end].rstrip("\\"))
                if kotlin or backslashes % 2 == 0:
                    pos = end + 3
                    break
                pos = end + 3
            if kotlin and "${" in text[start:pos]:
                raise _UnknownHeader("translated header literal")
            yield complete("literal", "")
            continue
        if char in "\"'":
            pos += 1
            while pos < size:
                if text[pos] == "\\":
                    pos += 2
                elif text[pos] == char:
                    pos += 1
                    break
                else:
                    pos += 1
            else:
                raise _UnknownHeader("incomplete header literal")
            if kotlin and "${" in text[start:pos]:
                raise _UnknownHeader("translated header literal")
            yield complete("literal", "")
            continue
        if kotlin and char == "`":
            end = text.find("`", pos + 1)
            if end < 0:
                raise _UnknownHeader("incomplete quoted identifier")
            value, pos = text[pos + 1:end], end + 1
            if not value or any(c in value for c in ".;/[]<>:\\\r\n") or any(ord(c) < 32 for c in value):
                raise _UnknownHeader("unsupported quoted package identifier")
            yield complete("quoted", value)
            continue
        start_identifier = char == "$" or char.isidentifier() if kotlin or legacy else _java_start(char)
        if start_identifier:
            pos += 1
            while pos < size and ((text[pos] == "$" or ("a" + text[pos]).isidentifier())
                                  if kotlin or legacy else _java_part(text[pos])):
                pos += 1
            value = text[start:pos]
            if not kotlin and not legacy:
                value = "".join(c for c in value if not _java_ignorable(c))
            yield complete("identifier", value)
            continue
        if char in ("\\", "\0", "\ufffd"):
            raise _UnknownHeader("unsupported header escape")
        pos += 1
        yield complete("symbol", char)
    if truncated:
        raise _UnknownHeader("header continues beyond prefix")
    yield ("end", "")


class _Header:
    def __init__(self, text, kotlin, truncated, legacy):
        self.legacy = legacy
        self.tokens = iter(_tokens(text, kotlin, truncated, legacy))
        self.current = next(self.tokens)

    def take(self):
        value = self.current
        if value[0] != "end":
            self.current = next(self.tokens)
        return value

    def group(self):
        pairs = {"(": ")", "[": "]", "{": "}"}
        stack = [pairs[self.take()[1]]]
        while stack:
            kind, value = self.take()
            if kind == "end" or len(stack) > 128:
                raise _UnknownHeader("incomplete header annotation")
            if kind != "symbol":
                continue
            if value in pairs:
                stack.append(pairs[value])
            elif value in pairs.values():
                if value != stack.pop():
                    raise _UnknownHeader("unbalanced header annotation")

    def name(self, kotlin):
        parts = []
        while True:
            kind, value = self.take()
            if not (kind == "identifier" and _identifier(value, kotlin, self.legacy) or kotlin and kind == "quoted"):
                raise _UnknownHeader("invalid package name")
            parts.append(value)
            if self.current != ("symbol", "."):
                return "/".join(parts)
            self.take()

    def annotation(self, kotlin):
        self.take()  # @
        if kotlin and self.current == ("identifier", "file"):
            self.take()
            if self.take() != ("symbol", ":"):
                raise _UnknownHeader("invalid file annotation")
            if self.current == ("symbol", "["):
                self.group()
                return
        self.name(kotlin)
        if self.current == ("symbol", "("):
            self.group()


def _parse_header(data, kotlin, truncated, legacy, encoding="utf-8"):
    try:
        text = data.decode(encoding, errors="replace")
        if not kotlin:
            text = _translate_java(text, legacy=legacy)
        if not legacy:
            text = text.replace("\r\n", "\n").replace("\r", "\n")
        header = _Header(text, kotlin, truncated, legacy)
        while header.current == ("symbol", "@"):
            header.annotation(kotlin)
        if header.current == ("identifier", "package"):
            header.take()
            package = header.name(kotlin)
            if not kotlin and header.current != ("symbol", ";"):
                raise _UnknownHeader("Java package declaration needs a semicolon")
            return package
        if not kotlin and not legacy and header.current[0] == "symbol" and header.current[1] != ";":
            raise _UnknownHeader("unsupported Java header token")
        return ""
    except (UnicodeError, _UnknownHeader):
        return None


def declared_package(path: Path, *, mapping=PACKAGE_MAPPING, encoding="utf-8") -> str | None:
    """Return the declared JVM package, or None when its header is uncertain."""
    if mapping not in PACKAGE_MAPPINGS:
        raise ConfigError("declared package parsing needs a versioned package mapping")
    kotlin = path.suffix in (".kt", ".kts")
    with path.open("rb") as stream:
        data = stream.read(8192)
        while True:
            extra = stream.read(1)
            value = _parse_header(data, kotlin, bool(extra), mapping == LEGACY_PACKAGE_MAPPING, encoding)
            if value is not None or not extra or len(data) >= HEADER_LIMIT:
                return value
            target = min(HEADER_LIMIT, len(data) * 2)
            data += extra + stream.read(target - len(data) - 1)


class SourceIndex(dict):
    def __init__(self, mapping=PATH_MAPPING, encoding=None):
        super().__init__()
        self.mapping = validate_mapping(mapping)
        from fbv3.jvm.source_encoding import validate
        self.encoding = validate(encoding) if encoding is not None else None
        self.packages = {}
        self.unresolved = []

    def add(self, path: Path, relative: str):
        paths = self.setdefault(path.name, [])
        if relative in paths:
            return
        paths.append(relative)
        if self.mapping in PACKAGE_MAPPINGS:
            package = declared_package(path, mapping=self.mapping, encoding=self.encoding or "utf-8")
            if package is None:
                self.unresolved.append(relative)
            else:
                self.packages.setdefault((package, path.name), []).append(relative)

    def matched(self, package: str, filename: str):
        if self.mapping in PACKAGE_MAPPINGS:
            matches = self.packages.get((package, filename), [])
        else:
            suffix = "/".join(filter(None, (package, filename)))
            matches = [path for path in self.get(filename, []) if path == suffix or path.endswith("/" + suffix)]
        return matches[0] if len(matches) == 1 else ""

    def summary(self):
        ambiguous = [{"package": package, "filename": filename, "paths": paths}
                     for (package, filename), paths in sorted(self.packages.items()) if len(paths) > 1]
        return {"format": "fbv3-jvm-source-map-v1", "mapping": self.mapping,
            **({"source_encoding": self.encoding} if self.encoding is not None else {}),
            "selected_files": sum(map(len, self.values())), "unresolved_headers": len(self.unresolved),
            "unresolved_files": self.unresolved[:20], "unresolved_files_truncated": len(self.unresolved) > 20,
            "ambiguous_source_groups": len(ambiguous), "ambiguous_sources": ambiguous[:10],
            "ambiguous_sources_truncated": len(ambiguous) > 10}
