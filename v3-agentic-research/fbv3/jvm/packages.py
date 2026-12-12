"""Read declared Maven reactor identities without executing untrusted build code."""
from __future__ import annotations

import hashlib
import re
import xml.etree.ElementTree as ET
from pathlib import Path


def maven_packages(source: Path, *, limit: int = 256) -> dict:
    root = source.resolve()
    records, models, active, errors = {}, {}, set(), []

    def model(path: Path):
        path = path.resolve()
        if not path.is_relative_to(root) or path in active:
            return None
        if path in models:
            return models[path]
        if len(models) >= limit:
            errors.append("Maven reactor metadata exceeds the file limit")
            return None
        models[path] = None
        try:
            if not path.is_file() or path.stat().st_size > 1024 * 1024:
                return None
            raw = path.read_bytes()
            if re.search(br"<!\s*(?:DOCTYPE|ENTITY)\b", raw, re.I):
                return None
            doc = ET.fromstring(raw)
        except (OSError, ValueError, ET.ParseError):
            return None
        # Maven POM namespaces vary in older releases.
        for element in doc.iter():
            element.tag = element.tag.rsplit("}", 1)[-1]
        if doc.tag != "project":
            return None
        active.add(path)
        def text(name):
            return (doc.findtext(name) or "").strip()
        parent = {}
        declared_parent = {name: text("parent/" + name) for name in ("groupId", "artifactId", "version")}
        if doc.find("parent") is not None:
            relative = doc.find("parent/relativePath")
            location = "../pom.xml" if relative is None else (relative.text or "").strip()
            if location and "${" not in location:
                candidate = path.parent / location
                if candidate.is_dir():
                    candidate /= "pom.xml"
                local = model(candidate)
                if local and all(not declared_parent[key] or declared_parent[key] == local[key]
                                 or "${" in declared_parent[key] for key in declared_parent):
                    parent = local
        props = dict(parent.get("properties") or {})
        element = doc.find("properties")
        if element is not None:
            props.update({child.tag: (child.text or "").strip() for child in element})
        if len(props) > 4096:
            active.remove(path)
            errors.append("Maven properties exceed the metadata limit")
            return None
        values = {name: text(name) or (parent.get(name) or declared_parent[name] if name != "artifactId" else "")
                  for name in ("groupId", "artifactId", "version")}
        for name in declared_parent:
            props["project.parent." + name] = parent.get(name) or declared_parent[name]
            props["parent." + name] = props["project.parent." + name]
        for _ in range(16):
            aliases = {**props, **{"project." + key: value for key, value in values.items()},
                       **{"pom." + key: value for key, value in values.items()}}
            def expand(value):
                if len(value) > 4096:
                    return ""
                expanded = re.sub(r"\$\{([^{}]+)\}", lambda match: aliases.get(match[1], match[0])[:4096], value)
                return expanded if len(expanded) <= 4096 else ""
            changed_props = {key: expand(value) for key, value in props.items()}
            changed_values = {key: expand(value) for key, value in values.items()}
            if changed_props == props and changed_values == values:
                break
            props, values = changed_props, changed_values
        result = {**values, "properties": props}
        models[path] = result
        active.remove(path)
        if all(re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_.+\-]{0,199}", value) for value in values.values()):
            name = values["groupId"] + ":" + values["artifactId"]
            coordinate = name + "@" + values["version"]
            if text("packaging") != "pom":
                records[coordinate] = {"ecosystem": "maven", "name": name, "version": values["version"],
                    "coordinate": coordinate, "manifest": path.relative_to(root).as_posix(),
                    "manifest_sha256": hashlib.sha256(raw).hexdigest()}
                project_url = expand(text("url"))
                if project_url and "${" not in project_url:
                    records[coordinate]["project_url"] = project_url
        for node in [*doc.findall("modules/module"), *doc.findall("profiles/profile/modules/module")]:
            relative = (node.text or "").strip()
            for _ in range(16):
                if len(relative) > 4096:
                    relative = ""
                    break
                replacement = re.sub(r"\$\{([^{}]+)\}", lambda match: props.get(match[1], match[0])[:4096], relative)
                if replacement == relative:
                    break
                relative = replacement
            if relative and "${" not in relative:
                target = path.parent / relative
                model(target if target.name == "pom.xml" else target / "pom.xml")
        return result

    model(root / "pom.xml")
    return {"packages": [records[key] for key in sorted(records)], "errors": sorted(set(errors))}
