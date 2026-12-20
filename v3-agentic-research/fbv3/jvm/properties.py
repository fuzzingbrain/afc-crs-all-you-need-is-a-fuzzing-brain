"""Source-cited output invariants checked by a separately pinned Java API."""
from __future__ import annotations

import base64
import hashlib
import json
import re
import shutil
import struct
from pathlib import Path

from fbv3.config import ConfigError

API_CLASS = "fbv3.api.PropertyChecks"
API_EXCEPTION = API_CLASS + "$Violation"
API_DIR = "fbv3-property-api"
MARKER = "FBV3_PROPERTY:"
PROPERTY_CLASS = "jvm-property:"
FORMAT = "fbv3-jvm-semantic-property-v1"
ID_PATTERN = r"[a-z][a-z0-9_]{0,63}"
MIN_INTEGER, MAX_INTEGER = -(1 << 63), (1 << 63) - 1


def check_spec(value: dict) -> dict:
    if isinstance(value, dict) and value.get("kind") == "integer_range":
        if (set(value) != {"kind", "minimum", "maximum"}
                or any(type(value.get(key)) is not int or not MIN_INTEGER <= value[key] <= MAX_INTEGER
                       for key in ("minimum", "maximum")) or value["minimum"] > value["maximum"]):
            raise ConfigError("integer_range needs ordered signed 64-bit minimum and maximum")
        return dict(value)
    if isinstance(value, dict) and value.get("kind") == "allowed_integers":
        values = value.get("values")
        if (set(value) != {"kind", "values"} or not isinstance(values, list) or not 1 <= len(values) <= 64
                or any(type(item) is not int or not MIN_INTEGER <= item <= MAX_INTEGER for item in values)
                or len(set(values)) != len(values)):
            raise ConfigError("allowed_integers needs 1..64 distinct signed 64-bit values")
        return {"kind": "allowed_integers", "values": sorted(values)}
    if (not isinstance(value, dict) or set(value) != {"kind", "value_base64", "ascii_case_insensitive"}
            or value.get("kind") != "forbidden_bytes" or not isinstance(value.get("value_base64"), str)
            or type(value.get("ascii_case_insensitive")) is not bool):
        raise ConfigError("semantic property check needs forbidden_bytes, value_base64 and ascii_case_insensitive")
    try:
        raw = base64.b64decode(value["value_base64"], validate=True)
    except ValueError as exc:
        raise ConfigError("semantic property value_base64 is invalid") from exc
    if not 1 <= len(raw) <= 256 or base64.b64encode(raw).decode() != value["value_base64"]:
        raise ConfigError("semantic property needs 1..256 canonically encoded forbidden bytes")
    return dict(value)


def declarations(recipe: dict) -> list[dict]:
    items = recipe.get("semantic_properties", [])
    if not isinstance(items, list) or len(items) > 16:
        raise ConfigError("semantic_properties must be a list of at most sixteen source-cited checks")
    result, seen = [], set()
    for item in items:
        if (not isinstance(item, dict) or set(item) != {"id", "description", "citations", "check"}
                or not isinstance(item.get("id"), str) or not re.fullmatch(ID_PATTERN, item["id"])
                or item["id"] in seen or not isinstance(item.get("description"), str)
                or not 1 <= len(item["description"].strip()) <= 2048
                or not isinstance(item.get("citations"), list) or not 1 <= len(item["citations"]) <= 16
                or any(not isinstance(c, str) or not c.strip() or len(c) > 4096 for c in item["citations"])):
            raise ConfigError("semantic property needs a unique lowercase id, description, citations and check")
        seen.add(item["id"])
        result.append({**item, "check": check_spec(item["check"])})
    return result


def validate_contracts(recipe: dict, source: Path, project: str) -> list[dict]:
    from fbv3.jvm.contracts import _test_only
    from fbv3.citations import source_citation
    from fbv3.jvm.source_encoding import source as encoding
    result = []
    for item in declarations(recipe):
        checked = []
        for citation in item["citations"]:
            name = citation.removeprefix("/src/").removeprefix(project + "/")
            try:
                normalized, _ = source_citation(source, name, encoding=encoding(recipe))
            except ValueError as exc:
                raise ConfigError(str(exc)) from exc
            if not _test_only(normalized.rsplit(":", 1)[0]):
                checked.append(project + "/" + normalized)
        if not checked:
            raise ConfigError(item["id"] + " needs a non-test public output contract")
        result.append({**item, "citations": checked})
    return result


_API_SOURCE_V1 = r'''package fbv3.api;
import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.HashMap;
import java.util.Map;
public final class PropertyChecks {
 private PropertyChecks() {}
 private static final Map<String,Rule> RULES=new HashMap<String,Rule>();
 static {
__RULES__
 }
 private static int fold(int value,boolean insensitive){return insensitive&&value>=65&&value<=90?value+32:value;}
 private static final class Rule {
  final byte[] bytes;final int[] prefix;final boolean insensitive;
  Rule(String encoded,boolean insensitive){
   this.bytes=Base64.getDecoder().decode(encoded);this.prefix=new int[bytes.length];this.insensitive=insensitive;
   for(int i=0;i<bytes.length;i++)bytes[i]=(byte)fold(bytes[i]&255,insensitive);
   for(int i=1,j=0;i<bytes.length;i++){
    while(j>0&&bytes[i]!=bytes[j])j=prefix[j-1];
    if(bytes[i]==bytes[j])j++;prefix[i]=j;
   }
  }
  boolean matches(byte[] actual){
   for(int i=0,j=0;i<actual.length;i++){
    int value=fold(actual[i]&255,insensitive);
    while(j>0&&value!=(bytes[j]&255))j=prefix[j-1];
    if(value==(bytes[j]&255))j++;
    if(j==bytes.length)return true;
   }
   return false;
  }
 }
 public static void check(String id,String actual){check(id,actual.getBytes(StandardCharsets.UTF_8));}
 public static void check(String id,byte[] actual){
  Rule rule=RULES.get(id);
  if(rule==null)throw new IllegalArgumentException("Unknown FBv3 property: "+id);
  if(rule.matches(actual))throw new Violation(id);
 }
 public static final class Violation extends AssertionError {
  private static final long serialVersionUID=1L;
  private Violation(String id){super("FBV3_PROPERTY:"+id);}
 }
}'''

_API_SOURCE_V2 = _API_SOURCE_V1.replace(
    'check(id,actual.getBytes(StandardCharsets.UTF_8));',
    'check(id,actual==null?(byte[])null:actual.getBytes(StandardCharsets.UTF_8));'
).replace('if(rule.matches(actual))throw new Violation(id);',
          'if(actual!=null&&rule.matches(actual))throw new Violation(id);')
_API_SOURCE_V3 = _API_SOURCE_V2.replace(
    'final byte[] bytes;final int[] prefix;final boolean insensitive;',
    'final byte[] bytes;final int[] prefix;final boolean insensitive;final long minimum,maximum;final long[] allowed;'
).replace(
    'this.bytes=Base64.getDecoder().decode(encoded);this.prefix=new int[bytes.length];this.insensitive=insensitive;',
    'this.bytes=Base64.getDecoder().decode(encoded);this.prefix=new int[bytes.length];this.insensitive=insensitive;'
    'this.minimum=0;this.maximum=0;this.allowed=null;'
).replace(
    '  boolean matches(byte[] actual){',
    '  Rule(long minimum,long maximum,long[] allowed){this.bytes=null;this.prefix=null;this.insensitive=false;'
    'this.minimum=minimum;this.maximum=maximum;this.allowed=allowed;}\n'
    '  boolean matches(long actual){\n'
    '   if(bytes!=null)throw new IllegalArgumentException("FBv3 property requires byte or string output");\n'
    '   if(allowed==null)return actual<minimum||actual>maximum;\n'
    '   for(long value:allowed)if(actual==value)return false;return true;\n'
    '  }\n'
    '  boolean matches(byte[] actual){\n'
    '   if(bytes==null)throw new IllegalArgumentException("FBv3 property requires integer output");'
).replace(
    ' public static void check(String id,String actual)',
    ' public static void check(String id,long actual){\n'
    '  Rule rule=RULES.get(id);\n'
    '  if(rule==null)throw new IllegalArgumentException("Unknown FBv3 property: "+id);\n'
    '  if(rule.matches(actual))throw new Violation(id);\n'
    ' }\n'
    ' public static void check(String id,String actual)'
).replace(
    'if(actual!=null&&rule.matches(actual))throw new Violation(id);',
    'if(rule.bytes==null)throw new IllegalArgumentException("FBv3 property requires integer output");\n'
    '  if(actual!=null&&rule.matches(actual))throw new Violation(id);'
)
_API_SOURCE = _API_SOURCE_V3
VALIDATED_IMPLEMENTATIONS = {
    "498e7695c192461c186f140c602863d173fd503abf50621bc6d4d9360de57c53": _API_SOURCE_V1,
    "5d5f46cfd918788e6458b2cb5a24df0123a9ffc0f2be282d74952ff158e8215a": _API_SOURCE_V2,
    "d9b3b4c72a1d41c48cba377835996c16ddaead1fb30820e984da8cbfac07a9f1": _API_SOURCE_V3,
}


def supported_checks(implementation: str = "") -> list[str]:
    template = VALIDATED_IMPLEMENTATIONS.get(implementation) if implementation else _API_SOURCE
    if template is None:
        raise ConfigError("unsupported saved JVM property checker implementation")
    return (["forbidden_bytes", "integer_range", "allowed_integers"] if template == _API_SOURCE_V3
            else ["forbidden_bytes"])


def implementation_sha256() -> str:
    value = hashlib.sha256(_API_SOURCE.encode()).hexdigest()
    if value not in VALIDATED_IMPLEMENTATIONS:
        raise ConfigError("JVM property checker needs an independent execution control before deployment")
    return value


def api_source(recipe: dict, implementation: str = "") -> str:
    template = VALIDATED_IMPLEMENTATIONS.get(implementation) if implementation else _API_SOURCE
    if template is None:
        raise ConfigError("unsupported saved JVM property checker implementation")
    rows = []
    for item in declarations(recipe):
        spec = item["check"]
        if spec["kind"] == "forbidden_bytes":
            args = json.dumps(spec["value_base64"]) + "," + str(spec["ascii_case_insensitive"]).lower()
        else:
            if template != _API_SOURCE_V3:
                raise ConfigError("saved JVM property checker does not support integer checks")
            if spec["kind"] == "integer_range":
                args = str(spec["minimum"]) + "L," + str(spec["maximum"]) + "L,null"
            else:
                args = "0L,0L,new long[]{" + ",".join(str(value) + "L" for value in spec["values"]) + "}"
        rows.append("  RULES.put(" + json.dumps(item["id"]) + ",new Rule(" + args + "));")
    return template.replace("__RULES__", "\n".join(rows))


def runtime_identity(recipe: dict, runtime_files: dict) -> dict:
    source_sha = runtime_files.get(API_DIR + "/PropertyChecks.java", "")
    implementation = ""
    for sha in VALIDATED_IMPLEMENTATIONS:
        try:
            matched = hashlib.sha256(api_source(recipe, sha).encode()).hexdigest() == source_sha
        except ConfigError:
            continue
        if matched:
            implementation = sha
            break
    class_sha = runtime_files.get(API_DIR + "/fbv3/api/PropertyChecks.class", "")
    if not implementation or not re.fullmatch(r"[0-9a-f]{64}", class_sha):
        raise ConfigError("JVM property checker is missing from the pinned runtime")
    return {"api_source_sha256": source_sha, "api_class_sha256": class_sha,
            "api_implementation_sha256": implementation}


def violation(kind: str, diagnostic: str) -> str:
    if kind != API_EXCEPTION:
        return ""
    match = re.search(r"(?:Java Exception:|Exception in thread \"[^\"]+\")\s*" + re.escape(API_EXCEPTION)
                      + r": " + re.escape(MARKER) + "(" + ID_PATTERN + r")(?:\r?\n|$)", diagnostic)
    return match.group(1) if match else ""


def binding(recipe: dict, finding: dict, runtime_files: dict) -> dict | None:
    identifier = finding.get("property_id")
    if not identifier:
        return None
    item = next((item for item in declarations(recipe) if item["id"] == identifier), None)
    frames = finding.get("frames") or []
    if (item is None or finding.get("class") != PROPERTY_CLASS + identifier or not frames
            or frames[0][0] != API_CLASS + ".check" or frames[0][1] != "PropertyChecks.java"):
        raise ConfigError("JVM property fault is not bound to its declared checking API")
    return {"format": FORMAT, **item, **runtime_identity(recipe, runtime_files), "assertion_frame": frames[0]}


def validate_binding(value: dict) -> dict:
    fields = {"format", "id", "description", "citations", "check", "api_source_sha256", "api_class_sha256",
              "api_implementation_sha256", "assertion_frame"}
    if (not isinstance(value, dict) or set(value) != fields or value.get("format") != FORMAT
            or value.get("api_implementation_sha256") not in VALIDATED_IMPLEMENTATIONS
            or any(not re.fullmatch(r"[0-9a-f]{64}", str(value.get(key, "")))
                   for key in ("api_source_sha256", "api_class_sha256"))):
        raise ConfigError("invalid bound JVM semantic property")
    declarations({"semantic_properties": [{key: value[key] for key in ("id", "description", "citations", "check")}]})
    if value["check"]["kind"] not in supported_checks(value["api_implementation_sha256"]):
        raise ConfigError("bound property is unsupported by its saved checking API")
    frame = value["assertion_frame"]
    if (not isinstance(frame, list) or len(frame) != 3 or frame[:2] != [API_CLASS + ".check", "PropertyChecks.java"]
            or type(frame[2]) is not int or frame[2] < 1):
        raise ConfigError("JVM property has no checking-API assertion frame")
    return dict(value)


def matches(spec: dict, content: bytes) -> bool:
    spec = check_spec(spec)
    if spec["kind"] in ("integer_range", "allowed_integers"):
        if len(content) != 8:
            raise ConfigError("integer property output must be exactly eight signed big-endian bytes")
        actual, = struct.unpack(">q", content)
        return (not spec["minimum"] <= actual <= spec["maximum"] if spec["kind"] == "integer_range"
                else actual not in spec["values"])
    needle = base64.b64decode(spec["value_base64"])
    if spec["ascii_case_insensitive"]:
        content, needle = content.lower(), needle.lower()
    return needle in content


def compile_api(recipe: dict, directory: Path, source: Path, project: str, run) -> Path | None:
    """Compile outside the project's writable build outputs, then mount read-only."""
    if not declarations(recipe):
        return None
    from fbv3.jvm.evidence import bundle_manifest, save
    from fbv3.jvm.java_tools import command
    contracts = validate_contracts(recipe, source, project)
    implementation = implementation_sha256()
    api = directory / "validation" / API_DIR
    api.mkdir(parents=True)
    code = api_source(recipe)
    (api / "PropertyChecks.java").write_text(code, encoding="utf-8")
    result = run(command(["--release", "8", "-g", "-d", "/property-api", "/property-api/PropertyChecks.java"], tool="javac"),
                 [(api, "/property-api", "")])
    (directory / "property-api-build.log").write_bytes(result.stdout + result.stderr)
    if result.returncode:
        raise RuntimeError("JVM property checker compilation failed: " + result.stderr.decode(errors="replace")[-2000:])
    files = bundle_manifest(api)
    if not all("fbv3/api/PropertyChecks" + suffix + ".class" in files for suffix in ("", "$Rule", "$Violation")):
        raise RuntimeError("JVM property checker compilation produced incomplete classes")
    save(directory / "property-contracts.json", {"format": "fbv3-jvm-property-api-v1", "properties": contracts,
         "implementation_sha256": implementation, "source_sha256": hashlib.sha256(code.encode()).hexdigest(), "files": files})
    return api


def verify_saved_api(recipe: dict, runtime: Path, receipt: Path, source: Path, project: str) -> None:
    if not declarations(recipe):
        return
    from fbv3.jvm.evidence import bundle_manifest
    try:
        value = json.loads(receipt.read_text())
    except (OSError, ValueError) as exc:
        raise ConfigError("saved JVM runtime has no valid semantic-property receipt") from exc
    files = bundle_manifest(runtime / API_DIR)
    identity = runtime_identity(recipe, {API_DIR + "/" + name: sha for name, sha in files.items()})
    if (value.get("format") != "fbv3-jvm-property-api-v1" or value.get("files") != files
            or value.get("properties") != validate_contracts(recipe, source, project)
            or value.get("implementation_sha256") != identity["api_implementation_sha256"]
            or value.get("source_sha256") != identity["api_source_sha256"]):
        raise ConfigError("saved JVM property checker differs from its contract or pinned classes")


def install_api(api: Path | None, output: Path) -> None:
    if api is None:
        return
    if (output / API_DIR).exists() or (output / API_DIR).is_symlink():
        raise ConfigError("project build uses the reserved JVM property API output directory")
    shutil.copytree(api, output / API_DIR)
