"""Source-checked condition decomposition shared by native and JVM targets."""
from __future__ import annotations

from fbv3.directed.conditions import ConditionQueue, MAX_DEPTH
from fbv3.tools import context_guidance as native


def adapter(server):
    if server.CTX.get("language") in ("java", "jvm") and server.CTX.get("jvm"):
        from fbv3.jvm import guidance
        ledger = guidance.Ledger(server.CTX).require()
        return ledger, guidance, lambda key: ledger.get("contexts", key), lambda key: ledger.get("mutators", key)
    store = native.store_for(server)
    return store, native, store.context, store.mutator


def queue_for(server):
    ledger, _, _, _ = adapter(server)
    return ConditionQueue(ledger.path, ledger.identity).initialize()


def graph(server, name, filename="", depth=0):
    if server.CTX.get("language") in ("java", "jvm") and server.CTX.get("jvm"):
        from fbv3.jvm.call_graph import query_context
        return query_context(server, name, filename, depth, "callees")
    return native.query_call_graph(server, name, filename, depth, "callees")


def indexed(server, name, filename=""):
    result = graph(server, name, filename)
    if not result.get("ok") or not result.get("nodes"):
        raise ValueError("select one indexed function: " + str(result.get("error", "missing function")))
    row = result["nodes"][0]
    return {key: row[key] for key in ("name", "file", "line", "end_line")}


def _jvm(server):
    return server.CTX.get("language") in ("java", "jvm") and bool(server.CTX.get("jvm"))


def _file(server, filename, *, indexed=False):
    name = filename.removeprefix("/src/")
    # JVM context locations are already relative to the project snapshot;
    # compiled function and callsite identities include the workspace project.
    # Removing a prefix from both aliases e.g. okio/src and src incorrectly.
    if _jvm(server) and indexed:
        project = server.CTX["jvm"].get("project", "")
        return name.removeprefix(project + "/") if project else name
    return name


def within(server, location, function):
    return (_file(server, location["file"]) == _file(server, function["file"], indexed=True)
            and function["line"] <= location["line"] <= function["end_line"])


def queue_condition(server, context_id, function, source_file=""):
    ledger, _, context, _ = adapter(server)
    body = context(context_id)
    row = indexed(server, function, source_file)
    if not within(server, body["location"], row):
        raise ValueError("context target must lie in the selected indexed function")
    queue = ConditionQueue(ledger.path, ledger.identity).initialize()
    task = queue.definition(context_id=context_id, root_context_id=context_id, function=row,
                            necessary_condition=body["condition"], seed_sha256=body["seed_sha256"])
    identifier = queue.add(task)
    return {"ok": True, "condition_task_id": identifier, "task": queue.get(identifier)}


def active(server, task_id, expected_kind):
    queue = queue_for(server)
    task = queue.get(task_id)
    if (task_id != server.CTX.get("condition_task_id") or not server.CTX.get("condition_lease_token")
            or task["kind"] != expected_kind or task["state"] != "running"):
        raise ValueError("submit only the condition task assigned to this session")
    return queue, task, server.CTX["condition_lease_token"]


def observe_assigned_seed(server, seed_sha256):
    """Reuse a checked explicit-input measurement for this session's root goal."""
    task_id = server.CTX.get("condition_task_id")
    if not task_id:
        return None
    ledger, _, _, _ = adapter(server)
    queue = ConditionQueue(ledger.path, ledger.identity)
    task = queue.get(task_id)
    with queue.connect() as db:
        owner = db.execute("SELECT owner FROM condition_tasks WHERE id=?", (task_id,)).fetchone()
    if task["state"] != "running" or not owner or owner[0] != server.CTX.get("condition_lease_token"):
        return None
    from fbv3.directed.conditions import observe_measured_seed
    return observe_measured_seed(ledger, task_id, seed_sha256, jvm=_jvm(server))


def _location(server, api, target):
    return api.location(server.CTX, target) if api is not native else api.location(server, target)


def _callsite(server, function, callee, requested):
    if _jvm(server):
        from fbv3.jvm import guidance as location_api
    else:
        location_api = native
    location = _location(server, location_api, requested)
    if not within(server, location, function):
        raise ValueError("callee callsite is outside the parent function")
    result = graph(server, function["name"], function["file"], 1)
    def matches(value, expected):
        # Native call candidates carry the complete indexed identity. A name
        # alone can also identify a function in another translation unit.
        if isinstance(value, (list, tuple)):
            return (len(value) == 3 and value[0] == expected["name"]
                    and _file(server, value[1], indexed=True) == _file(server, expected["file"], indexed=True)
                    and value[2] == expected["line"])
        return value == expected["name"]
    for edge in result.get("edges", []):
        observed = _location(server, location_api, edge["callsite"])
        if (matches(edge["caller"], function) and matches(edge["callee"], callee)
                and observed["line"] == location["line"] and _file(server, observed["file"]) == _file(server, location["file"])):
            return edge["callsite"]
    raise ValueError("callee and callsite are not an indexed candidate edge")


def submit_condition_analysis(server, task_id, paths):
    queue, task, token = active(server, task_id, "analyze")
    ledger, api, context, _ = adapter(server)
    parent = context(task["context_id"])
    if not paths or len(paths) > 8:
        raise ValueError("classify between one and eight source-cited paths")
    accepted, children = [], []
    for index, item in enumerate(paths):
        kind = item["kind"]
        citations = native.source_citations(server, item["citations"])
        description = item["description"].strip()
        if kind in ("skip", "blocked"):
            accepted.append({"kind": kind, "description": description, "citations": citations})
            continue
        condition = item.get("condition", "").strip()
        if not condition:
            raise ValueError(f"paths[{index}].condition is required for {kind}: put the concrete logical predicate in condition, "
                             "and a separate exact source file:line in target")
        function, depth, callsite = task["function"], task["depth"], ""
        if kind == "callee":
            if depth >= MAX_DEPTH:
                raise ValueError("recursion depth reached; record a testable leaf or the remaining blocker")
            function = indexed(server, item.get("callee", ""), item.get("callee_file", ""))
            callsite = _callsite(server, task["function"], function, item.get("callsite", ""))
            depth += 1
        target = item.get("target", "")
        location = _location(server, api, target)
        if not within(server, location, function):
            raise ValueError("condition target is outside its indexed function")
        call_path = [row["file"] + ":" + str(row["line"]) for row in parent.get("call_path", [])]
        if api is not native:
            project = server.CTX["jvm"]["project"]
            call_path = [project + "/" + row for row in call_path]
        call_path = list(dict.fromkeys([*call_path, *([callsite] if callsite else []), target]))[-32:]
        result = api.submit_context(server, target, condition, description, task["seed_sha256"], call_path,
                                    citations, "key_condition", task["context_id"], None)
        child = queue.definition(context_id=result["context_id"], root_context_id=task["root_context_id"],
            function=function, necessary_condition=condition, seed_sha256=task["seed_sha256"],
            kind="analyze" if kind == "callee" else "mutate", parent_id=task_id, depth=depth)
        children.append(child)
        accepted.append({"kind": kind, "condition": condition, "description": description,
                         "context_id": result["context_id"], "function": function, "citations": citations,
                         **({"callsite": callsite} if callsite else {})})
    return {"ok": True, **queue.finish(task_id, token, {"kind": "analysis", "paths": accepted,
                                                        "origin": native.origin(server)}, children)}


def submit_condition_mutator(server, task_id, mutator_id="", reason="", citations=()):
    queue, task, token = active(server, task_id, "mutate")
    _, _, _, mutator = adapter(server)
    if mutator_id:
        saved = mutator(mutator_id)
        if saved["context_id"] != task["context_id"]:
            raise ValueError("condition mutator belongs to another context")
        result = {"kind": "mutation", "mutator_id": mutator_id}
    else:
        if not reason.strip():
            raise ValueError("explain why a tested mutation cannot be produced")
        result = {"kind": "no_mutator", "reason": reason.strip(), "citations": native.source_citations(server, list(citations))}
    return {"ok": True, **queue.finish(task_id, token, {**result, "origin": native.origin(server)})}
