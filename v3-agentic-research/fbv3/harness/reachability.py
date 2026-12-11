"""Independent coverage evidence that a selected public entry really ran."""

from fbv3.fuzz.coverage import function_aliases, function_source_name, is_harness_function


def check_entry(rows, function: str, *, error: str = "", harness_files=()) -> dict:
    rows = [row for row in rows if not is_harness_function(row.name, row.file, harness_files)]
    exact = [row for row in rows if row.name == function]
    candidates = exact or [row for row in rows if function in function_aliases(row.name)]
    names = {row.name for row in candidates}
    # Architecture analysis selects a source-level API. A qualified C++ API
    # can have several overloads; executing one proves that API is reached.
    # The directed function index still retains every complete signature.
    family = bool(names) and all(function_source_name(name) == function for name in names)
    if not error and not exact and len(names) > 1 and not family:
        error = "ambiguous entry symbol; use the qualified source symbol or full signature: " + ", ".join(sorted(names))
    matches = [row.to_dict() for row in candidates]
    return {"function": function, "passed": not error and any(row["execution_count"] > 0 for row in matches),
            "located": bool(matches), "matches": matches, "error": error}


def feedback(result: dict) -> str:
    if result["error"]:
        return "The independent entry-point coverage replay failed: " + result["error"]
    detail = "is linked but was never executed" if result["located"] else "does not appear in the project's coverage mapping"
    return (f"The selected entry point {result['function']} {detail}. Other coverage does not prove that this entry works. "
            "Check its exact public API, initialization, input format, and error paths. Reuse valid examples or seed inputs "
            "and ensure the harness calls the selected entry. Rebuild and submit the corrected harness.")
