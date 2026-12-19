"""Execute declarative behavior examples in the isolated Docker process."""

import importlib.util
import json
import os
import sys
from pathlib import Path
from typing import cast

if __package__:
    from .target_line_trace import TargetLineTrace
else:
    from target_line_trace import TargetLineTrace


def run_contract_cases(
    contract_path: Path, phase: str, workspace: Path = Path("/workspace")
) -> int:
    """Return only pass/fail status; never treat project output as evidence."""

    previous_directory = Path.cwd()
    try:
        os.chdir(workspace)
        contract = json.loads(contract_path.read_text(encoding="utf-8"))
        if contract["schema"] != "aegis.behavior-examples/1.0.0":
            return 6
        if phase not in {"baseline", "patched", "final"}:
            return 6
        relative = Path(contract["relative_path"])
        if relative.is_absolute() or ".." in relative.parts:
            return 6
        source = workspace / relative
        if not source.is_file():
            return 6
        sys.path.insert(0, str(workspace))
        spec = importlib.util.spec_from_file_location("aegis_contract_target", source)
        if spec is None or spec.loader is None:
            return 6
        module = importlib.util.module_from_spec(spec)
        # Compile the mounted source bytes directly. Importlib's bytecode cache
        # may otherwise reuse a same-size, same-second pre-patch .pyc file.
        # Production invokes this runner only in the locked-down Docker process.
        exec(  # noqa: S102  # nosec B102
            compile(source.read_bytes(), str(source), "exec"), module.__dict__
        )
        function = getattr(module, contract["function"])
        if not callable(function):
            return 6
        parsed_cases: object = contract["cases"]
        if not isinstance(parsed_cases, list):
            return 6
        cases = cast(list[object], parsed_cases)
        if not 2 <= len(cases) <= 10:
            return 6
        observer = TargetLineTrace(source, int(contract["target_line"]))
        for case in cases:
            if not isinstance(case, dict):
                return 6
            example = cast(dict[str, object], case)
            if set(example) != {"args", "kwargs", "expected"}:
                return 6
            args = example.get("args")
            kwargs = example.get("kwargs")
            if not isinstance(args, list) or not isinstance(kwargs, dict):
                return 6
            typed_args = cast(list[object], args)
            typed_kwargs = cast(dict[str, object], kwargs)
            if not all(isinstance(key, str) for key in typed_kwargs):
                return 6
            if phase == "baseline":
                sys.settrace(observer)
            try:
                actual = function(*typed_args, **typed_kwargs)
            finally:
                sys.settrace(None)
            if json.dumps(actual, sort_keys=True, allow_nan=False) != json.dumps(
                example.get("expected"), sort_keys=True, allow_nan=False
            ):
                return 8
        return 0 if phase != "baseline" or observer.hit else 9
    except Exception:  # noqa: BLE001 - project exceptions are failed examples
        return 7
    finally:
        os.chdir(previous_directory)
