# Copyright (c) Huawei Technologies Co., Ltd. 2026. All rights reserved.

"""Unit tests for the benchmark runner exit-code and snapshot contracts."""

from __future__ import annotations

import importlib.util
import json
import sys
from pathlib import Path
from typing import Any


def _load_bench_module() -> Any:
    mod_name = "bench_all_under_test"
    existing = sys.modules.get(mod_name)
    if existing is not None:
        return existing
    bench_path = Path(__file__).resolve().parent / "bench_all.py"
    spec = importlib.util.spec_from_file_location(mod_name, bench_path)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"Unable to load benchmark module from {bench_path}")
    module = importlib.util.module_from_spec(spec)
    sys.modules[mod_name] = module
    spec.loader.exec_module(module)
    return module


def _failing_runner() -> list[dict[str, Any]]:
    raise RuntimeError("simulated benchmark failure")


def _empty_runner() -> list[dict[str, Any]]:
    return []


def _ok_runner() -> list[dict[str, Any]]:
    return [
        {
            "name": "stub.workload",
            "median_ms": 12.5,
            "best_ms": 12.0,
            "ops": 100,
            "ops_per_sec": 8000.0,
        }
    ]


def test_main_returns_nonzero_when_all_runners_fail(tmp_path: Path) -> None:
    bench = _load_bench_module()
    out_file = tmp_path / "out.json"
    exit_code = bench.main(
        [str(out_file)],
        runners=[("suite_a", _failing_runner), ("suite_b", _failing_runner)],
    )
    assert exit_code != 0
    assert not out_file.exists()


def test_main_returns_nonzero_when_no_results_produced(tmp_path: Path) -> None:
    bench = _load_bench_module()
    out_file = tmp_path / "empty.json"
    exit_code = bench.main([str(out_file)], runners=[("empty_suite", _empty_runner)])
    assert exit_code != 0
    assert not out_file.exists()


def test_main_partial_failure_persists_partial_results_and_returns_nonzero(tmp_path: Path) -> None:
    bench = _load_bench_module()
    out_file = tmp_path / "partial.json"
    exit_code = bench.main(
        [str(out_file)],
        runners=[("ok_suite", _ok_runner), ("bad_suite", _failing_runner)],
    )
    assert exit_code != 0
    assert out_file.is_file()
    saved = json.loads(out_file.read_text(encoding="utf-8"))
    assert len(saved) == 1
    assert saved[0]["name"] == "stub.workload"


def test_main_succeeds_and_writes_snapshot(tmp_path: Path) -> None:
    bench = _load_bench_module()
    out_file = tmp_path / "ok.json"
    exit_code = bench.main([str(out_file)], runners=[("ok_suite", _ok_runner)])
    assert exit_code == 0
    assert out_file.is_file()
    saved = json.loads(out_file.read_text(encoding="utf-8"))
    assert len(saved) == 1
    assert saved[0]["median_ms"] == 12.5


def test_compare_cli_validation_and_success(tmp_path: Path) -> None:
    bench = _load_bench_module()
    assert bench.main(["--compare"]) == 2
    assert bench.main(["--compare", str(tmp_path / "missing.json"), str(tmp_path / "b.json")]) == 2

    bad_json = tmp_path / "bad.json"
    bad_json.write_text("{not valid json", encoding="utf-8")
    assert bench.main(["--compare", str(bad_json), str(bad_json)]) == 2

    non_list_json = tmp_path / "dict.json"
    non_list_json.write_text('{"name": "x"}', encoding="utf-8")
    assert bench.main(["--compare", str(non_list_json), str(non_list_json)]) == 2

    before_file = tmp_path / "before.json"
    after_file = tmp_path / "after.json"
    before_file.write_text(
        json.dumps([{"name": "op", "median_ms": 20.0, "ops_per_sec": 50.0}]),
        encoding="utf-8",
    )
    after_file.write_text(
        json.dumps([{"name": "op", "median_ms": 5.0, "ops_per_sec": 200.0}]),
        encoding="utf-8",
    )
    assert bench.main(["--compare", str(before_file), str(after_file)]) == 0
