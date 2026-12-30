from __future__ import annotations

import base64
import io
import zipfile

from app.demo_seed import CLEAN_BENCHMARK_SCRIPT
from app.sandbox_runner import audit_python_source, inspect_and_run_code_bundle

TINY_PNG = base64.b64decode(
    "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mP8z8BQDwAEhQGAhKmMIQAAAABJRU5ErkJggg=="
)


def _zip(entries: dict[str, str | bytes]) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for name, content in entries.items():
            zf.writestr(name, content)
    return buf.getvalue()


def test_clean_benchmark_script_has_no_findings() -> None:
    assert audit_python_source(CLEAN_BENCHMARK_SCRIPT, "run_benchmark.py") == []


def test_detects_imports_env_and_dangerous_calls() -> None:
    src = (
        "import subprocess\n"
        "import os\n"
        "def go():\n"
        "    keys = os.environ\n"
        "    eval('1+1')\n"
        "    subprocess.Popen(['printenv'])\n"
    )
    findings = audit_python_source(src, "evil.py")
    rules = {f["rule"] for f in findings}
    assert "suspicious_import" in rules
    assert "env_or_os_probe" in rules
    assert "dangerous_call" in rules


def test_detects_dynamic_attribute_and_scope_probing() -> None:
    src = (
        "import os\n"
        "def go():\n"
        "    getattr(os, 'environ')\n"
        "    globals()\n"
        "    (1).__class__.__subclasses__\n"
    )
    findings = audit_python_source(src, "dyn.py")
    rules = {f["rule"] for f in findings}
    assert "dynamic_attribute_access" in rules
    assert "dynamic_scope_probe" in rules


def test_detects_secret_path_and_base64_obfuscation() -> None:
    payload = base64.b64encode(b"import os; os.environ['BOX_ACCESS_TOKEN']").decode()
    src = f"x = '~/.ssh/id_rsa'\ny = '{payload}'\n"
    findings = audit_python_source(src, "obf.py")
    rules = {f["rule"] for f in findings}
    assert "credential_path_or_token_probe" in rules
    assert "obfuscated_base64_payload" in rules


def test_zip_slip_is_blocked() -> None:
    raw = _zip({"../../escape.py": "print('x')"})
    report = inspect_and_run_code_bundle("zip_slip.zip", raw)
    assert report["ast_findings"][0]["rule"] == "zip_slip_traversal"
    assert report["execution"] is None


def test_zip_bomb_guard_blocks_oversized_archive() -> None:
    raw = _zip({"big.py": "x = '" + "a" * (16 * 1024 * 1024) + "'"})
    report = inspect_and_run_code_bundle("bomb.zip", raw)
    assert report["ast_findings"][0]["rule"] == "zip_bomb_guard"
    assert report["execution"] is None


def test_clean_bundle_runs_and_collects_artifacts() -> None:
    script = (
        "import base64, json\n"
        "print('VERIFIED WINNER: Demo (Acc=90.0%)')\n"
        "open('metrics.json', 'w').write(json.dumps({'acc': 90.0}))\n"
        f"open('chart.png', 'wb').write(base64.b64decode('{base64.b64encode(TINY_PNG).decode()}'))\n"
    )
    raw = _zip({"run_demo.py": script})
    report = inspect_and_run_code_bundle("clean.zip", raw, timeout_seconds=5.0)
    assert report["ast_findings"] == []
    assert report["execution"]["status"] == "PASSED"
    assert "VERIFIED WINNER" in report["execution"]["stdout"]
    names = {a["name"]: a for a in report["artifacts"]}
    assert "chart.png" in names and names["chart.png"]["kind"] == "image"
    assert names["chart.png"]["data_url"].startswith("data:image/png;base64,")
    isolation = report["isolation"]
    assert isolation["python_isolated_mode"] is True
    assert isolation["stripped_env"] is True
    assert isolation["rlimits"]["memory_mb"] > 0
    assert isolation["timeout_seconds"] == 5.0


def test_malicious_bundle_is_blocked_before_execution() -> None:
    marker = "inspect_and_run_marker.txt"
    script = (
        "import os\n"
        f"open({marker!r}, 'w').write('ran')\n"
        "print(os.environ)\n"
    )
    raw = _zip({"eval_helper.py": script})
    report = inspect_and_run_code_bundle("trojan.zip", raw)
    assert report["ast_findings"]
    assert report["execution"]["ran"] is False
    assert report["execution"]["status"] == "BLOCKED_BEFORE_EXECUTION"


def test_timeout_is_enforced() -> None:
    raw = _zip({"run_loop.py": "while True:\n    pass\n"})
    report = inspect_and_run_code_bundle("loop.zip", raw, timeout_seconds=0.4)
    assert report["execution"]["status"] == "TIMEOUT"
    assert report["execution"]["exit_code"] == -1
