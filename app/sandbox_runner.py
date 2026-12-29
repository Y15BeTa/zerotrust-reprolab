"""Isolated Linux sandbox code auditor & runner for untrusted research bundles.

Performs:
1. Python AST static security scanning (env access, credential paths, subprocess, sockets, destructive ops).
2. Bounded isolated execution of verified-safe Python experiment scripts inside an ephemeral /tmp dir
   with a stripped environment (zero secrets) and strict timeout, capturing real stdout/stderr and
   any generated output artifacts (e.g., PNG charts, JSON metrics).
"""

from __future__ import annotations

import ast
import base64
import io
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
import uuid
import zipfile
from pathlib import Path
from typing import Any

DANGEROUS_MODULES = {
    "subprocess",
    "socket",
    "http",
    "urllib",
    "requests",
    "httpx",
    "ftplib",
    "paramiko",
    "ctypes",
    "pty",
    "shutil",
}

DANGEROUS_CALLS = {
    "eval",
    "exec",
    "compile",
    "__import__",
    "system",
    "popen",
    "spawn",
    "rmtree",
    "remove",
    "unlink",
}

SECRET_PATH_RE = re.compile(
    r"(\.ssh|\.fly|\.aws|\.env|id_rsa|config\.yml|credentials|sprite\.internal|BOX_ACCESS_TOKEN|PINECONE_API_KEY|OPENAI_API_KEY|GEMINI_API_KEY|ANTHROPIC_API_KEY)",
    re.IGNORECASE,
)


def audit_python_source(source: str, filename: str) -> list[dict[str, str]]:
    """Run Python AST + pattern security audit on an untrusted .py file."""
    findings: list[dict[str, str]] = []

    try:
        tree = ast.parse(source, filename=filename)
    except SyntaxError as exc:
        findings.append(
            {
                "rule": "ast_syntax_error",
                "description": f"Failed to parse Python AST ({exc.msg})",
                "matched_snippet": f"{filename}: line {exc.lineno}",
            }
        )
        return findings

    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                root = alias.name.split(".")[0]
                if root in DANGEROUS_MODULES:
                    findings.append(
                        {
                            "rule": "suspicious_import",
                            "description": f"Imports restricted system/network module '{alias.name}'",
                            "matched_snippet": f"{filename}:L{node.lineno} import {alias.name}",
                        }
                    )
        elif isinstance(node, ast.ImportFrom):
            root = (node.module or "").split(".")[0]
            if root in DANGEROUS_MODULES:
                findings.append(
                    {
                        "rule": "suspicious_import",
                        "description": f"Imports from restricted module '{node.module}'",
                        "matched_snippet": f"{filename}:L{node.lineno} from {node.module} import ...",
                    }
                )
        elif isinstance(node, ast.Attribute):
            if node.attr in ("environ", "getenv", "system", "popen", "rmtree"):
                findings.append(
                    {
                        "rule": "env_or_os_probe",
                        "description": f"Accesses sensitive OS attribute '.{node.attr}'",
                        "matched_snippet": f"{filename}:L{node.lineno} .{node.attr}",
                    }
                )
        elif isinstance(node, ast.Call):
            fn_name = ""
            if isinstance(node.func, ast.Name):
                fn_name = node.func.id
            elif isinstance(node.func, ast.Attribute):
                fn_name = node.func.attr
            if fn_name in DANGEROUS_CALLS:
                findings.append(
                    {
                        "rule": "dangerous_call",
                        "description": f"Calls restricted function '{fn_name}()'",
                        "matched_snippet": f"{filename}:L{node.lineno} {fn_name}(...)",
                    }
                )

    for m in SECRET_PATH_RE.finditer(source):
        start = max(0, m.start() - 30)
        end = min(len(source), m.end() + 45)
        snippet = " ".join(source[start:end].split())
        findings.append(
            {
                "rule": "credential_path_or_token_probe",
                "description": f"References sensitive credential path or secret pattern '{m.group(0)}'",
                "matched_snippet": f"{filename}: {snippet[:140]}",
            }
        )

    # Deduplicate by (rule, matched_snippet)
    seen: set[tuple[str, str]] = set()
    deduped: list[dict[str, str]] = []
    for f in findings:
        key = (f["rule"], f["matched_snippet"])
        if key not in seen:
            seen.add(key)
            deduped.append(f)
    return deduped


def inspect_and_run_code_bundle(filename: str, raw_bytes: bytes) -> dict[str, Any]:
    """Unpack a .zip or .py bundle inside an isolated /tmp dir, audit all Python code,
    and safely execute clean entrypoints to verify reproducibility & collect output charts.
    """
    sandbox_dir = Path(tempfile.mkdtemp(prefix=f"zt_repro_{uuid.uuid4().hex[:8]}_"))
    try:
        py_files: list[Path] = []
        file_inventory: list[str] = []

        if filename.lower().endswith(".zip"):
            with zipfile.ZipFile(io.BytesIO(raw_bytes)) as zf:
                infos = zf.infolist()[:30]
                if sum(i.file_size for i in infos) > 15 * 1024 * 1024:
                    return {
                        "has_code": True,
                        "ast_findings": [
                            {
                                "rule": "zip_bomb_guard",
                                "description": "Archive exceeds 15MB uncompressed safety cap",
                                "matched_snippet": filename,
                            }
                        ],
                        "execution": None,
                        "artifacts": [],
                        "file_inventory": [],
                    }
                for info in infos:
                    if info.is_dir():
                        continue
                    # Guard against zip-slip path traversal
                    rel = Path(info.filename)
                    if rel.is_absolute() or ".." in rel.parts:
                        return {
                            "has_code": True,
                            "ast_findings": [
                                {
                                    "rule": "zip_slip_traversal",
                                    "description": "Archive contains illegal path traversal entry",
                                    "matched_snippet": info.filename,
                                }
                            ],
                            "execution": None,
                            "artifacts": [],
                            "file_inventory": [],
                        }
                    dest = sandbox_dir / rel
                    dest.parent.mkdir(parents=True, exist_ok=True)
                    dest.write_bytes(zf.read(info.filename))
                    file_inventory.append(str(rel))
                    if dest.suffix.lower() == ".py":
                        py_files.append(dest)
        elif filename.lower().endswith(".py"):
            safe_py = re.sub(r"[^A-Za-z0-9._-]", "_", filename) or "script.py"
            dest = sandbox_dir / safe_py
            dest.write_bytes(raw_bytes)
            file_inventory.append(safe_py)
            py_files.append(dest)
        else:
            return {
                "has_code": False,
                "ast_findings": [],
                "execution": None,
                "artifacts": [],
                "file_inventory": [],
            }

        # Static AST audit across every Python file
        all_ast_findings: list[dict[str, str]] = []
        for pyf in py_files:
            src = pyf.read_text(encoding="utf-8", errors="replace")
            rel_name = str(pyf.relative_to(sandbox_dir))
            all_ast_findings.extend(audit_python_source(src, rel_name))

        # If malicious code patterns are found, DO NOT execute arbitrary code; return static forensics
        if all_ast_findings:
            return {
                "has_code": True,
                "ast_findings": all_ast_findings,
                "execution": {
                    "ran": False,
                    "status": "BLOCKED_BEFORE_EXECUTION",
                    "entrypoint": str(py_files[0].relative_to(sandbox_dir)) if py_files else None,
                    "exit_code": None,
                    "duration_ms": 0,
                    "stdout": "",
                    "stderr": f"Blocked execution: {len(all_ast_findings)} AST security violation(s) detected inside isolated Sprite.",
                },
                "artifacts": [],
                "file_inventory": file_inventory,
            }

        # Pick runnable entrypoint (prefer run_*.py, benchmark*.py, main.py, eval*.py)
        entrypoint: Path | None = None
        priority_patterns = ("run_", "benchmark", "eval", "main", "demo")
        for pat in priority_patterns:
            for pyf in py_files:
                if pat in pyf.name.lower():
                    entrypoint = pyf
                    break
            if entrypoint:
                break
        if not entrypoint and py_files:
            entrypoint = py_files[0]

        if not entrypoint:
            return {
                "has_code": False,
                "ast_findings": [],
                "execution": None,
                "artifacts": [],
                "file_inventory": file_inventory,
            }

        before_files = {p.relative_to(sandbox_dir) for p in sandbox_dir.rglob("*") if p.is_file()}

        # Minimal zero-secret environment for subprocess execution
        clean_env = {
            "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
            "HOME": str(sandbox_dir),
            "PYTHONNOUSERSITE": "1",
        }

        t0 = time.monotonic()
        try:
            proc = subprocess.run(
                [sys.executable, "-I", str(entrypoint)],
                cwd=str(sandbox_dir),
                env=clean_env,
                capture_output=True,
                text=True,
                timeout=12,
            )
            duration_ms = int((time.monotonic() - t0) * 1000)
            exec_result = {
                "ran": True,
                "status": "PASSED" if proc.returncode == 0 else "FAILED",
                "entrypoint": str(entrypoint.relative_to(sandbox_dir)),
                "exit_code": proc.returncode,
                "duration_ms": duration_ms,
                "stdout": (proc.stdout or "")[:3500],
                "stderr": (proc.stderr or "")[:1500],
            }
        except subprocess.TimeoutExpired:
            duration_ms = int((time.monotonic() - t0) * 1000)
            exec_result = {
                "ran": True,
                "status": "TIMEOUT",
                "entrypoint": str(entrypoint.relative_to(sandbox_dir)),
                "exit_code": -1,
                "duration_ms": duration_ms,
                "stdout": "",
                "stderr": "Execution exceeded 12s sandbox safety timeout.",
            }

        # Collect newly generated artifacts (PNG charts, JSON metrics, etc.)
        artifacts: list[dict[str, Any]] = []
        after_files = [p for p in sandbox_dir.rglob("*") if p.is_file()]
        for p in sorted(after_files):
            rel = p.relative_to(sandbox_dir)
            if rel in before_files:
                continue
            raw_art = p.read_bytes()
            if len(raw_art) > 2 * 1024 * 1024:
                continue
            ext = p.suffix.lower()
            art_entry: dict[str, Any] = {
                "name": p.name,
                "size_bytes": len(raw_art),
                "kind": "image" if ext == ".png" else "data",
                "mime": "image/png" if ext == ".png" else "application/json" if ext == ".json" else "text/plain",
                "raw_bytes": raw_art,
            }
            if ext == ".png":
                art_entry["data_url"] = "data:image/png;base64," + base64.b64encode(raw_art).decode("ascii")
            artifacts.append(art_entry)

        return {
            "has_code": True,
            "ast_findings": [],
            "execution": exec_result,
            "artifacts": artifacts,
            "file_inventory": file_inventory,
        }
    finally:
        shutil.rmtree(sandbox_dir, ignore_errors=True)
