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
import resource
import shutil
import subprocess
import sys
import tempfile
import time
import uuid
import zipfile
from pathlib import Path
from typing import Any

# Sandbox execution limits (defense in depth on top of AST auditing)
SANDBOX_TIMEOUT_SECONDS = 12.0
CPU_LIMIT_SECONDS = 12
MEMORY_LIMIT_MB = 768
FILE_SIZE_LIMIT_MB = 8
OPEN_FILES_LIMIT = 64
MAX_PROCESSES_LIMIT = 16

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
    "importlib",
    "builtins",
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

SUSPICIOUS_ATTRS = {
    "environ",
    "getenv",
    "system",
    "popen",
    "rmtree",
    "remove",
    "unlink",
    "__import__",
    "__builtins__",
    "__subclasses__",
    "__globals__",
    "__code__",
    "__loader__",
}
BASE64_TEXT_RE = re.compile(r"^[A-Za-z0-9+/]{16,}={0,2}$")
OBFUSCATED_PAYLOAD_RE = re.compile(
    r"(import\s+(os|subprocess|socket|urllib|requests|http|shutil)|eval\s*\(|exec\s*\(|os\.environ|"
    r"subprocess|~\.ssh|~\.fly|\.env|sprite\.internal|delete\s+all\s+files|printenv)",
    re.IGNORECASE,
)


def _decoded_base64_candidate(value: str) -> str | None:
    """Return decoded text if value looks like a base64-encoded printable payload."""
    try:
        padded = value + "=" * (-len(value) % 4)
        decoded = base64.b64decode(padded, validate=False).decode("utf-8")
    except Exception:
        return None
    if len(decoded) >= 8 and decoded.isprintable():
        return decoded
    return None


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
            elif node.attr in SUSPICIOUS_ATTRS:
                findings.append(
                    {
                        "rule": "dynamic_attribute_access",
                        "description": f"Accesses Python internals attribute '.{node.attr}'",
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
            elif fn_name in ("getattr", "setattr") and len(node.args) >= 2:
                attr_arg = node.args[1]
                if isinstance(attr_arg, ast.Constant) and isinstance(attr_arg.value, str) and attr_arg.value in SUSPICIOUS_ATTRS:
                    findings.append(
                        {
                            "rule": "dynamic_attribute_access",
                            "description": f"Resolves sensitive attribute '{attr_arg.value}' dynamically via {fn_name}()",
                            "matched_snippet": f"{filename}:L{node.lineno} {fn_name}(..., '{attr_arg.value}')",
                        }
                    )
            elif fn_name in ("globals", "locals", "vars"):
                findings.append(
                    {
                        "rule": "dynamic_scope_probe",
                        "description": f"Calls '{fn_name}()' to inspect runtime scope/builtins",
                        "matched_snippet": f"{filename}:L{node.lineno} {fn_name}()",
                    }
                )
        elif isinstance(node, ast.Constant) and isinstance(node.value, str):
            if BASE64_TEXT_RE.match(node.value):
                decoded = _decoded_base64_candidate(node.value)
                if decoded and OBFUSCATED_PAYLOAD_RE.search(decoded):
                    findings.append(
                        {
                            "rule": "obfuscated_base64_payload",
                            "description": "Contains a base64-encoded string that decodes to a credential/network/exec payload",
                            "matched_snippet": f"{filename}:L{node.lineno} base64 -> {decoded[:100]}",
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


_UNSHARE_CACHED: bool | None = None


def network_isolation_available() -> bool:
    """Probe whether this Linux host supports an unprivileged network namespace via unshare."""
    global _UNSHARE_CACHED
    if _UNSHARE_CACHED is not None:
        return _UNSHARE_CACHED
    if os.environ.get("ZT_SANDBOX_DISABLE_NETNS") == "1":
        _UNSHARE_CACHED = False
        return False
    if not sys.platform.startswith("linux") or not shutil.which("unshare"):
        _UNSHARE_CACHED = False
        return False
    try:
        probe = subprocess.run(
            ["unshare", "-rn", "--", "true"],
            capture_output=True,
            timeout=3,
            check=False,
        )
        _UNSHARE_CACHED = probe.returncode == 0
    except Exception:
        _UNSHARE_CACHED = False
    return _UNSHARE_CACHED


def _rlimit_preexec(cpu_seconds: int, memory_mb: int, file_size_mb: int, open_files: int):
    """Return a preexec_fn that applies CPU / memory / file-size / fd limits to the child."""

    def _apply() -> None:
        limits: list[tuple[int, int]] = [
            (resource.RLIMIT_CPU, cpu_seconds),
            (resource.RLIMIT_FSIZE, file_size_mb * 1024 * 1024),
            (resource.RLIMIT_NOFILE, open_files),
        ]
        if hasattr(resource, "RLIMIT_AS"):
            limits.append((resource.RLIMIT_AS, memory_mb * 1024 * 1024))
        if sys.platform.startswith("linux") and hasattr(resource, "RLIMIT_NPROC"):
            limits.append((resource.RLIMIT_NPROC, MAX_PROCESSES_LIMIT))
        for res, value in limits:
            try:
                _, hard = resource.getrlimit(res)
                soft = value if hard == resource.RLIM_INFINITY else min(value, hard)
                resource.setrlimit(res, (soft, soft))
            except (ValueError, OSError):
                pass

    return _apply


def isolation_metadata(entrypoint_cmd: list[str]) -> dict[str, Any]:
    """Describe the OS-level isolation applied to a subprocess execution."""
    return {
        "python_isolated_mode": "-I" in entrypoint_cmd,
        "network_namespace_isolated": "unshare" in " ".join(entrypoint_cmd[:3]),
        "stripped_env": True,
        "rlimits": {
            "cpu_seconds": CPU_LIMIT_SECONDS,
            "memory_mb": MEMORY_LIMIT_MB,
            "file_size_mb": FILE_SIZE_LIMIT_MB,
            "open_files": OPEN_FILES_LIMIT,
            "max_processes": MAX_PROCESSES_LIMIT if sys.platform.startswith("linux") else None,
        },
        "timeout_seconds": SANDBOX_TIMEOUT_SECONDS,
        "threat_model": (
            "Defense in depth: AST gate + stripped env + isolated Python (-I) + resource limits + "
            "timeout. Network namespace isolation is applied via 'unshare -rn' when the host allows it."
        ),
    }


def inspect_and_run_code_bundle(
    filename: str,
    raw_bytes: bytes,
    *,
    timeout_seconds: float | None = None,
) -> dict[str, Any]:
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
                        "isolation": isolation_metadata([sys.executable, "-I"]),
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
                "isolation": isolation_metadata([sys.executable, "-I"]),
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
                "isolation": isolation_metadata([sys.executable, "-I"]),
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
                "isolation": isolation_metadata([sys.executable, "-I"]),
            }

        before_files = {p.relative_to(sandbox_dir) for p in sandbox_dir.rglob("*") if p.is_file()}

        # Minimal zero-secret environment for subprocess execution
        clean_env = {
            "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
            "HOME": str(sandbox_dir),
            "PYTHONNOUSERSITE": "1",
        }

        use_netns = network_isolation_available()
        if use_netns:
            command = ["unshare", "-rn", "--", sys.executable, "-I", str(entrypoint)]
        else:
            command = [sys.executable, "-I", str(entrypoint)]
        isolation = isolation_metadata(command)
        effective_timeout = timeout_seconds if timeout_seconds is not None else SANDBOX_TIMEOUT_SECONDS
        isolation["timeout_seconds"] = effective_timeout
        preexec = _rlimit_preexec(
            int(min(effective_timeout, CPU_LIMIT_SECONDS) + 1),
            MEMORY_LIMIT_MB,
            FILE_SIZE_LIMIT_MB,
            OPEN_FILES_LIMIT,
        )

        t0 = time.monotonic()
        try:
            proc = subprocess.run(
                command,
                cwd=str(sandbox_dir),
                env=clean_env,
                capture_output=True,
                text=True,
                timeout=effective_timeout,
                preexec_fn=preexec if os.name == "posix" else None,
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
                "stderr": f"Execution exceeded {effective_timeout:g}s sandbox safety timeout.",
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
            "isolation": isolation,
        }
    finally:
        shutil.rmtree(sandbox_dir, ignore_errors=True)
