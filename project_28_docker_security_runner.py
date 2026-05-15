import subprocess
import time
import uuid
import re
import json
from dataclasses import dataclass
from typing import List, Dict, Optional

# =========================
# Dangerous Patterns (Security Layer)
# =========================

DANGEROUS_PATTERNS = [
    r"rm\s+-rf",
    r":\(\)\s*\{\s*:\s*\|\s*:\s*&\s*\};",  # fork bomb
    r"mkfs",
    r"dd\s+if=",
    r"shutdown",
    r"reboot",
    r"init\s+0",
    r"chmod\s+777",
]


# =========================
# Execution Request
# =========================


@dataclass
class ExecutionRequest:
    code: str
    language: str = "python"
    timeout: int = 5


# =========================
# Execution Result
# =========================


@dataclass
class ExecutionResult:
    success: bool
    output: str
    error: Optional[str]
    execution_time: float
    blocked: bool


# =========================
# Docker Security Runner
# =========================


class DockerSecurityRunner:

    def __init__(self):
        self.logs = []

    # -------------------------
    # Main Execution Method
    # -------------------------
    def run(self, request: ExecutionRequest) -> ExecutionResult:

        start_time = time.time()
        execution_id = str(uuid.uuid4())

        # Step 1: Security scan
        if self._is_dangerous(request.code):
            self._log(execution_id, request, "BLOCKED_DANGEROUS_CODE")
            return ExecutionResult(
                success=False,
                output="",
                error="Dangerous code detected",
                execution_time=0,
                blocked=True,
            )

        # Step 2: Build Docker command
        command = self._build_docker_command(request)

        try:
            # Step 3: Execute in sandbox
            process = subprocess.run(
                command, capture_output=True, text=True, timeout=request.timeout
            )

            execution_time = time.time() - start_time

            result = ExecutionResult(
                success=process.returncode == 0,
                output=process.stdout.strip(),
                error=process.stderr.strip() if process.stderr else None,
                execution_time=execution_time,
                blocked=False,
            )

            self._log(execution_id, request, "SUCCESS", result)
            return result

        except subprocess.TimeoutExpired:
            self._log(execution_id, request, "TIMEOUT")
            return ExecutionResult(
                success=False,
                output="",
                error="Execution timeout",
                execution_time=request.timeout,
                blocked=True,
            )

        except Exception as e:
            self._log(execution_id, request, "ERROR", str(e))
            return ExecutionResult(
                success=False, output="", error=str(e), execution_time=0, blocked=True
            )

    # -------------------------
    # Build Safe Docker Command
    # -------------------------
    def _build_docker_command(self, request: ExecutionRequest) -> List[str]:

        if request.language == "python":
            return [
                "docker",
                "run",
                "--rm",
                "--network=none",
                "--memory=128m",
                "--cpus=0.5",
                "python:3.11-alpine",
                "python",
                "-c",
                request.code,
            ]

        elif request.language == "bash":
            return [
                "docker",
                "run",
                "--rm",
                "--network=none",
                "--memory=128m",
                "--cpus=0.5",
                "alpine",
                "sh",
                "-c",
                request.code,
            ]

        else:
            raise ValueError("Unsupported language")

    # -------------------------
    # Security Check
    # -------------------------
    def _is_dangerous(self, code: str) -> bool:
        for pattern in DANGEROUS_PATTERNS:
            if re.search(pattern, code):
                return True
        return False

    # -------------------------
    # Logging System
    # -------------------------
    def _log(
        self, execution_id: str, request: ExecutionRequest, status: str, result=None
    ):

        self.logs.append(
            {
                "id": execution_id,
                "code": request.code[:200],
                "language": request.language,
                "status": status,
                "timestamp": time.time(),
                "result": str(result) if result else None,
            }
        )

    # -------------------------
    # Get Logs
    # -------------------------
    def get_logs(self):
        return self.logs


# =========================
# Demo Usage
# =========================

if __name__ == "__main__":

    runner = DockerSecurityRunner()

    safe_request = ExecutionRequest(
        code="print('Hello Secure World')", language="python"
    )

    unsafe_request = ExecutionRequest(code="rm -rf /", language="bash")

    print("\n=== SAFE EXECUTION ===")
    print(runner.run(safe_request))

    print("\n=== DANGEROUS EXECUTION ===")
    print(runner.run(unsafe_request))

    print("\n=== LOGS ===")
    print(json.dumps(runner.get_logs(), indent=2))
