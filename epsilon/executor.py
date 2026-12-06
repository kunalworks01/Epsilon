"""Hardened command execution, tool discovery, and structured command builders."""

from __future__ import annotations

import logging
import os
import re
import shlex
import shutil
import signal
import subprocess
import tempfile
import threading
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Sequence, Union

logger = logging.getLogger(__name__)

DEFAULT_TIMEOUT = int(os.environ.get("EPSILON_COMMAND_TIMEOUT", "180"))
MAX_TIMEOUT = int(os.environ.get("EPSILON_MAX_TIMEOUT", "1800"))
DEFAULT_MAX_OUTPUT = int(os.environ.get("EPSILON_MAX_OUTPUT", "50000"))

ESSENTIAL_TOOLS = ["nmap", "gobuster", "dirb", "nikto"]
EXTENDED_TOOLS = [
    "nmap",
    "masscan",
    "gobuster",
    "dirb",
    "ffuf",
    "nikto",
    "nuclei",
    "wpscan",
    "sqlmap",
    "hydra",
    "john",
    "hashcat",
    "enum4linux",
    "crackmapexec",
    "netexec",
    "smbclient",
    "whatweb",
    "wafw00f",
    "arjun",
    "commix",
    "searchsploit",
    "msfconsole",
    "curl",
    "dig",
    "whois",
    "tshark",
]

_SAFE_MSF_MODULE_RE = re.compile(r"^[a-zA-Z0-9/_-]+$")
_SAFE_MSF_KEY_RE = re.compile(r"^[a-zA-Z0-9_]+$")
_UNSAFE_CONTROL_RE = re.compile(r"[\r\n\x00;]")


def clamp_timeout(timeout: Optional[int], default: int = DEFAULT_TIMEOUT) -> int:
    """Validate and clamp command timeout to [1, MAX_TIMEOUT]."""
    if timeout is None:
        return default
    try:
        val = int(timeout)
    except (TypeError, ValueError):
        return default
    return max(1, min(val, MAX_TIMEOUT))


def truncate_output(text: str, max_chars: int = DEFAULT_MAX_OUTPUT) -> tuple[str, bool]:
    """Truncate text cleanly if it exceeds max_chars."""
    if max_chars <= 0 or len(text) <= max_chars:
        return text, False
    marker = f"\n\n[... output truncated at {max_chars} chars (total {len(text)} chars) ...]"
    return text[:max_chars] + marker, True


def check_tools_availability(tools: Optional[Iterable[str]] = None) -> Dict[str, Any]:
    """Check installed Kali tools using shutil.which (zero subprocess overhead)."""
    target_tools = list(tools) if tools is not None else ESSENTIAL_TOOLS
    tools_status: Dict[str, bool] = {}
    tool_paths: Dict[str, Optional[str]] = {}
    for tool in target_tools:
        path = shutil.which(tool)
        tools_status[tool] = path is not None
        tool_paths[tool] = path
    return {
        "tools_status": tools_status,
        "tool_paths": tool_paths,
        "all_essential_tools_available": all(
            shutil.which(t) is not None for t in ESSENTIAL_TOOLS
        ),
    }


def _kill_process_tree(proc: subprocess.Popen[str]) -> None:
    """Terminate a process and its entire POSIX process group gracefully, then force-kill."""
    try:
        if os.name == "posix":
            os.killpg(proc.pid, signal.SIGTERM)
        else:
            proc.terminate()
    except OSError:
        pass
    try:
        proc.wait(timeout=5)
        return
    except subprocess.TimeoutExpired:
        pass
    try:
        if os.name == "posix":
            os.killpg(proc.pid, signal.SIGKILL)
        else:
            proc.kill()
    except OSError:
        pass
    try:
        proc.wait(timeout=2)
    except subprocess.TimeoutExpired:
        pass


class CommandExecutor:
    """Execute a subprocess command with bounded timeout, group cleanup, and output capping."""

    def __init__(
        self,
        command: Union[str, Sequence[str]],
        timeout: Optional[int] = None,
        max_output: int = DEFAULT_MAX_OUTPUT,
        cwd: Optional[str] = None,
    ):
        self.command = command
        self.timeout = clamp_timeout(timeout)
        self.max_output = max_output
        self.cwd = cwd
        self.use_shell = isinstance(command, str)
        self.process: Optional[subprocess.Popen[str]] = None
        self._stdout_chunks: List[str] = []
        self._stderr_chunks: List[str] = []
        self.return_code: int = -1
        self.timed_out: bool = False

    def _drain(self, stream: Any, chunks: List[str]) -> None:
        if stream is None:
            return
        try:
            for line in iter(stream.readline, ""):
                chunks.append(line)
        except Exception:
            pass
        finally:
            try:
                stream.close()
            except Exception:
                pass

    def execute(self) -> Dict[str, Any]:
        """Run the configured command and return structured execution telemetry."""
        if not self.command or (isinstance(self.command, str) and not self.command.strip()):
            return {
                "stdout": "",
                "stderr": "Command is empty.",
                "return_code": -1,
                "success": False,
                "timed_out": False,
                "partial_results": False,
                "truncated": False,
            }

        if not self.use_shell:
            argv = list(self.command)
            exe = shutil.which(argv[0])
            if not exe:
                return {
                    "stdout": "",
                    "stderr": f"Tool '{argv[0]}' not found on PATH.",
                    "return_code": 127,
                    "success": False,
                    "timed_out": False,
                    "partial_results": False,
                    "truncated": False,
                    "missing_binary": argv[0],
                }
            argv[0] = exe
            cmd_arg: Union[str, List[str]] = argv
        else:
            cmd_arg = str(self.command)

        logger.info("Executing command (timeout=%ss): %s", self.timeout, cmd_arg)

        try:
            popen_kwargs: Dict[str, Any] = {
                "shell": self.use_shell,
                "stdout": subprocess.PIPE,
                "stderr": subprocess.PIPE,
                "text": True,
                "errors": "replace",
                "bufsize": 1,
            }
            if self.cwd and os.path.isdir(self.cwd):
                popen_kwargs["cwd"] = self.cwd
            if os.name == "posix":
                popen_kwargs["start_new_session"] = True

            self.process = subprocess.Popen(cmd_arg, **popen_kwargs)

            t_out = threading.Thread(
                target=self._drain, args=(self.process.stdout, self._stdout_chunks), daemon=True
            )
            t_err = threading.Thread(
                target=self._drain, args=(self.process.stderr, self._stderr_chunks), daemon=True
            )
            t_out.start()
            t_err.start()

            try:
                self.return_code = self.process.wait(timeout=self.timeout)
            except subprocess.TimeoutExpired:
                self.timed_out = True
                logger.warning("Command timed out after %ss; terminating process group.", self.timeout)
                _kill_process_tree(self.process)
                self.return_code = -1

            t_out.join(timeout=2)
            t_err.join(timeout=2)

            raw_stdout = "".join(self._stdout_chunks)
            raw_stderr = "".join(self._stderr_chunks)
            stdout, out_trunc = truncate_output(raw_stdout, self.max_output)
            stderr, err_trunc = truncate_output(raw_stderr, self.max_output)
            has_output = bool(stdout or stderr)
            success = bool(has_output) if self.timed_out else (self.return_code == 0)

            return {
                "stdout": stdout,
                "stderr": stderr,
                "return_code": self.return_code,
                "success": success,
                "timed_out": self.timed_out,
                "partial_results": self.timed_out and has_output,
                "truncated": out_trunc or err_trunc,
            }
        except Exception as exc:
            logger.exception("Error executing command")
            raw_stdout = "".join(self._stdout_chunks)
            raw_stderr = "".join(self._stderr_chunks)
            return {
                "stdout": raw_stdout,
                "stderr": f"Error executing command: {exc}\n{raw_stderr}".strip(),
                "return_code": -1,
                "success": False,
                "timed_out": False,
                "partial_results": bool(raw_stdout or raw_stderr),
                "truncated": False,
            }


def execute_command(
    command: Union[str, Sequence[str]],
    timeout: Optional[int] = None,
    max_output: int = DEFAULT_MAX_OUTPUT,
    cwd: Optional[str] = None,
) -> Dict[str, Any]:
    """Convenience helper wrapping CommandExecutor."""
    return CommandExecutor(command, timeout=timeout, max_output=max_output, cwd=cwd).execute()


def run_metasploit_module(
    module: str,
    options: Optional[Dict[str, Any]] = None,
    timeout: Optional[int] = None,
) -> Dict[str, Any]:
    """Validate module/options and execute msfconsole using a private temporary resource file."""
    if not module or not _SAFE_MSF_MODULE_RE.match(module):
        raise ValueError("Invalid Metasploit module path.")

    lines = [f"use {module}"]
    for key, val in (options or {}).items():
        key_str = str(key)
        val_str = str(val)
        if not _SAFE_MSF_KEY_RE.match(key_str):
            raise ValueError(f"Invalid option key: {key_str}")
        if _UNSAFE_CONTROL_RE.search(val_str):
            raise ValueError(f"Invalid characters in option value for '{key_str}'")
        lines.append(f"set {key_str} {val_str}")
    lines.extend(["exploit", "exit"])

    tmp_path: Optional[Path] = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w", suffix=".rc", prefix="epsilon_msf_", delete=False
        ) as tmp:
            tmp.write("\n".join(lines) + "\n")
            tmp_path = Path(tmp.name)
        return execute_command(["msfconsole", "-q", "-r", str(tmp_path)], timeout=timeout)
    finally:
        if tmp_path and tmp_path.exists():
            try:
                tmp_path.unlink()
            except OSError:
                pass


def split_args(arg_str: str) -> List[str]:
    """Safely split an additional_args string via shlex."""
    if not arg_str or not arg_str.strip():
        return []
    return shlex.split(arg_str)
