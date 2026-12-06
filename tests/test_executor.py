"""Tests for epsilon.executor."""

from __future__ import annotations

import sys
import pytest

from epsilon.executor import (
    CommandExecutor,
    check_tools_availability,
    execute_command,
    run_metasploit_module,
    truncate_output,
)


def test_truncate_output():
    short, flag = truncate_output("hello", max_chars=10)
    assert short == "hello"
    assert flag is False

    long_txt, flag = truncate_output("a" * 25, max_chars=10)
    assert flag is True
    assert long_txt.startswith("a" * 10)
    assert "truncated at 10 chars" in long_txt


def test_execute_argv_and_shell():
    res = execute_command([sys.executable, "-c", "print('ok_argv')"])
    assert res["success"] is True
    assert res["return_code"] == 0
    assert "ok_argv" in res["stdout"]

    res_shell = execute_command(f"{sys.executable} -c \"print('ok_shell')\"")
    assert res_shell["success"] is True
    assert "ok_shell" in res_shell["stdout"]


def test_execute_missing_binary_clean():
    res = execute_command(["definitely_not_a_real_binary_xyz123"])
    assert res["success"] is False
    assert res["return_code"] == 127
    assert res.get("missing_binary") == "definitely_not_a_real_binary_xyz123"


def test_execute_empty_command():
    res = execute_command("   ")
    assert res["success"] is False


def test_execute_timeout_and_partial():
    cmd = [sys.executable, "-c", "import time, sys; print('before', flush=True); time.sleep(5)"]
    res = CommandExecutor(cmd, timeout=1).execute()
    assert res["timed_out"] is True
    assert res["return_code"] == -1
    assert "before" in res["stdout"]
    assert res["partial_results"] is True


def test_check_tools_availability():
    status = check_tools_availability(["python3", "nonexistent_tool_xyz123"])
    assert status["tools_status"]["python3"] is True
    assert status["tools_status"]["nonexistent_tool_xyz123"] is False


def test_metasploit_validation():
    with pytest.raises(ValueError):
        run_metasploit_module("exploit; rm -rf /")
    with pytest.raises(ValueError):
        run_metasploit_module("auxiliary/scanner/ssh/ssh_version", options={"bad-key!": "1"})
    with pytest.raises(ValueError):
        run_metasploit_module("auxiliary/scanner/ssh/ssh_version", options={"RHOSTS": "1.2.3.4\nexploit"})
