"""CLI tests run the real command in a subprocess, so they exercise the true
stdin/stdout/stderr streams and exit codes."""

import os
import subprocess
import sys
from pathlib import Path

import pasteval
from pasteval import cli

SRC_DIR = str(Path(pasteval.__file__).resolve().parents[1])


def run(*args: str, stdin: bytes = b"") -> subprocess.CompletedProcess[bytes]:
    env = {**os.environ, "PYTHONPATH": SRC_DIR}
    return subprocess.run(
        [sys.executable, "-m", "pasteval", *args],
        input=stdin,
        capture_output=True,
        env=env,
        timeout=30,
    )


def test_piped_input_is_redacted_on_stdout() -> None:
    result = run(stdin=b"Mail alex@example.com please.\n")
    assert result.returncode == 0
    assert result.stdout == b"Mail [EMAIL_1] please.\n"


def test_summary_goes_to_stderr_without_the_value() -> None:
    result = run(stdin=b"alex@example.com and sam@example.com")
    assert b"redacted 2 items: 2 EMAIL" in result.stderr
    assert b"alex" not in result.stderr
    assert b"example.com" not in result.stderr
    assert b"redacted" not in result.stdout


def test_nothing_found_is_still_success_and_unchanged() -> None:
    text = "plain text, nothing sensitive\n".encode()
    result = run(stdin=text)
    assert result.returncode == 0
    assert result.stdout == text
    assert b"nothing to redact" in result.stderr


def test_line_endings_and_unicode_survive_byte_for_byte() -> None:
    text = "héllo 👋\r\nmail: zoe@example.com\r\n".encode()
    result = run(stdin=text)
    assert result.stdout == "héllo 👋\r\nmail: [EMAIL_1]\r\n".encode()


def test_file_input(tmp_path: Path) -> None:
    path = tmp_path / "note.txt"
    path.write_bytes(b"to: alex@example.com\n")
    result = run("--file", str(path))
    assert result.returncode == 0
    assert result.stdout == b"to: [EMAIL_1]\n"


def test_missing_file_exits_1_with_no_stdout(tmp_path: Path) -> None:
    result = run("--file", str(tmp_path / "missing.txt"))
    assert result.returncode == 1
    assert result.stdout == b""
    assert b"could not read" in result.stderr


def test_invalid_utf8_exits_1_and_prints_no_input(tmp_path: Path) -> None:
    path = tmp_path / "bad.txt"
    path.write_bytes(b"alex@example.com \xff\xfe")
    result = run("--file", str(path))
    assert result.returncode == 1
    assert result.stdout == b""
    assert b"alex" not in result.stderr


def test_unknown_option_is_a_usage_error() -> None:
    result = run("--nope")
    assert result.returncode == 2
    assert result.stdout == b""


def test_version() -> None:
    result = run("--version")
    assert result.returncode == 0
    assert result.stdout.decode().strip() == f"pasteval {pasteval.__version__}"


def test_help() -> None:
    result = run("--help")
    assert result.returncode == 0
    assert b"--file" in result.stdout


def test_redaction_failure_prints_no_original_text(monkeypatch, capsysbinary) -> None:
    """If redaction itself crashes, the original text must never be printed."""

    def broken(_text: str):
        raise RuntimeError("boom alex@example.com")

    class FakeStdin:
        buffer = __import__("io").BytesIO(b"secret alex@example.com")

        @staticmethod
        def isatty() -> bool:
            return False

    monkeypatch.setattr(cli, "redact", broken)
    monkeypatch.setattr(sys, "stdin", FakeStdin)
    assert cli.main([]) == 1
    captured = capsysbinary.readouterr()
    assert captured.out == b""
    assert b"alex" not in captured.err
    assert b"redaction failed" in captured.err


def test_github_token_never_appears_on_either_stream() -> None:
    token = "ghp_" + "a1B2" * 9
    result = run(stdin=f"token={token}\n".encode())
    assert result.returncode == 0
    assert result.stdout == b"token=[GITHUB_TOKEN_1]\n"
    assert token.encode() not in result.stderr
    assert b"1 GITHUB_TOKEN" in result.stderr


def test_text_given_as_arguments_is_redacted() -> None:
    result = run("mail", "alex@example.com", "DB_PASSWORD=hunter2xyz")
    assert result.returncode == 0
    assert result.stdout == b"mail [EMAIL_1] DB_PASSWORD=[SECRET_1]\n"
    assert b"alex@example.com" not in result.stderr


def test_one_quoted_argument_keeps_its_spacing() -> None:
    result = run("mail  alex@example.com")
    assert result.stdout == b"mail  [EMAIL_1]\n"


def test_text_arguments_win_over_stdin() -> None:
    result = run("hello", stdin=b"sam@example.com\n")
    assert result.stdout == b"hello\n"


def test_text_and_file_together_is_a_usage_error(tmp_path: Path) -> None:
    path = tmp_path / "notes.txt"
    path.write_text("sam@example.com\n", encoding="utf-8")
    result = run("hello", "--file", str(path))
    assert result.returncode == 2
    assert result.stdout == b""
