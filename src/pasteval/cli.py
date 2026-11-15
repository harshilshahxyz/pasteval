"""Command-line interface: reading input, writing output, exit codes.

No detection logic lives here. Sanitized text goes to stdout; everything else
(hints, summaries, errors) goes to stderr so stdout can be piped safely.

Exit codes: 0 success, 1 runtime error, 2 usage error (set by argparse).
"""

import argparse
import sys
from collections.abc import Sequence
from pathlib import Path

from pasteval import __version__
from pasteval.redactor import RedactionResult, redact

EXIT_OK = 0
EXIT_ERROR = 1


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="pasteval",
        description=(
            "Redact sensitive information from text before sharing it. "
            "Reads standard input (paste or pipe) unless --file is given, "
            "and prints the redacted text to standard output."
        ),
    )
    parser.add_argument(
        "--file",
        type=Path,
        metavar="PATH",
        help="read a UTF-8 text file instead of standard input",
    )
    parser.add_argument(
        "--version", action="version", version=f"pasteval {__version__}"
    )
    return parser


def _read_input(file: Path | None) -> str:
    """Read all input as UTF-8.

    We read bytes and decode them ourselves so line endings (\\n or \\r\\n)
    arrive exactly as they were written.
    """
    if file is not None:
        return file.read_bytes().decode("utf-8")
    if sys.stdin.isatty():
        print(
            "Paste your text, then press Ctrl+D on a new line to finish "
            "(Ctrl+Z then Enter on Windows).",
            file=sys.stderr,
        )
    return sys.stdin.buffer.read().decode("utf-8")


def _summary(result: RedactionResult) -> str:
    """Describe what was redacted using type names and counts only."""
    total = sum(result.counts.values())
    if total == 0:
        return "pasteval: nothing to redact."
    details = ", ".join(f"{count} {name}" for name, count in result.counts.items())
    noun = "item" if total == 1 else "items"
    return f"pasteval: redacted {total} {noun}: {details}"


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)

    # Error messages below are fixed strings. They never include the
    # exception text or any input, so they cannot leak what the user pasted.
    try:
        text = _read_input(args.file)
    except UnicodeDecodeError:
        print("pasteval: error: input is not valid UTF-8 text.", file=sys.stderr)
        return EXIT_ERROR
    except OSError:
        source = f"file '{args.file}'" if args.file else "standard input"
        print(f"pasteval: error: could not read {source}.", file=sys.stderr)
        return EXIT_ERROR

    try:
        result = redact(text)
    except Exception:  # noqa: BLE001 - fail closed on any redaction bug
        print(
            "pasteval: error: redaction failed; no output was written.",
            file=sys.stderr,
        )
        return EXIT_ERROR

    # Only now, with redaction finished, do we write anything to stdout.
    sys.stdout.buffer.write(result.text.encode("utf-8"))
    sys.stdout.buffer.flush()
    print(_summary(result), file=sys.stderr)
    return EXIT_OK
