# Pasteval

Pasteval is a lightweight, local-first Python CLI that detects and redacts
sensitive information from text before the user pastes it into AI tools or
other external services.

- Homepage: https://pasteval.com
- License: MIT
- Python: 3.11+
- Runtime dependencies: none (standard library only). pytest is a dev dependency.

Pasteval is a text sanitization tool. It is NOT a password manager, secret
store, chatbot, credential service, or cloud application. It works entirely
offline: no API key, database, account, or network access.

## How to work with me

This is a learning project and an open-source project we want people to adopt.
Both goals point the same way: small, readable, correct, well tested.

- Prefer the simplest design that works. No speculative features, frameworks,
  or abstractions. Justify every new file, class, or dependency.
- Work in small stages. For each stage: say what and why, write the code,
  explain the important functions and concepts, write and run tests, then
  report what passed and what is incomplete.
- Make reasonable engineering decisions yourself, but explain the tradeoffs.
- Small functions, type hints, clear names.

## CLI behaviour

```bash
pasteval                  # read stdin (interactive paste or pipe)
pasteval --file notes.txt # read a UTF-8 file
pasteval --help
pasteval --version
```

- Use `argparse`. There are no subcommands: the command is just `pasteval`.
- Sanitized text goes to stdout. Everything else goes to stderr.
- When stdin is a terminal, print a short hint on stderr explaining how to
  finish input (Ctrl+D on macOS/Linux, Ctrl+Z then Enter on Windows).
- After redacting, print a counts-only summary on stderr, e.g.
  `Redacted 2 items: 1 EMAIL, 1 GITHUB_TOKEN`. Never include matched values.
- Exit codes: 0 success (including "nothing found"), 1 runtime error
  (unreadable file, invalid UTF-8, internal failure), 2 usage error
  (argparse default).

## Status

Stage 1 is done: the full pipeline, CLI, tests and packaging exist, with the
EMAIL rule only. Remaining stages add one rule type each, in this order:
GitHub tokens, API keys, IPv4, phone numbers.

## Detection rules (MVP)

Use the built-in `re` module. Be conservative: an ordinary-looking string must
not be redacted without clear evidence. Unrecognized text is left unchanged.

| Type | Placeholder | What counts |
|---|---|---|
| Email | `[EMAIL_n]` | Standard `local@domain.tld` addresses. |
| GitHub token | `[GITHUB_TOKEN_n]` | `ghp_`, `gho_`, `ghu_`, `ghs_`, `ghr_` followed by at least 36 characters from `[A-Za-z0-9_]`; `github_pat_` followed by at least 82 such characters. Set a minimum length only, never an exact one: GitHub is lengthening its tokens and tells integrators to accept up to 255 characters. |
| API key | `[API_KEY_n]` | Prefix-identified secrets only. AWS access key IDs: `AKIA` or `ASIA` + 16 uppercase letters/digits. Stripe: `sk_live_`, `sk_test_`, `rk_live_`, `rk_test_`, `sk_org_` (not `pk_` publishable keys, which are public). Slack: `xoxb-`, `xoxp-`, `xoxa-`, `xapp-`, `xoxe-`, and rotated tokens starting `xoxe.xoxb-`, `xoxe.xoxp-`, `xoxe.xapp-`. Google: `AIza` + 35 characters from `[A-Za-z0-9_-]`. OpenAI: `sk-`, `sk-proj-`, `sk-svcacct-`, `sk-admin-`; Anthropic: `sk-ant-`; each followed by at least 20 characters from `[A-Za-z0-9_-]`. No entropy-based guessing. |
| IPv4 | `[IP_ADDRESS_n]` | Four octets, each 0-255, not embedded in a longer dotted number. All ranges are redacted, including private and loopback. |
| Phone | `[PHONE_n]` | Numbers starting with `+` and a country code, or US-style numbers with separators such as `(555) 010-1234` or `555-010-1234`. Never bare digit runs. |

Prefixes above were checked against vendor documentation in November 2026.
Formats change: re-check the vendor docs when writing each pattern and note
the source URL in a comment.

Known, accepted limitations (document them in the README):
- Names, addresses, and free-form personal details are not detected.
- Version strings shaped like `1.2.3.4` are redacted as IP addresses.
- Secrets without a recognizable prefix are not detected.

## Redaction rules

- Preserve all surrounding text, formatting, and line breaks exactly.
- Numbering is per type, starting at 1, in order of first appearance.
- Identical values get the same placeholder; distinct values get different
  ones. Emails compare case-insensitively; all other types compare exactly.
- Overlaps: the match that starts earliest wins; on a tie the longest wins;
  on a further tie the rule listed first in `rules.py` wins. Dropped matches
  do not consume a placeholder number.
- Output is deterministic: same input, same output.
- There is no un-redact feature and no mapping is stored anywhere.

## Architecture

```text
input text -> rules find matches -> resolve overlaps -> assign placeholders -> redacted text
```

```text
pasteval/
├── README.md
├── LICENSE
├── CLAUDE.md
├── pyproject.toml
├── src/pasteval/
│   ├── __init__.py     # version
│   ├── __main__.py     # python -m pasteval
│   ├── cli.py          # argparse, I/O, exit codes; no detection logic
│   ├── rules.py        # the list of rules (name + compiled pattern)
│   ├── detector.py     # run rules, resolve overlaps
│   └── redactor.py     # assign placeholders, build output
└── tests/
    ├── test_detector.py
    ├── test_redactor.py
    └── test_cli.py
```

- Detection and redaction must not import from `cli.py`.
- Adding a detection type should mean adding one entry to `rules.py` plus tests.
- `pyproject.toml` defines the `pasteval` console script, the MIT license,
  and `https://pasteval.com` as the homepage. Keep it ready for PyPI, but do
  not publish without being asked.
- Simplify this layout if you can justify it.

## Security requirements

- Never transmit input anywhere. No telemetry. No network code at all.
- Never write raw input or detected values to disk, logs, or error messages.
- If anything fails, print a generic error to stderr, print nothing to stdout,
  and exit 1. Never fall back to printing the original text.
- Error messages may name the file path, never file contents.
- Never claim detection is complete. The README must say Pasteval reduces
  risk and can miss things (false negatives) or over-redact (false positives).
- Tests and docs use synthetic, non-functional values only: `example.com`
  emails, `192.0.2.x` addresses, `555-01xx` phone numbers.
- In tests, build fake tokens at runtime (e.g. `"ghp_" + "a1B2" * 9`) rather
  than committing token-shaped literals, so secret scanners do not flag the
  repository. In the README use an obviously fake value.

## Testing

Use pytest. Cover at least:

- Single, multiple, repeated-identical, and distinct emails.
- Each GitHub token prefix; too-short values and invalid characters not
  matched; longer-than-40-character tokens still matched.
- Each API key format; similar-looking ordinary strings not matched.
- IPv4 validity (octets over 255, too many octets).
- Phone formats accepted and bare digit runs rejected.
- Text with nothing sensitive is returned byte-for-byte unchanged.
- Multiline input, Unicode text, empty input.
- Overlapping matches follow the overlap rule.
- CLI: piped stdin, `--file`, missing file, stdout vs stderr separation,
  exit codes, and that stderr never contains a matched value.

Every detection bug gets a regression test before the fix.

## README

Concise and beginner-friendly, covering only what the CLI does today:
what it does, why use it, install, usage, an input/output example, supported
types, security limitations, development and testing.

- Until the package is published, installation is from source
  (`pip install -e .` or `pipx install .`). Do not write `pip install pasteval`.
- Do not mention future interfaces or integrations.
