# Pasteval

Pasteval is a lightweight, local-first Python CLI that detects and redacts
sensitive information from text before the user pastes it into AI tools or
other external services.

- Homepage: https://pasteval.com
- Repository: https://github.com/harshilshahxyz/pasteval
- PyPI: https://pypi.org/project/pasteval/ (0.0.3 published 2026-12-03)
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
pasteval some text here   # redact the arguments, joined by spaces, plus "\n"
pasteval --help
pasteval --version
```

- Use `argparse`. There are no subcommands: the command is just `pasteval`.
- Text arguments replace stdin. Text together with `--file` is a usage error.
  The README must warn that arguments are kept in shell history.
- Sanitized text goes to stdout. Everything else goes to stderr.
- When stdin is a terminal, print a short hint on stderr explaining how to
  finish input (Ctrl+D on macOS/Linux, Ctrl+Z then Enter on Windows).
- After redacting, print a counts-only summary on stderr, e.g.
  `Redacted 2 items: 1 EMAIL, 1 GITHUB_TOKEN`. Never include matched values.
- Exit codes: 0 success (including "nothing found"), 1 runtime error
  (unreadable file, invalid UTF-8, internal failure), 2 usage error
  (argparse default).

## Status

Published: EMAIL (0.0.1), then GITHUB_TOKEN, PRIVATE_KEY and the context-based
SECRET rules (0.0.3; 0.0.2 was never published on its own). Built: prefix-based
API keys (0.0.4). Remaining, one stage each: IPv4, phone numbers.

## Detection rules (MVP)

Use the built-in `re` module. Be conservative: an ordinary-looking string must
not be redacted without clear evidence. Unrecognized text is left unchanged.

| Type | Placeholder | What counts |
|---|---|---|
| Email | `[EMAIL_n]` | Standard `local@domain.tld` addresses. |
| GitHub token | `[GITHUB_TOKEN_n]` | `ghp_`, `gho_`, `ghu_`, `ghs_`, `ghr_` followed by at least 36 characters from `[A-Za-z0-9._-]`, not ending in a dot; `github_pat_` followed by at least 82 characters from `[A-Za-z0-9_]`. Minimum length only, never an exact or maximum one: since 2026 `ghs_` tokens are about 520-character JWTs containing dots and hyphens, and GitHub's recommended pattern is `ghs_[A-Za-z0-9\.\-_]{36,}`. |
| API key | `[API_KEY_n]` | Prefix-identified secrets only. AWS access key IDs: `AKIA` or `ASIA` + 16 uppercase letters/digits. Stripe: `sk_live_`, `sk_test_`, `rk_live_`, `rk_test_`, `sk_org_` (not `pk_` publishable keys, which are public). Slack: `xoxb-`, `xoxp-`, `xoxa-`, `xapp-`, `xoxe-`, and rotated tokens starting `xoxe.xoxb-`, `xoxe.xoxp-`, `xoxe.xapp-`. Google: `AIza` + 35 characters from `[A-Za-z0-9_-]`. OpenAI: `sk-`, `sk-proj-`, `sk-svcacct-`, `sk-admin-`; Anthropic: `sk-ant-`; each followed by at least 20 characters from `[A-Za-z0-9_-]`. No entropy-based guessing. |
| IPv4 | `[IP_ADDRESS_n]` | Four octets, each 0-255, not embedded in a longer dotted number. All ranges are redacted, including private and loopback. |
| Phone | `[PHONE_n]` | Numbers starting with `+` and a country code, or US-style numbers with separators such as `(555) 010-1234` or `555-010-1234`. Never bare digit runs. |

Implemented beyond the table above (see `rules.py` and the README for the
exact conditions):

- `[PRIVATE_KEY_n]`: `-----BEGIN ... PRIVATE KEY-----` blocks, including
  truncated ones.
- `[SECRET_n]`: context rules. A rule whose pattern has a group named `value`
  redacts only that group. They follow the "two signals" principle: a
  secret-looking label AND a secret-looking value. Covers `label=value` /
  `label: value` (quoted or unquoted), `Bearer <token>`, and
  `scheme://user:password@host`. Every false-positive guard in
  `tests/test_context.py` is deliberate; do not loosen one without a test.
- Learned secrets: a value found by a context rule (6+ characters) is then
  redacted everywhere it appears as a standalone token, with the same
  placeholder. This lives in `detector.py`, not in a rule.
- Every new pattern must be checked against large awkward input (long runs of
  one character). A regex that starts with an unanchored `[...]*` is
  quadratic; anchor it with a lookbehind. See `test_awkward_large_input_stays_fast`.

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
- Overlaps: the match that starts earliest wins; when two matches start at
  the same position, the rule listed first in `rules.py` wins. `RULES` is
  therefore a priority list: specific secrets first, EMAIL last, so the token
  in `https://<token>@github.com` is labelled a token rather than an email.
  Dropped matches do not consume a placeholder number.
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
    ├── test_cli.py
    └── test_context.py  # context rules: SECRET, PRIVATE_KEY
```

- Detection and redaction must not import from `cli.py`.
- Adding a detection type should mean adding one entry to `rules.py` plus tests.
- `pyproject.toml` defines the `pasteval` console script, the MIT license,
  and `https://pasteval.com` as the homepage. The package is on PyPI; a
  published version number can never be reused, so bump `__version__` for
  every release, and do not publish without being asked.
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

- Installation is `pip install pasteval` or `pipx install pasteval`. The
  from-source steps belong in the Development section.
- Do not mention future interfaces or integrations.
- The scope diagram at the top (`docs/scope.svg`) is the one place planned
  detection types are shown. Update its status pills when a type ships.
