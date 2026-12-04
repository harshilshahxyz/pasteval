# Pasteval

Pasteval is a small command-line tool that redacts sensitive information from
text before you paste it into an AI tool or any other external service.

It runs entirely on your computer. No account, no API key, no network access,
and no dependencies beyond Python itself.

![Pasteval scope: what it detects, what it always guarantees, and what is out of scope](https://raw.githubusercontent.com/harshilshahxyz/pasteval/main/docs/scope.svg)

## Why use it

When you paste a log, an email, or a config snippet into a chatbot, it is easy
to include something you did not mean to share. Pasteval replaces what it
recognizes with a placeholder, so the text stays useful and the value stays
private.

## Install

Pasteval needs Python 3.11 or newer.

```bash
pip install pasteval
```

Or, to keep it separate from your other Python packages:

```bash
pipx install pasteval
```

## Usage

Paste text interactively, then press Ctrl+D on a new line to finish
(Ctrl+Z then Enter on Windows):

```bash
pasteval
```

Pipe text in:

```bash
cat notes.txt | pasteval
```

Give the text directly, for a quick check:

```bash
pasteval "Mail alex@example.com about DB_PASSWORD=hunter2xyz"
```

Text typed this way is saved in your shell history, and the shell may change
characters such as `$` and `!`. For anything real, pipe it in or use `--file`.

Read a file:

```bash
pasteval --file notes.txt
```

Other options:

```bash
pasteval --help
pasteval --version
```

The redacted text is written to standard output. A short summary (types and
counts only, never the values) is written to standard error, so you can pipe
the output safely, for example `pasteval --file notes.txt | pbcopy` on macOS.

## Example

Input:

```text
Hi, I'm Alex.
My email is alex@example.com.
My GitHub token is ghp_EXAMPLEexampleEXAMPLEexampleEXAMPLE1.
The app connects with postgres://app:hunter2@db.example.com/shop
and DB_PASSWORD=hunter2 does not work. Reply to alex@example.com.
```

Output:

```text
Hi, I'm Alex.
My email is [EMAIL_1].
My GitHub token is [GITHUB_TOKEN_1].
The app connects with postgres://app:[SECRET_1]@db.example.com/shop
and DB_PASSWORD=[SECRET_1] does not work. Reply to [EMAIL_1].
```

The same value always gets the same placeholder, so the text still makes sense.
(All values above are made-up examples.)

## What is redacted

| Type | Placeholder | What is recognized |
|---|---|---|
| Email addresses | `[EMAIL_1]` | Standard addresses such as `name@example.com` |
| GitHub tokens | `[GITHUB_TOKEN_1]` | Tokens starting with `ghp_`, `gho_`, `ghu_`, `ghs_`, `ghr_` or `github_pat_` |
| API keys | `[API_KEY_1]` | Keys with a known prefix: AWS access key IDs (`AKIA`, `ASIA`), Stripe secret and restricted keys (`sk_live_`, `sk_test_`, `rk_live_`, `rk_test_`, `sk_org_`), Slack tokens (`xoxb-`, `xoxp-`, `xoxa-`, `xoxe-`, `xapp-`), Google API keys (`AIza`), and OpenAI and Anthropic keys (`sk-`, including `sk-proj-` and `sk-ant-`) |
| Private keys | `[PRIVATE_KEY_1]` | `-----BEGIN ... PRIVATE KEY-----` blocks |
| Secrets in context | `[SECRET_1]` | See below |

### Secrets in context

Some secrets have no recognizable shape, so Pasteval looks at what surrounds
them. It needs two signals: a secret-looking label and a secret-looking value.

| Where | Example | Result |
|---|---|---|
| After a label ending in `password`, `passwd`, `passphrase`, `secret`, `token`, `api_key`, `access_key`, `secret_key` or `private_key` | `DB_PASSWORD=hunter2xyz` | `DB_PASSWORD=[SECRET_1]` |
| The same, in quotes | `"api_key": "abcdef"` | `"api_key": "[SECRET_1]"` |
| After `Bearer` | `Authorization: Bearer eyJhbGci...` | `Authorization: Bearer [SECRET_1]` |
| A password inside a URL | `postgres://app:hunter2@host/db` | `postgres://app:[SECRET_1]@host/db` |

Once a value has been recognized as a secret this way, every other place it
appears on its own is redacted too (for values of 6 characters or more).

To avoid redacting ordinary text and code, an unquoted value must be at least
8 characters and contain a digit; a quoted value must be at least 6 characters
with no spaces. So `password: see the wiki` and `password = get_password()`
are left alone, and so is an unquoted all-letter password such as
`PASSWORD=correcthorse`.

## Security limitations

Pasteval reduces the risk of accidental sharing. It does not guarantee it.

- It can miss things (false negatives). Anything not listed above is left as
  it is, including names, postal addresses, phone numbers, IP addresses, and
  any password or key that has neither a known prefix nor one of the labels
  above. An AWS secret access key is only caught next to a label such as
  `aws_secret_access_key=`; Stripe publishable (`pk_`) keys are public and
  are left as they are.
- Email addresses containing non-English characters are not detected.
- It can occasionally redact something harmless (false positives).
- Text you paste into a terminal may remain in the terminal's scrollback.
- Always read the output before you share it.

Pasteval never sends your text anywhere, never saves it, and never prints the
original values in its messages. If something goes wrong it prints an error
and no text at all.

## Development

```bash
git clone https://github.com/harshilshahxyz/pasteval.git
cd pasteval
python3 -m venv .venv
source .venv/bin/activate
pip install -e ".[dev]"
pytest
```

Detection rules live in `src/pasteval/rules.py`. To add one, add a `Rule` to
the `RULES` list and write tests for it.

## License

MIT. See [LICENSE](LICENSE).
