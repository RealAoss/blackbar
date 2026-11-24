# Security

## What blackbar is for

You want to paste a text into something you do not fully control (an AI
assistant, a ticket, a chat) and you would rather not include the email
addresses, phone numbers, keys and names that are in it. blackbar replaces
the values it recognises by placeholders, remembers the mapping in a vault,
and puts the values back into the answer.

It lowers what you expose. It does not make a text anonymous.

## Threat model in plain words

**Who it helps against.** The service you paste into, its logs, its staff,
anyone who later reads the ticket or the chat history: they see
`[EMAIL_1]` instead of the address.

**What they still see.**

- Everything blackbar did not recognise. It is a set of regular expressions
  and checksums. It has no language model. It does not find names of people,
  companies or places unless you list them as terms. It does not find street
  addresses, national identity numbers, dates of birth, account numbers that
  are not IBANs, or a password mentioned in a sentence without `:` or `=`.
  Assume there are misses and read the masked text before you send it.
- The rest of the text. "The only cardiologist in [TERM_1] who was on call on
  2 May" can identify a person without any value being present.
- The shape of the data: how many distinct emails there are, which
  placeholder appears where, the kind of each value, and parts that are left
  in clear on purpose (the folders of a path around the user name, the port
  after an IP address, the key name in `password=[SECRET_1]`).

**What you must protect yourself.**

- **The vault holds the secrets.** A vault file contains every original
  value in plain text, unencrypted. Anyone who reads it can undo the masking
  and gets a tidy list of your sensitive values. Keep it on your machine,
  out of version control (`.gitignore` here lists `vault.json` and
  `*.vault.json`), out of synced or shared folders, and delete it when you
  no longer need to restore anything. blackbar creates the file with mode
  0600 where the operating system honours that; on Windows the file gets the
  permissions of its folder.
- **The key, in keyed mode.** With `Vault(key=...)` a placeholder is the
  first 10 hex digits of `HMAC-SHA256(key, kind + NUL + value)`. Someone who
  has the key can test guesses ("is `[EMAIL_3f9a...]` this address?").
  Without the key the placeholder does not reveal the value, but equal
  values are linkable across every document masked with that key; that is
  the purpose of the mode. Use a long random key, keep it out of the
  repository, and pass it to the command line through an environment
  variable (`--key-env`), not as an argument. The key is never written to
  the vault file; a short check value derived from it is, so that a wrong
  key is noticed.
- **The answer.** `unmask` puts real values into whatever text you give it.
  If an assistant's answer contains a placeholder in a place you did not
  expect, the real value lands there. Read the restored text before you
  forward it.

**What blackbar does not do.**

- It does not send anything anywhere. No network access, no telemetry, no
  dependencies outside the Python standard library.
- It does not write files unless you call `Vault.save(path)` or use the
  command line with `--vault` / `-o`. The command line refuses to overwrite
  an output file without `--force`.
- `scan` and the summary lines of `mask` never print original values; `scan`
  prints a short hint such as `j***@e***.com`. A hint still reveals a
  little (first letters, last digits, length), so treat scan output as
  internal.
- It is not a data-loss-prevention system and has had no external security
  review.

## Known sharp edges

- Placeholders are short strings like `[EMAIL_1]`. If the original text
  already contains such a string, blackbar keeps that identifier unused so
  that restoring does not rewrite it. If you mask a text that already
  contains placeholders from the same vault, they are restored along with
  the new ones; that is intended for follow-up messages.
- The same value in two spellings (phone number with other spacing, email in
  other letter case) gets one placeholder and is restored in the spelling
  seen first. `Masked.exact` tells you when this happened.
- Confidence values are hand-assigned, not calibrated.

## Reporting a problem

Open an issue at https://github.com/RealAoss/blackbar/issues for a missed
value or a false positive, using fake values that show the same pattern.
Do not paste real personal data or real credentials into an issue.

For a problem that puts users at risk (for example a way to make `scan` or an
error message print a secret, or a vault written somewhere unexpected), use
GitHub's private vulnerability reporting on the repository if it is enabled,
and give the maintainers reasonable time to fix it before publishing details.
