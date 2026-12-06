# verify_dkim_signatures.py

A single-file Python CLI that verifies DKIM and ARC signatures on `.eml` files — typically ones you've downloaded from a web mail service like Gmail, Outlook.com, or Hotmail (both providers support saving an individual email to an `.eml` file from their web UI; Gmail also supports bulk export via Takeout). Beyond the core verification, it also provides:

- A **persistent local cache** of DKIM/ARC public keys, so you can verify archived emails even after a sender rotates or revokes their keys — and even fully offline.
- An opt-in **fix mode** that makes a best-effort to reverse body changes Outlook.com and Hotmail apply during delivery, so the original DKIM signature verifies again on a downloaded `.eml` file.

## Heads-up: this was vibe-coded

I built this iteratively with Claude over many sessions, testing each feature against real `.eml` files I sent to myself across Gmail, Outlook.com, and Hotmail. It works, it's been tested on real-world emails, but it isn't structured the way I'd write a production library from scratch.

A specific caveat about the Outlook.com / Hotmail fix mode: those services modify incoming emails before they reach your mailbox, so the `.eml` files you download from them won't pass DKIM verification unless those modifications are reversed first. This script knows how to reverse the specific modifications observed during my limited testing. If your downloaded `.eml` files contain a modification this script hasn't seen before, your mileage may vary — you may need to vibe-code your own fixes into place.

Sharing as-is in case it's useful to someone. It's a small thing I threw together for my own archives; there may well be more comprehensive tools out there that solve this more thoroughly.

## What this tool does

For each `.eml` file you point it at, the tool:

1. Reads the email's `DKIM-Signature` header.
2. Downloads the sender's public DKIM key from DNS and stores it in a local `key-database.json` file so it doesn't need to be re-fetched next time. (You can also verify against cached keys with no DNS at all — useful for archived emails whose sender has since rotated or revoked the key.)
3. Runs the cryptographic check that confirms the email really was sent by the domain it claims, and that the body wasn't altered after signing.

It also verifies ARC chains (a related signature mechanism used by forwarding intermediaries) when those headers are present.

This works straightforwardly for Gmail `.eml` downloads — whether saved one-at-a-time from the web UI or bulk-exported via Takeout, Gmail preserves the exact bytes that were originally signed.

### The Outlook.com / Hotmail wrinkle

The `.eml` files you download from Outlook.com and Hotmail.com have already been modified by the service during delivery — a `<meta>` tag is injected in HTML parts, some characters are swapped for HTML entities, URLs are rewrapped with Defender SafeLinks, and so on. Most of these look like incidental byproducts of how the service parses messages internally and re-emits them on download; SafeLinks is the one that's a deliberate security feature. The original DKIM signature still travels with the email but no longer matches the modified body, so standard verifiers report "invalid" even though the content is the same.

The opt-in fix mode (`--attempt-fix`) tries to reverse every modification this script has been taught to recognize, then re-checks the signature. When the reconstructed body **cryptographically** matches what the sender originally signed, the fixed bytes are written to a sidecar named `<name>.fixed.eml` next to the original (or, with `--replace`, the original `.eml` is overwritten in place). The match must be byte-exact, so there's no scenario where a wrong file is written. The modifications currently handled cover every case observed during testing, but the service may mutate emails in other ways this script hasn't seen — in which case fix mode will simply not produce a `.fixed.eml` for that email, and you'd need to vibe-code the missing reversal yourself.

## Requirements

- Python 3.9 or newer
- `dkimpy` and `dnspython`

## Install

```bash
# as a command on your PATH (recommended)
pipx install .

# or run the script straight from a checkout
pip install dkimpy dnspython
python verify_dkim_signatures.py --help
```

Installing provides the `verify-dkim` command; `python -m verify_dkim_signatures`
does the same thing, from an installed copy or a checkout.

## Quick start

```
# Verify a directory of .eml files (uses DNS for keys, caches them locally):
python verify_dkim_signatures.py ./emails/

# Or name the files directly -- any mix of names, globs and directories:
python verify_dkim_signatures.py a.eml b.eml "report*.eml" ./archive/

# Every .eml in the current directory (the default when nothing is named):
python verify_dkim_signatures.py

# One file with full detail and a saved report:
python verify_dkim_signatures.py foo.eml --output report.txt

# Reverse known mutations on Outlook.com / Hotmail downloads so signatures verify again:
python verify_dkim_signatures.py --attempt-fix ./emails/

# Verify against your cached keys only — no DNS at all (good for archived emails):
python verify_dkim_signatures.py --offline-only ./emails/

# Machine-readable results for scripting (stdout carries the JSON alone):
python verify_dkim_signatures.py --json - ./emails/

# Installed as a command, the same run is just:
verify-dkim --offline-only ./emails/
```

## CLI

| Flag | Purpose |
|------|---------|
| `[SPEC ...]` | files to verify: names, globs (`"mail*.eml"`), or directories (every `.eml` directly inside). Defaults to `*.eml` in the current directory |
| `--recurse` | match each spec's pattern in its directory and every directory below it |
| `--include-fixed` | also verify the `.fixed.eml` sidecars that `--attempt-fix` writes (skipped by default) |
| `--verbose`, `-v` | per-email detail in console output |
| `--output PATH`, `-o PATH` | also write the report to a UTF-8 file (implies detail) |
| `--key-database PATH` | persistent key cache (always on; defaults to `./key-database.json`) |
| `--single-file FILE` | deprecated -- name the file as a positional spec instead; still accepted, and repeatable |
| `--attempt-fix` | reverse known body mutations on Outlook.com / Hotmail downloads; writes `<name>.fixed.eml` when reconstruction matches the signed hash |
| `--replace` | with `--attempt-fix`: overwrite the original `.eml` in place (destructive) |
| `--offline-only` | never query DNS; verify against cached keys only |
| `--overwrite-keys` | allow DNS to refresh cached keys (off by default — cached keys are kept forever) |
| `--json PATH` | also emit the complete per-file results as JSON; `-` sends them to stdout |
| `--fail-under PERCENT` | exit with status 3 when fewer than PERCENT of the scanned files verify — the denominator is every file scanned, so unsigned mail counts against the rate |
| `--version` | print the version and exit |

## Exit codes

| Code | Meaning |
|------|---------|
| `0` | the run completed — individual emails may still have failed verification |
| `1` | the run could not complete (runtime error) |
| `2` | usage error: unknown flag, an out-of-range `--fail-under`, or a missing dependency |
| `3` | `--fail-under` was given and the verified share came in below it |

Without `--fail-under`, a run in which every signature fails still exits `0`:
the verdicts are the output, not the exit status. Pass `--fail-under` when you
want a script or scheduled job to fail on a drop.

## Naming the files to verify

Positional arguments are file specs, so one mental model covers every case: a
filename, a glob, or a directory (which means every `.eml` directly inside it).
They can be mixed freely and are de-duplicated, so `a.eml "b*.eml" ./archive/`
is one run over all three. With no spec at all, `*.eml` in the current
directory is assumed; `--recurse` walks each spec's directory downward.

Two details worth knowing. The `.fixed.eml` sidecars written by `--attempt-fix`
are skipped when a glob or directory sweeps them up, so a second run does not
verify this tool's own output as though it were another delivered message --
pass `--include-fixed`, or name a sidecar explicitly, to verify one anyway. And
when a run spans more than one directory, the report identifies each file by
path rather than bare filename, since two folders can each hold a `message.eml`.

`--single-file` still works but is redundant; `--replace` no longer has the `-r`
short form, because a letter that used to mean "overwrite my originals" is not
one to quietly repurpose.

## Machine-readable output

`--json PATH` writes the whole run as a single JSON document, so another script
can act on the verdicts instead of scraping the text report. `--json -` sends it
to stdout, where it is the only thing on stdout: progress messages move to
stderr, and the text report is suppressed unless `--verbose` or `--output` asks
for it.

The document is `{schema_version, generated, options, stats, results}`, where
`results` is one entry per file carrying everything the report renders in prose:

- `overall_status` — `valid_dkim` / `invalid_dkim` / `no_dkim` / `error`
- `verification_details[]` — per signature: `domain`, `valid`, `method`,
  `message`, and on failure the `classification` (`KEY_REVOKED`, `KEY_ABSENT`,
  `SIGNATURE_INVALID_BODY_INTACT`, `BODY_ALTERED`) with the two facts behind it,
  `body_hash_match` and `key_status`
- `arc` — `effective_status` (`pass`/`partial`/`fail`/`none`), raw `cv`, and the
  per-instance seal/signature detail
- `msoft_fix` — present when `--attempt-fix` ran: whether reconstruction
  succeeded, which phase and variant, and the path written
- `structure_analysis`, `authentication_results`, `offline_failure_reason`

`schema_version` is bumped only on a breaking change to that shape, so a
consumer can refuse a structure it doesn't understand.

Note that `key-database.json` cannot substitute for this: it is a cache of
public keys indexed by domain and selector, and records no verdicts at all. Its
`status` field describes the DNS lookup, not the signature.

## The key cache

Every DKIM/ARC public key the tool fetches from DNS is saved to `key-database.json`. By default, once a key is cached it is **never overwritten** — this matters for archived emails, where the sender's DNS record may eventually disappear (selector rotation, domain expiration, key revocation). The cached key is then your only way to verify the signature.

Saves only happen when something changed, and they are atomic: the file is
written to a temporary name and moved into place, so an interrupted run cannot
leave a half-written database. A run that only reads cached keys does not touch
the file at all. When a change is saved, the previous file is rotated to
`key-database.json.bak`.

Use `--overwrite-keys` to opt in to refreshing cached keys from DNS.

## Mutations currently reversed by `--attempt-fix`

A summary; the source of truth is `_attempt_phase2_qp_fix` and `_attempt_phase2_extended` in the script, and the evidence behind each item is in `CLAUDE.md`.

**Reversed directly** (the delivered copy shows what to undo):

- Injected `<meta http-equiv="Content-Type" …>` in HTML parts, written with the part's charset; after `<head>` it arrives together with a line break
- Line break removed between `<html>` and `<head>`
- Defender Safe Links URL rewrapping (using the `originalsrc=` that Safe Links preserves), including the `/` it appends to bare-host URLs
- Raw non-breaking space → `&nbsp;` (restored as the right byte for the part's charset) and `&#39;` → `'`
- Self-closing void tags (`<br/>`, `<img … />`) rewritten to `>`, for the whole message or separately on each side of a quoted-message divider
- Blank line inserted before each `multipart/mixed` boundary; trailing space stripped from attached-message header lines; `Bcc:` reformatting and `MIME-Version:` repositioning inside attached `.eml` parts

**Re-encoded in the signer's quoted-printable dialect:** Python `quopri` (also what Gmail and Exchange's relay use), Ruby's mail gem, Exchange's own composer, and JavaMail.

**Guessed** (the delivered copy can't show the original; see the next section): entity spellings (`&nbsp;` / raw / `&#160;` / `&#xA0;`; `&amp;` / raw `&` / `&#38;`; `©`; `’`), the sender's own `<meta>`, tag case, quote style, and bare boolean attributes. Each is tried as one choice per message, or per region of a reply.

## Strategies to DKIM verify outlook.com emails

**Why it's hard.** DKIM signs exact bytes. Outlook.com re-serializes HTML through a normalizer that is *many-to-one*: `&#160;`, `&#xA0;` and a raw non-breaking space all come out as `&nbsp;`; `<BR/>`, `<br />` and `<br>` all come out as `<br>`; `border=0` and `border='0'` both come out as `border="0"`; a `<meta>` the sender wrote is replaced by Outlook's own. The delivered copy can't say which original was used, and the signature can only confirm a guess, not point to the answer. Every such place multiplies the guesses. A sender's generator usually writes one style consistently, which keeps it to one choice per place; a message that mixes styles within a region is effectively unrecoverable.

**Approaches**, roughly in the order to try them:

1. **Run `--attempt-fix`.** It applies the known reversals, then searches likely style choices. A match is cryptographic, so it can't produce a false fix.
2. **Check the headers alone.** The signature also covers the signed headers and the body hash written in `bh=`. That verifying proves the sender's domain sent this From/To/Subject/Date committing to *some* body, even when the delivered body can't be restored. (Not yet built into this tool.)
3. **Paired send to learn a new mutation.** Send one message to a Gmail and an Outlook.com mailbox at once (BCC both). The Gmail copy is the answer key: use it to see what changed and to grade a fix, never as input to the fix. The fix must work from the Outlook copy alone.
4. **Send probes by SMTP with exact bytes.** Webmail composers and the Gmail API rewrite HTML before it leaves, so they can't test real-world shapes.
5. **Use two kinds of probe.** A *recovery* probe has a realistic, consistent style and checks that the tool recovers it. A *discovery* probe varies the non-rendered markup (case, quoting, entities, whitespace, line breaks) to see what Outlook rewrites. A probe copied from Outlook's own output passes trivially and teaches nothing.
6. **Share a sensitive email by its shape only.** Replace every letter with `x` and every digit with `0` while keeping bytes in place, so the markup, entities, encoding layout and line lengths survive and the content doesn't.

**When nothing works**, the honest result is "cannot verify": either the original used a form the normalizer erased, or Outlook made a change not yet seen. Outlook's `Authentication-Results: dkim=pass` header records that it verified the message on arrival, but that header isn't signed, so it's Microsoft's claim rather than proof. The only cryptographic tie-breakers are the sender's original or a copy captured before Outlook rewrote it.

## Development

```bash
python -m venv .venv
.venv/bin/pip install -e ".[dev]"
.venv/bin/python -m pytest   # offline: no DNS, no network
.venv/bin/ruff check .
```

The test suite signs its own messages with locally generated RSA keys and
points every verifier at a temporary key database, so it needs neither network
access nor a real mailbox.

## License

MIT — see [LICENSE](LICENSE).
