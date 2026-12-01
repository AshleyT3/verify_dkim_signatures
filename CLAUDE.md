# CLAUDE.md

DKIM + ARC verification for `.eml` files (Gmail Takeout, Outlook/Hotmail web downloads, etc). Single-file tool.

## Run

```
pip install dkimpy dnspython
python verify_dkim_signatures.py [SPEC ...] \
    [--output report.txt] [--key-database keys.json] [--json results.json|-] \
    [--verbose] [--recurse] [--include-fixed] [--attempt-fix]
```

Test corpora live in gitignored `Examples-*/` directories, so a fresh clone has none of
them — they exist only on the machine that downloaded them. Current set: `Examples-02/`
(5 samples, none yet recoverable, no ground-truth counterpart), `Examples-03/` and
`Examples-02-test/` (paired ground truth; all three reconstruct byte-exactly and are the
regression samples). `Examples-04-DnB/` holds a JavaMail-signed case email (unrecovered) and
the 2026-11-30 SMTP probe pairs; the probe `*-outlook.eml` files that recover are regression
samples too. `.gitignore:231-233` covers these; `ex/` is ignored too but unused.

## Architecture

Single class `DKIMVerifier`:

- **DKIM** — via `OurDKIM(dkim.DKIM)` subclass adding `ignore_exp=True` (don't fail on expired `x=`).
  - **Per-signature index**: a message can carry several `DKIM-Signature` headers (one per signing domain). `our_dkim_verify`/`verify_dkim_with_library` take `idx`; the caller loop must pass each signature's index. Verifying `idx=0` only silently ignores the rest — regression to avoid.
  - **Failure classification** (`_diagnose_dkim_failure`): on any failure, report *why*, not just `False`. Two orthogonal facts drive it: `body_hash_match` (does the body still hash to signed `bh=`? → content intact) and `key_status` (`present`/`revoked`/`absent`, read from the just-populated key DB, no extra DNS). Classes: `KEY_REVOKED` (empty `p=` in DNS = RFC 6376 revocation), `KEY_ABSENT` (no record), `SIGNATURE_INVALID_BODY_INTACT` (body matches but sig fails the current key → almost always the signer rotated keys after signing, or a signed header was altered in transit), `BODY_ALTERED` (body-hash mismatch = real content change). Only `BODY_ALTERED`/error count as extraction-suspicious for the "high failure rate" hint.
  - **Key rotation is the normal cause of old-mail DKIM failure.** Signers rotate/revoke DKIM keys (commonly ~every 6 months); once the signing key leaves DNS, historic mail is permanently unverifiable even though the body is byte-intact. This is expected, not tampering — and it's exactly what ARC is for (the receiving provider froze the original `dkim=pass` verdict into the seal at delivery time, so ARC still passes when live DKIM no longer can).
- **ARC** — via `dkim.arc_verify` directly. Effective status rolled up from raw `cv`:
  - `PASS` — full chain validates
  - `PARTIAL` — all seals valid but body-hash AMS failed → body mutated *after* ARC signing (Microsoft download path)
  - `FAIL` — chain itself broken (a seal failed). Hotmail downloads land here because Microsoft mutates its own ARC headers post-sign on hotmail (outlook.com seals stay valid → PARTIAL there).
  - `NONE` — no ARC headers
- **Key cache** — `key-database.json`, shared DKIM+ARC. Each entry has `roles: ["dkim"|"arc"|both]`. Persistent.
- **File selection** — positional args are specs (file, glob, or directory meaning `DIR/*.eml`), expanded by `expand_specs` and verified by `scan_paths`, which is the single place that counts files and drives the per-file loop. `scan_directory` wraps it for a single directory but currently has no callers — `main` goes through `expand_specs`/`scan_paths`, so treat `scan_directory` as a leftover entry point, not part of the live path. `--single-file` paths are folded into `specs` in `main` (resolved against the invoking directory, not against any scanned directory). The `total_files`/`valid_dkim`/`invalid_dkim` counters are incremented in `verify_email_file` and must not be set twice. `--attempt-fix` sidecars are excluded from glob/directory expansion (not from explicitly named files), or a second run counts the tool's own output as new mail. `--replace` deliberately has no short form: `-r` used to mean it, so reusing the letter for `--recurse` would silently change what an old command line does.
- **JSON output** (`--json PATH`, `-` for stdout) — `json_report()` returns `{schema_version, generated, options, stats, results}`, where `results` is the list of per-file dicts `verify_email_file` already builds. It is the *only* structured record of verdicts: the key database is a key cache keyed by domain:selector and stores no verdict (its `status` describes the DNS lookup). Two invariants: (1) a new per-file fact goes in the result dict, not only into report prose, or it exists for humans but not for callers; (2) nothing human-readable may `print()` to stdout from inside the class — it goes to `self.console`, which `main` points at stderr when JSON owns stdout. `JSON_SCHEMA_VERSION` bumps only on a breaking shape change.
- **Console encoding** — `main` reconfigures stdout/stderr to UTF-8 with `errors='replace'`. The report's `✓` recommendation line is unencodable in a legacy console code page, and the resulting encode error aborted an otherwise-finished run from inside the top-level `try` (taking the key-database save and the JSON write with it). Don't remove it.
- **`clean_gmail_export()`** — strips Gmail mbox export headers preceding the real `Delivered-To:`. **CRITICAL: only searches within the message header section (before the first blank line)**. A previous bug searched the whole body and mangled emails whose `message/rfc822` attachments contained `Delivered-To:` in their body. Don't regress this.

## Microsoft fix (`--attempt-fix`, opt-in)

Reverses Exchange Online's body mutations on DKIM-failing emails. Writes `<name>.fixed.eml` alongside original **only when reconstructed body hashes byte-exactly to signed `bh=`** (SHA-256 oracle, no false positives). Never overwrites originals.

Two phases, both under the one flag:

- **Phase 1** — raw-byte strip of `<meta http-equiv="Content-Type" content="text/html; charset=utf-8">` (handles non-QP HTML bodies).
- **Phase 2** — for HTML parts of **any** transfer encoding: decode (identity for `7bit`/`8bit`) → apply the transform product below → re-encode in the signer's QP dialect (identity again for `7bit`/`8bit`). `_find_html_part_ranges` returns each part's transfer encoding alongside its byte range; `base64` HTML parts are out of scope.

Phase 2 searches the **product** of an HTML-transform ladder × a body-transform ladder ×
the QP encoders, first `bh=` match wins. It is a product, not a hand-picked diagonal,
because Exchange's mutations are independent of each other — the paired-send ground truth
needed safelinks-slash-trim together with outer-boundary-collapse, a pairing no cumulative
variant list happened to contain. `bh=` decides, so a wider net cannot produce a false fix.

HTML transforms — three independent axes, multiplied together:

- the `<meta>` strip: `meta-strip` / `meta-kept`. An axis, not a precondition: senders emit
  that tag themselves (it is stock boilerplate in templated mail), so stripping it
  unconditionally corrupted every candidate for those messages. Which party wrote it is not
  decidable from one copy, so both are tried and `bh=` settles it.
- the structure fix: `as-is` / `html-head-CRLF-restore`.
- the void-tag axis: `as-is` / ` />` / `/>` on every void tag (Exchange rewrites both
  self-closing forms to `>`), plus, when the HTML has a quoted-message divider (a dashed
  label like `--- Original Message ---`, or `<blockquote>`), a separate choice on each side
  of it, because a reply joins two generators' HTML.
- the content axes below, which are INDEPENDENT (multiplied), not a ladder. The old
  cumulative ladder made every link reversal also reverse entities, so a sender-written
  `&nbsp;` could never survive once Safe Links had fired.

The `<meta>` strip has three options: `meta-strip-with-CRLF` (when the document has a
`<head>`, Exchange injects `<head>\r\n<meta…>`, the CRLF arriving with the tag),
`meta-strip`, `meta-kept`.

Content axes:
- entities: `entities-kept` / `entity-reverse` — applies `MSOFT_ENTITY_REVERSALS`
  (currently `&nbsp;` → U+00A0), encoding the raw character in the **part's charset**
  (`\xa0` in ISO-8859-1, `\xc2\xa0` in UTF-8). **Extension point**: add `(entity, raw)` tuples.
- links: `links-as-is` / `safelinks-unwrap` / `safelinks-unwrap+slash-trim`.
- apostrophes: `apos-as-is` / `apostrophe-encode` (`'` → `&#39;`).

Body transforms (independent of the above):
1. `no body fixes`
2. `outer-boundary-collapse + trailing-space-restore`
3. `outer-boundary-CRLF-collapse` — collapses `\r\n\r\n--<outer-boundary>` to `\r\n--<outer-boundary>` (Microsoft inserts an empty line before each outer multipart boundary line)
4. `mixed-boundary-collapse + trailing-space-restore` — context-aware, for nested `message/rfc822`
5. `all body fixes` — adds BCC-reverse and MIME-Version-relocation

QP parts are decoded **once** and the re-encode is hoisted out of the body-transform loop;
with ~50 combinations and multi-megabyte forwarded messages the repeated decode dominated.

Phase 2 tries every variant under **each candidate QP encoder** (`quopri`, then
`_ruby_mail_qp_encode`, then `_exchange_qp_encode`). Re-encoding must reproduce the
*signer's* dialect, not a generic one — a correct content reversal still misses `bh=`
if re-encoded wrong. Three dialects are known:

- **`quopri` (Gmail, and Exchange itself)** — 76-byte lines, trailing whitespace escaped `=20`.
- **`_ruby_mail_qp_encode` (Ruby mail gem, i.e. most Rails-based transactional senders)** —
  `[str].pack("M")` semantics: soft break after 73 payload chars (74-byte line),
  trailing whitespace before a hard newline protected by a soft break (`"a  \n"` →
  `"a  =\n\n"`), and a trailing `=\n` when the content doesn't end in a newline.
  Verified byte-exact against a Ruby-signed part Exchange left untouched.
- **`_exchange_qp_encode` (Exchange's own composer, i.e. mail Outlook originated)** —
  `\r\n` stays a hard line break, but a bare `\n` is content: written `=0A` and then
  followed by a soft break (`=0A=\r\n`), which preserves the source's visual line
  structure. `quopri` reads a bare LF as a line break and so never emits `=0A`, silently
  rewriting the body and losing the `bh=` match. Verified byte-exact against the
  Gmail-delivered copy of an Outlook-composed message.
- **`_javamail_qp_encode` (javax.mail QPEncoderStream; Java senders, boundaries look like
  `----=_Part_<n>_<n>.<n>`)** — every TAB escaped `=09` even mid-line, a space escaped only
  before a line break, soft break taken before the character that would pass 75 payload
  bytes. Verified byte-exact against an untouched JavaMail text/plain part.
  **Extension point**: add further dialects to the `encoders` list.

**Extended search (`_attempt_phase2_extended`)** runs only when the Phase 2 product fails,
so it cannot change any result Phase 2 produces. It guesses originals Exchange's normalizer
erased (see the discovery-probe bullet below): non-breaking-space spelling (`&nbsp;` / raw /
`&#160;` / `&#xA0;`) and `&` spelling (`&amp;` / raw / `&#38;`) per region, void-tag style per
region, the sender's own `<meta>` (16 spellings and placements), `©`, `’`, bare boolean
attributes, tag case, quote style. Each is ONE choice per message or region (a generator is
consistent); combinations are tried in order of how many choices differ from the delivered
copy, capped by `EXTENDED_MAX_DEVIATIONS` (4: a miss takes seconds; 6 took 10–20 minutes on a
20 KB reply). Line-local encoders are cached per line. **Unvalidated**: no recovery probe has
yet shown it recovering a message; it ran without a match on the one real email it was built for.

Part-header matching in `_find_html_part_ranges` must tolerate **folded headers**
(RFC 5322 continuation lines). The Ruby mail gem puts every Content-Type parameter on
its own continuation line (`Content-Type: text/html;\r\n charset=UTF-8`), so an
unfolded-only regex matched nothing and Phase 2 silently never ran for those senders.
Don't regress this.

MIME-boundary detection in `_find_html_part_ranges` collects boundaries from ALL `Content-Type: multipart/*; boundary=` declarations anywhere in the body (not just the body's opening line). This handles nested multipart correctly, including HTML parts inside attached `message/rfc822` files. Don't replace with a regex heuristic; QP content contains byte sequences like `---------- Forwarded message --=` that a heuristic mis-matches.

The body-mutation pipeline recurses naturally into attached `.eml` HTML parts via the boundary scanner — proven on the 5.6MB forwarded-with-3-attached-`.eml`s case where 3 of 4 inner HTML parts decode to byte-exact Gmail truth using the existing variants.

## Empirically established (use these instead of re-investigating)

- **ARC is NOT a test for "did this transit Exchange".** A provider seals an ARC chain
  when it *relays* a message onward; mail delivered straight into an
  outlook.com/hotmail.com mailbox has no ARC headers at all. `--attempt-fix` gates on
  Exchange trace headers (`X-MS-Exchange-Organization-*`, `X-MS-Exchange-CrossTenant-*`,
  `X-Microsoft-Antispam`, `*.prod.outlook.com`, `*.protection.outlook.com`), with ARC
  kept only as a secondary signal.
- **Exchange leaves untouched text parts byte-identical** and re-encodes only the parts
  it modifies. Diagnostic consequence: in a message whose HTML part Exchange rewrote,
  the sibling `text/plain` part is still the signer's original bytes — a free ground-truth
  sample for identifying the signer's QP dialect.
- **Exchange's QP re-encoder is byte-identical to Python's `quopri`** (76-byte wrap,
  `=20` for trailing whitespace) — confirmed by a full-part roundtrip. So a part that
  round-trips through `quopri` unchanged is a part Exchange re-encoded.
- **Outlook-ORIGIN paired send (2026-09-26) — the highest-yield experiment so far.**
  Composing in outlook.com and sending to both a Gmail and an Outlook mailbox makes the
  Gmail-delivered copy the ground truth for what Exchange put on the wire, and holds
  sender-side serialization constant, so the diff isolates inbound/storage/export mutations
  alone. The two copies differed by **2 bytes**, and it exposed two things no Gmail-origin
  sample could:
  1. **Exchange deletes the line break between `<html>` and `<head>`** — `<html>\r\n<head>`
     becomes `<html><head>`. Under `simple` body canonicalization that alone is the whole
     difference between verifying and not. Reversed by the `html-head-CRLF-restore`
     structure transform.
  2. **A third QP dialect, `_exchange_qp_encode`**, used when Exchange COMPOSED the message
     rather than relaying it: `\r\n` stays a hard break, but a bare `\n` is content and is
     written `=0A` *followed by a soft break* (`=0A=\r\n`), preserving the source's visual
     line structure. quopri treats a bare LF as a line break and never emits `=0A`, so it
     silently rewrites the body and loses the bh= match. Both verified byte-exact.
  Also confirms two earlier speculative fixes were right: this message's `<meta>` is
  `charset=iso-8859-1` (the utf-8 literal would never have matched) and it is present in
  the *signed* body, so stripping it is wrong — `meta-kept` is the winning axis here.
  **Prefer Outlook-origin paired sends** when hunting new mutations.
- **Second paired send (2026-09-26) — Gmail-origin, 74KB, no attachments.** Reversing only
  `<meta>` injection + `\xc2\xa0`→`&nbsp;` + `&#39;`→`'` reproduces the Gmail-delivered body
  byte-for-byte (73946 of 73946). Two sub-results worth trusting at this scale:
  the three reversals reproduce the decoded HTML exactly (47947 B, zero residual diffs), and
  `quopri` reproduces Gmail's QP encoding exactly on a **51857-byte** part — the encoder
  claim below was previously checked only on ~9KB.
  **Safe Links did not fire on this message at all**, despite live links in the body. Safe
  Links is per-mailbox policy, so its absence says nothing about whether a message transited
  Exchange — don't use it as a detector.
- **Exchange writes the injected `<meta>` with the PART's charset**, not always utf-8; an
  iso-8859-1 part carries an iso-8859-1 meta. Match it by pattern (`_MSOFT_META_RE`), never
  by the utf-8 literal, or the strip silently no-ops on every other charset.
- **Senders emit that same `<meta>` themselves** — it is stock boilerplate in templated HTML
  mail, so "a meta is present" does not mean Exchange put it there, and it is not decidable
  from one copy. Strip-vs-keep is an axis of the variant product, resolved by `bh=`.
- **Safe Links rewrites `<a href>` in the HTML part but leaves `text/plain` URLs alone**
  (at least in the default consumer outlook.com configuration).
- **Exchange's COMPLETE body mutation set, proven by paired send.** One message CC'd from
  one sender to a Gmail mailbox and an outlook.com mailbox, `multipart/mixed` wrapping a
  `multipart/alternative` plus three base64 PDF attachments. Reversing exactly these six
  things reproduces the Gmail-delivered bytes **byte-for-byte** (7883 of 7883), so for that
  message shape the list is exhaustive, not merely sufficient:
  1. `<meta http-equiv=...>` injected at the start of the HTML part
  2. Safe Links rewrap of every external `<a href>`, with `originalsrc=` preserved
  3. a trailing `/` appended to bare-host URLs inside `originalsrc` (`http://example.com`
     → `http://example.com/`) — the previously-open slash-trim item, now confirmed
  4. `\xc2\xa0` → `&nbsp;`
  5. `&#39;` → `'`
  6. one blank line inserted before **every** occurrence of the outer multipart boundary
  7. one trailing space stripped from a folded `Content-Disposition: attachment; `
- **What Exchange does NOT touch** (same paired send — reject hypotheses built on these):
  base64 is passed through byte-identical, including 76-char wrapping and every padding
  length; `text/plain` parts are untouched; attachment part headers keep their `name=` /
  `filename=` parameters, their quoting, their folding, and their `Content-ID` and
  `X-Attachment-Id`. An earlier note here claiming Exchange re-serializes attachment
  headers and rewraps base64 was inference from an unpaired sample and is **wrong**.
- **`collapse_mixed_boundary_crlfs` is not sufficient on its own.** Its context test only
  collapses a boundary preceded by base64 when that base64 ends `==` — true only when the
  attachment length is ≡ 1 (mod 3). The paired send carried three attachments sized to end
  with each possible padding and it recovered only one. The unconditional
  `collapse_outer_boundary_crlfs` is what actually works; both stay in the matrix.
- **Under `relaxed` body canonicalization, restored trailing whitespace is invisible to
  `bh=`.** Several byte-different reconstructions hash identically, so variant ORDER decides
  whether the tool writes the signer's true bytes. Whitespace-restoring variants are
  therefore ordered ahead of their bare counterparts; verified to flip the paired-send
  output from 7882 bytes (verifying but not original) to 7883 (byte-exact).

- **SMTP paired sends (2026-11-30): the method, and what it showed.** A local script sends
  exact bytes through Gmail SMTP (app password), To = the sender itself, BCC a Gmail and an
  outlook.com mailbox, so both receive one signed message. The Gmail copy is the answer key,
  used only to grade; the fix must work from the Outlook copy alone. Webmail composers and
  the Gmail API rewrite HTML before sending (the API stripped `<head>`, `<style>`, `<img>`,
  `/>` and wrapped links), so only SMTP tests real-world shapes. Probes live in gitignored
  `Examples-04-DnB/2026113*-smtp-probe*` folders. Lessons:
  1. A probe built from Outlook's own output passes trivially: Outlook has nothing left to
     change. Use **recovery** probes (realistic, one consistent style) to test the tool and
     **discovery** probes (deliberately varied non-rendered markup) to map the normalizer.
  2. A probe that mixes styles in one region is unrecoverable by any search; don't start
     with one.
- **Exchange's HTML normalizer is many-to-one (discovery probe, 2026-11-30).** Kept: DOCTYPE,
  comments, `<style>` content and newlines, blank lines, indentation tabs, trailing spaces,
  lines over 998 bytes, unclosed `<p>`/`<li>` (no closing tags added), `tel:`/`mailto:`
  links, `&quot;` `&gt;` `&lt;`, attribute order, the text/plain part. Rewritten, original
  form lost:
  - head: line breaks between `<!DOCTYPE>`, `<html>`, `<head>` removed; a sender-written
    `<meta>` and the whitespace around it replaced by Exchange's own `\r\n<meta…>`
  - tags: tag and attribute names lowercased; every value double-quoted; `nowrap` →
    `nowrap=""`; extra spaces and line breaks inside a tag collapsed; `/>` → `>`
  - entities: `&#160;` / `&#xA0;` / raw U+00A0 → `&nbsp;`; `&#38;` / raw `&` → `&amp;`;
    `&copy;` / `&#169;` → raw `\xa9`; `&rsquo;` → `&#8217;`; `&#39;` → `'`
  - Safe Links lowercases scheme and host in `originalsrc` (`HTTP://WWW.X` → `http://www.x`)
- **Unresolved: a reply from a JavaMail/CRM sender (2026-11-30).** Reply-editor region above a
  quoted template, `relaxed/simple`, `7bit` text part, no `<body>`. The body does not verify
  after Phase 2 and the extended search (a header-only signature check was not run on it; the
  user holds the email, which was shared only as a scrubbed shape). Recovery probes
  of the same shape all recover, so the original uses a form the normalizer erased that no
  current axis guesses. Reported as "cannot verify".
- **outlook.com and hotmail.com apply identical body mutations** — proven by byte-equality on paired ground-truth send. Reject "hotmail is different" hypotheses for body content.
- **Hotmail does break Microsoft's own ARC-Seal** in the download path (outlook.com doesn't). Header-level only. Can't be fixed from our side; this is what drives hotmail → `FAIL` vs outlook → `PARTIAL` for the same content.
- **Microsoft's known body mutations** (forward direction — what Microsoft does to bytes during their parse/re-serialize cycle):
  - `<meta>` injection in HTML parts — reversed (Phase 1/2)
  - `\xc2\xa0` → `&nbsp;` conversion — reversed (Phase 2 entity-reverse)
  - `&#39;` → `'` apostrophe entity DEcoding — reversed (Phase 2 apostrophe-encode)
  - SafeLinks URL rewrapping with original preserved in `originalsrc=` — reversed (Phase 2 safelinks-unwrap)
  - Empty line inserted before each outer multipart boundary — reversed; the unconditional `collapse_outer_boundary_crlfs` is the one that works, with the context-aware mixed-boundary collapse kept beside it in the matrix
  - Inside attached `message/rfc822` headers: `Bcc: x` → `BCC: <x>` rewrite, `MIME-Version: 1.0` relocated to just above `Bcc:`/`Content-Type:`, trailing space appended to `Content-Type: message/rfc822;` and `Content-Disposition: attachment;` lines — NOT reversed; needs a header reverser at both outer and per-attached-message levels
  - SafeLinks adds `/` to bare-host URLs (`http://example.com` → `http://example.com/` in `originalsrc=`) — reversed by the `safelinks-slash-trim` HTML transform; confirmed by paired send
- **Architectural theory** (not proven but consistent with all observations): Exchange Online stores messages internally as MAPI objects and serializes back to RFC822 on egress. Mutations look like canonical-form re-serialization, not security cleansing. `message/rfc822` attachments are parsed recursively and re-serialized in the same canonical form, which is why their internal headers are mutated. Binary attachments (PDF, docx, MP4, JPEG) appear to pass through largely untouched — the MP4 in the test corpus shows only a 1-byte trailing-CRLF difference. This is inference, not proof; falsify by paired-send with PDF/docx attachments if it matters.

## To gather data for new mutation reversals

Need paired ground truth, and **Outlook-origin is the stronger instrument.** Compose in
outlook.com and send one message to both a Gmail mailbox and an Outlook mailbox. The Gmail
copy is then ground truth for what Exchange put on the wire, sender-side serialization is
held constant, and the diff isolates the inbound/storage/export mutations alone. That is
the experiment that found the `<html><head>` join and `_exchange_qp_encode`, in a diff of
two bytes.

A Gmail-origin send to a gmail/outlook/hotmail trio also works and exercises three
receivers at once, but its diff mixes Exchange's inbound processing with the difference
between Gmail's serializer and Exchange's.

Either way: download each `.eml`, byte-diff the Microsoft copies against the ground-truth
copy, and decode the QP parts before diffing — raw QP diffs are dominated by re-wrapping
noise that hides the actual content mutations.

Note that composer-based probes cannot test document structure: both webmail composers
re-serialize pasted HTML, stripping `<!DOCTYPE>`, `<html>`, `<head>` and `<style>`. The
`Examples-02` corpus has that shape and remains unsolved partly for this reason; putting a
real HTML document on the wire needs an SMTP send, not a composer.

## Examples-02: hypotheses already swept — re-validate, do not trust

**Read this as a map of where someone already looked, not as a list of settled facts.**
Every "no match" below is conditional on the rest of that reconstruction being right. If
any one shared assumption was wrong — the part boundaries `_find_html_part_ranges`
returned, the canonicalization picked from `c=`, the QP decode, the `bh=` read from the
header — then the whole sweep proves nothing and every hypothesis in it is still open. A
different approach may also simply succeed where this one did not. **Treat a promising
idea as worth retrying even if it appears here**, and prefer re-deriving a negative
cheaply over inheriting it. What follows is meant to stop a blind repeat of the same
~4,400 combinations, not to rule the ideas out.

The corpus: `Examples-02/` holds 5 files (two byte-identical copies of one message under
different names, so 4 distinct). Senders are external — a JavaMail/SES pair from
`iresearch.dnb.com`, one Salesforce-MTA message from `dnb.com`, and one from
`photos@onedrive.com` that Exchange itself composed. None has a ground-truth counterpart,
which is the real blocker: without a second copy of the *same* message there is nothing to
diff, only hypotheses to test against `bh=`.

Swept, no match:

- **`<meta>` form.** ~44 spellings (charset `utf-8`/`UTF-8`/`utf8`/`UTF8`, `http-equiv`
  case, `>` / ` />` / `/>` close forms, attribute order swapped, short `<meta charset=>`),
  each crossed with the separator that follows (none / `\r\n` / `\n`) and with deleting the
  tag outright. Covers both "Exchange injected it" and "Exchange rewrote the sender's".
- **Trailing whitespace.** One space or tab appended to every line individually, to every
  pair of lines, and to pattern-selected sets (lines ending `<br>`, ending `>`, ending `.`,
  beginning `<b>`) — on both the raw and meta-stripped bodies. ~2,900 combinations. The
  three D&B samples sign `c=relaxed/simple`, so body whitespace is load-bearing there,
  which is why the volume was worth it. The `onedrive.com` sample signs `relaxed/relaxed`,
  where trailing whitespace is canonicalized away — so this axis was never informative for
  that one, and a whitespace hypothesis there is not eliminated, just untested.
- **Document wrapper.** Stripping `<html>` / `<head>` / `<meta>` / `<body>` /
  `<pre style="font-family: Calibri; ...">` prefixes with their matching suffixes, on the
  theory that Exchange wrapped a bare fragment. The `<pre>` with Calibri 12pt looks
  machine-generated and remains the most suspicious single element in these bodies.
- **Transfer encoding.** That the part was originally `quoted-printable` and Exchange
  decoded it to `7bit`: re-encoding the content with each available dialect and rewriting
  the CTE header to `quoted-printable` / `8bit` / absent.
- **Entities.** `&amp;` → `&` throughout; `&nbsp;` ↔ `\xc2\xa0`; apostrophe ↔ `&#39;`.
- **Part-header spelling.** `charset=utf-8` quoted / unquoted / upper / lower in the part
  header, independently of the `<meta>`.
- **Doubled `<style>`.** One of the `iresearch` bodies carries `<style>\r\n<style>` and a
  matching doubled close. De-duplicating either tag, both, or dropping the block entirely
  found nothing, so that duplication is most likely the sender's own template bug and
  present before signing — but it has not been confirmed against a second copy.
- **`<html><head>` join** (the mutation the Outlook-origin send later proved real) crossed
  with all of the above. It is genuinely present in these bodies; restoring it is necessary
  but on its own insufficient here.

One gap worth closing first: those manual sweeps predate `_exchange_qp_encode`, so none of
the *extra* hypotheses above was ever crossed with that third dialect. The stock
`--attempt-fix` ladder has been run with all three encoders (0 of 5), but the hand-built
sweeps have not. The `onedrive.com` sample is Exchange-composed, which is exactly the case
that dialect exists for — its HTML part is `7bit`, so no re-encode happens today, but that
assumption deserves a second look rather than inheritance.

Not swept, and the obvious next move: `Examples-02` needs a paired send shaped like it — an
Outlook-origin message whose HTML carries a `<head>`, a `<style>` block and a `<pre>`.
A webmail composer cannot produce that shape (see the section above), so it needs an SMTP
send.
