#!/usr/bin/env python3
"""
Verify DKIM signatures in extracted email files.

Usage: python verify_dkim_signatures.py <directory> [--verbose] [--output report.txt]
       [--json results.json|-]

Requirements:
    pip install dkimpy dnspython
"""

import sys
import os
import email
import argparse
import time
import dns.resolver
from pathlib import Path
import re
import hashlib
import base64
import binascii
import quopri
import json
from datetime import datetime, timezone

DKIM_INSTALL_HINT = ("this tool needs the dkimpy and dnspython packages; "
                     "install them with: pip install dkimpy dnspython")

try:
    import dkim
    import dkim.dnsplug
    from dkim.canonicalization import Relaxed, Simple
    import dns.resolver
except ImportError as exc:  # pragma: no cover - depends on the environment
    sys.stderr.write(f"error: {DKIM_INSTALL_HINT} ({exc})\n")
    raise SystemExit(2)

class OurDKIM(dkim.DKIM):
    def __init__(self, message=None, logger=None, signature_algorithm=b'rsa-sha256', minkey=1024, linesep=b'\r\n', debug_content=False, timeout=5, tlsrpt=False, ignore_exp=False):
        self.ignore_exp = ignore_exp
        super().__init__(message, logger, signature_algorithm, minkey, linesep, debug_content, timeout, tlsrpt)

    def validate_signature_fields(self, sig, mandatory_fields=[b'v', b'a', b'b', b'bh', b'd', b'h', b's'], arc=False):
        """Validate DKIM or ARC Signature fields.
        Basic checks for presence and correct formatting of mandatory fields.
        Raises a ValidationError if checks fail, otherwise returns None.
        @param sig: A dict mapping field keys to values.
        @param mandatory_fields: A list of non-optional fields
        @param arc: flag to differentiate between dkim & arc
        """
        if arc:
            hashes = dkim.ARC_HASH_ALGORITHMS
        else:
            hashes = dkim.HASH_ALGORITHMS
        for field in mandatory_fields:
            if field not in sig:
                raise dkim.ValidationError("missing %s=" % field)

        if b'a' in sig and not sig[b'a'] in hashes:
            raise dkim.ValidationError("unknown signature algorithm: %s" % sig[b'a'])

        if b'b' in sig:
            if re.match(br"[\s0-9A-Za-z+/]+[\s=]*$", sig[b'b']) is None:
                raise dkim.ValidationError("b= value is not valid base64 (%s)" % sig[b'b'])
            if len(re.sub(br"\s+", b"", sig[b'b'])) % 4 != 0:
                raise dkim.ValidationError("b= value is not valid base64 (%s)" % sig[b'b'])

        if b'bh' in sig:
            if re.match(br"[\s0-9A-Za-z+/]+[\s=]*$", sig[b'bh']) is None:
                raise dkim.ValidationError("bh= value is not valid base64 (%s)" % sig[b'bh'])
            if len(re.sub(br"\s+", b"", sig[b'bh'])) % 4 != 0:
                raise dkim.ValidationError("bh= value is not valid base64 (%s)" % sig[b'bh'])

        if b'cv' in sig and sig[b'cv'] not in (dkim.CV_Pass, dkim.CV_Fail, dkim.CV_None):
            raise dkim.ValidationError("cv= value is not valid (%s)" % sig[b'cv'])

        # Limit domain validation to ASCII domains because too hard
        try:
            str(sig[b'd'], 'ascii')
            # No specials, which is close enough
            if re.findall(rb"[\(\)<>\[\]:;@\\,]", sig[b'd']):
                raise dkim.ValidationError("d= value is not valid (%s)" % sig[b'd'])
        except UnicodeDecodeError:
            # Not an ASCII domain
            pass

        # Nasty hack to support both str and bytes... check for both the
        # character and integer values.
        if not arc and b'i' in sig and (
            not sig[b'i'].lower().endswith(sig[b'd'].lower()) or
            sig[b'i'][-len(sig[b'd'])-1] not in ('@', '.', 64, 46)):
            raise dkim.ValidationError(
                "i= domain is not a subdomain of d= (i=%s d=%s)" %
                (sig[b'i'], sig[b'd']))
        if b'l' in sig and re.match(br"\d{,76}$", sig[b'l']) is None:
            raise dkim.ValidationError(
                "l= value is not a decimal integer (%s)" % sig[b'l'])
        if b'q' in sig and sig[b'q'] != b"dns/txt":
            raise dkim.ValidationError("q= value is not dns/txt (%s)" % sig[b'q'])

        if b't' in sig:
            if re.match(br"\d+$", sig[b't']) is None:
                raise dkim.ValidationError(
                    "t= value is not a decimal integer (%s)" % sig[b't'])
            now = int(time.time())
            slop = 36000 # 10H leeway for mailers with inaccurate clocks
            t_sign = int(sig[b't'])
            if t_sign > now + slop:
                raise dkim.ValidationError("t= value is in the future (%s)" % sig[b't'])
        else:
            t_sign = None

        if b'v' in sig and sig[b'v'] != b"1":
            raise dkim.ValidationError("v= value is not 1 (%s)" % sig[b'v'])

        if not self.ignore_exp and b'x' in sig:
            if re.match(br"\d+$", sig[b'x']) is None:
                raise dkim.ValidationError(
                "x= value is not a decimal integer (%s)" % sig[b'x'])
            x_sign = int(sig[b'x'])
            now = int(time.time())
            slop = 36000 # 10H leeway for mailers with inaccurate clocks
            if x_sign < now - slop:
                raise dkim.ValidationError(
                    "x= value is past (%s)" % sig[b'x'])
            if t_sign and x_sign < t_sign:
                raise dkim.ValidationError(
                    "x= value is less than t= value (x=%s t=%s)" %
                    (sig[b'x'], sig[b't']))

    def verify_headerprep(self, idx=0):
        """Non-DNS verify parts to minimize asyncio code duplication."""

        sigheaders = [(x,y) for x,y in self.headers if x.lower() == b"dkim-signature"]
        if len(sigheaders) <= idx:
            return False

        # By default, we validate the first DKIM-Signature line found.
        try:
            sig = dkim.parse_tag_value(sigheaders[idx][1])
            self.signature_fields = sig
        except dkim.InvalidTagValueList as e:
            raise dkim.MessageFormatError(e)

        self.logger.debug("sig: %r" % sig)

        self.validate_signature_fields(sig)
        self.domain = sig[b'd']
        self.selector = sig[b's']

        include_headers = [x.lower() for x in re.split(br"\s*:\s*", sig[b'h'])]
        self.include_headers = tuple(include_headers)
        return sig, include_headers, sigheaders

    #: Verify a DKIM signature.
    #: @type idx: int
    #: @param idx: which signature to verify.  The first (topmost) signature is 0.
    #: @type dnsfunc: callable
    #: @param dnsfunc: an option function to lookup TXT resource records
    #: for a DNS domain.  The default uses dnspython or pydns.
    #: @return: True if signature verifies or False otherwise
    #: @raise DKIMException: when the message, signature, or key are badly formed
    def verify(self,idx=0,dnsfunc=dkim.dnsplug.get_txt):
        prep = self.verify_headerprep(idx)
        if prep:
            sig, include_headers, sigheaders = prep
            return self.verify_sig(sig, include_headers, sigheaders[idx], dnsfunc)
        return False # No signature


def our_dkim_verify(message, logger=None, dnsfunc=dkim.dnsplug.get_txt, minkey=1024,
        timeout=5, tlsrpt=False, ignore_exp=False, idx=0):
    """Verify a DKIM signature on an RFC822 formatted message.
    @param message: an RFC822 formatted message (with either \\n or \\r\\n line endings)
    @param logger: a logger to which debug info will be written (default None)
    @param timeout: number of seconds for DNS lookup timeout (default = 5)
    @param tlsrpt: message is an RFC 8460 TLS report (default False)
     False: Not a tlsrpt, True: Is a tlsrpt, 'strict': tlsrpt, invalid if
     service type is missing. For signing, if True, length is never used.
    @param idx: which DKIM-Signature to verify; 0 is the topmost. A message may
     carry several (e.g. one per signing domain), and each must be verified on
     its own index — verifying idx=0 repeatedly silently ignores the rest.
    @return: True if signature verifies or False otherwise
    """
    # type: (bytes, any, function, int) -> bool
    d = OurDKIM(message,logger=logger,minkey=minkey,timeout=timeout,tlsrpt=tlsrpt,ignore_exp=ignore_exp)
    try:
        return d.verify(idx=idx,dnsfunc=dnsfunc)
    except dkim.DKIMException as x:
        if logger is not None:
            logger.error("%s" % x)
        return False


DEFAULT_SPEC = '*.eml'

# Sidecars written by --attempt-fix. A later sweep of *.eml would otherwise
# verify this tool's own output alongside the originals and count it as another
# email, so globs and directories skip them; naming one explicitly still works.
FIXED_SUFFIX = '.fixed.eml'


def expand_specs(specs, recurse=False, include_fixed=False):
    """Expand command-line specs into a sorted, de-duplicated list of files.

    A spec is an existing file, an existing directory (every *.eml directly
    inside it), or a glob pattern such as "mail*.eml". With recurse, each
    pattern is matched in the spec's directory and every directory below it.

    Returns:
        tuple: (list[Path] paths, list[str] warnings about specs that matched
                nothing)
    """
    paths = []
    seen = set()
    warnings = []

    def add(path, literal):
        if not path.is_file():
            return
        if not literal and not include_fixed and path.name.lower().endswith(FIXED_SUFFIX):
            return
        key = os.path.normcase(str(path.resolve()))
        if key in seen:
            return
        seen.add(key)
        paths.append(path)

    for spec in specs:
        matched_before = len(paths)
        spec_path = Path(spec)

        if spec_path.is_file():
            add(spec_path, literal=True)
        else:
            if spec_path.is_dir():
                base, pattern = spec_path, DEFAULT_SPEC
            else:
                base = spec_path.parent if str(spec_path.parent) else Path('.')
                pattern = spec_path.name or DEFAULT_SPEC
            if base.is_dir():
                finder = base.rglob if recurse else base.glob
                for match in sorted(finder(pattern)):
                    add(match, literal=False)

        if len(paths) == matched_before:
            warnings.append(f"No files matched '{spec}'"
                            + (' (recursive)' if recurse else ''))

    return paths, warnings


# Bumped only on a breaking change to the --json payload shape, so consumers
# can refuse a structure they don't understand.
JSON_SCHEMA_VERSION = 1

# Reported by --version; keep in step with pyproject.toml.
VERSION = '1.1.0'


def _json_default(obj):
    """Last-resort encoder for values the result dicts may carry.

    The per-file results are assembled from header parsing and the dkim library,
    so a stray bytes/set can reach the serializer. Coerce rather than raise: a
    report that loses fidelity on one odd field beats one that doesn't emit.
    """
    if isinstance(obj, (bytes, bytearray)):
        return obj.decode('utf-8', errors='replace')
    if isinstance(obj, (set, frozenset)):
        return sorted(str(v) for v in obj)
    if isinstance(obj, Path):
        return str(obj)
    return str(obj)


class DKIMVerifier:
    def __init__(self, verbose=False, key_database_file='./key-database.json',
                 attempt_fix=False, replace_original=False,
                 offline_only=False, overwrite_keys=False, console=sys.stdout):
        self.verbose = verbose
        self.key_database_file = key_database_file
        self.attempt_fix = attempt_fix
        self.replace_original = replace_original
        self.offline_only = offline_only
        self.overwrite_keys = overwrite_keys
        # Everything human-readable goes here. When JSON is emitted to stdout
        # the caller points this at stderr, so stdout carries only the JSON.
        self.console = console
        # Set by scan_paths: with files from several directories, a bare
        # filename no longer identifies a result in the report.
        self._multi_dir = False

        # Key caching
        self.key_cache = {}  # Runtime cache: domain:selector -> key_data
        self.key_database = {}  # Persistent database loaded from JSON
        # True once an entry changed since the last load/save, so a run that
        # only read keys does not rewrite (and back up) the database.
        self._db_dirty = False

        # Per-file lookup outcomes, cleared at the top of verify_email_file.
        # Maps (domain, selector) -> outcome string. Used to attribute offline
        # failures (no-domain / no-key / key-matched-verify-failed).
        self._lookup_outcomes = {}

        self.stats = {
            'total_files': 0,
            'emails_with_dkim': 0,
            'valid_dkim': 0,
            'invalid_dkim': 0,
            'no_dkim': 0,
            'verification_errors': 0,
            'dns_errors': 0,
            'multiple_signatures': 0,
            'cache_hits': 0,
            'cache_misses': 0,
            'keys_loaded': 0,
            'keys_saved': 0,
            'keys_overwritten': 0,
            'offline_no_domain': 0,
            'offline_no_key': 0,
            'offline_key_matched_verify_failed': 0,
            'arc_pass': 0,
            'arc_partial': 0,
            'arc_fail': 0,
            'arc_none': 0,
            'arc_error': 0,
            'arc_seals_valid_ams_invalid': 0,
            'msoft_fix_succeeded_phase1': 0,
            'msoft_fix_succeeded_phase2': 0,
            'msoft_fix_failed': 0,
            'msoft_fix_skipped_no_msoft': 0,
            'msoft_fix_skipped_no_meta': 0,
        }
        self.results = []
        
        # DNS resolver with timeout
        self.resolver = dns.resolver.Resolver()
        self.resolver.timeout = 10
        self.resolver.lifetime = 30
        
        # Load existing key database. The file is always active (default path
        # ./key-database.json if user didn't override); load_key_database
        # handles the not-yet-exists case by leaving self.key_database empty.
        self.load_key_database()
    
    def log(self, message):
        if self.verbose:
            print(message, file=self.console)
    
    def load_key_database(self):
        """Load existing key database from JSON file."""
        self._db_dirty = False
        try:
            if Path(self.key_database_file).exists():
                with open(self.key_database_file, 'r') as f:
                    loaded = json.load(f)
                if not isinstance(loaded, dict):
                    raise ValueError(f"expected a JSON object, got {type(loaded).__name__}")
                self.key_database = loaded
                self.stats['keys_loaded'] = len(self.key_database)
                self.log(f"Loaded {len(self.key_database)} keys from {self.key_database_file}")
            else:
                self.log(f"Key database file {self.key_database_file} not found, starting fresh")
        except Exception as e:
            self.log(f"Error loading key database: {e}")
            self.key_database = {}
    
    def save_key_database(self):
        """Save key database to JSON file, atomically, and only when it changed.

        Two properties this has to hold, both learned the hard way:

        - A read-only run (every key served from cache, or a spec that matched
          nothing) must not touch the file. Rewriting identical bytes rotated
          the existing file to <path>.bak on every run, so the one backup of a
          cache that may no longer be re-fetchable was lost by merely looking
          at it.
        - A write must never be able to leave a half-written database. The
          payload goes to a temp file in the same directory and is moved into
          place with os.replace(); the previous file is rotated to <path>.bak
          first, preserving the immediately-prior state so the user can revert
          or diff if a save introduces something unexpected.
        """
        if not self._db_dirty:
            self.log("Key database unchanged, not rewriting")
            return

        db_path = Path(self.key_database_file)
        payload = json.dumps(self.key_database, indent=2, sort_keys=True)

        try:
            if db_path.exists() and db_path.read_text(encoding='utf-8') == payload:
                self._db_dirty = False
                self.log("Key database already up to date on disk")
                return
        except OSError:
            pass

        try:
            db_path.parent.mkdir(parents=True, exist_ok=True)
            tmp_path = db_path.with_suffix(db_path.suffix + '.tmp')
            with open(tmp_path, 'w', encoding='utf-8') as f:
                f.write(payload)
            if db_path.exists():
                bak_path = db_path.with_suffix(db_path.suffix + '.bak')
                db_path.replace(bak_path)
            os.replace(tmp_path, db_path)
            self._db_dirty = False
            self.log(f"Saved {len(self.key_database)} keys to {self.key_database_file}")
        except Exception as e:
            self.log(f"Error saving key database: {e}")
    
    def parse_dkim_key_data(self, key_data):
        """Parse DKIM key data into structured format."""
        if not key_data:
            return {}
            
        try:
            # Parse key=value pairs from DKIM key record
            parsed = {}
            pairs = re.findall(r'(\w+)=([^;]+)', key_data)
            for key, value in pairs:
                parsed[key.strip()] = value.strip().strip('"')
            return parsed
        except Exception as e:
            self.log(f"Error parsing DKIM key data: {e}")
            return {}
    
    def add_key_to_database(self, domain, selector, dns_query, key_data, filename, status="success", role="dkim"):
        """Add or update a key in the database.

        Key data is precious: once a non-blank ``key_data`` is stored for a
        ``(domain, selector)``, it is never overwritten or blanked except
        when ``self.overwrite_keys`` is explicitly enabled and the incoming
        ``key_data`` is non-blank. This protects against losing a known-good
        key that may no longer be retrievable.

        A blank/missing entry can always be filled by an incoming non-blank
        key (this is not an overwrite, it's filling an empty slot).

        Metadata fields (``used_by_files``, ``roles``) are always updated.

        @param role: one of "dkim" or "arc" — recorded in the entry's roles list
            so the same key can be marked as serving both contexts if observed.
        """
        cache_key = f"{domain}:{selector}"
        existing_key, existing = self._database_entry(domain, selector)
        if existing_key:
            # Keep writing to the spelling the database already uses, so a
            # hand-written bare-domain key is updated rather than shadowed by a
            # second entry for the same selector.
            cache_key = existing_key
        existing_has_real_key = bool(existing and existing.get('key_data'))
        incoming_has_key = bool(key_data)

        def _write_entry_fields(target, overwriting=False):
            target['domain'] = domain
            target['selector'] = selector
            target['dns_query'] = dns_query
            target['key_data'] = key_data
            target['parsed_key'] = self.parse_dkim_key_data(key_data) if key_data else {}
            target['retrieved'] = datetime.now(timezone.utc).isoformat()
            target['status'] = status
            if overwriting:
                self.stats['keys_overwritten'] += 1
            elif incoming_has_key:
                self.stats['keys_saved'] += 1

        if existing is None:
            # No entry yet — create one regardless of whether key_data is blank.
            # A blank entry records that we tried this (domain, selector) and
            # got nothing back; it can be filled by a later successful fetch.
            self.key_database[cache_key] = {
                "domain": domain,
                "selector": selector,
                "dns_query": dns_query,
                "key_data": key_data,
                "parsed_key": self.parse_dkim_key_data(key_data) if key_data else {},
                "retrieved": datetime.now(timezone.utc).isoformat(),
                "used_by_files": [],
                "roles": [],
                "status": status
            }
            self._db_dirty = True
            if incoming_has_key:
                self.stats['keys_saved'] += 1
        elif not existing_has_real_key and incoming_has_key:
            # Existing slot is blank/placeholder; filling it is allowed.
            _write_entry_fields(existing, overwriting=False)
            existing['used_by_files'] = existing.get('used_by_files', [])
            existing['roles'] = existing.get('roles', [])
            self._db_dirty = True
        elif existing_has_real_key and incoming_has_key and self.overwrite_keys:
            # Explicit user opt-in to replace a known-good key with a fresh
            # one. This is the only path that overwrites real key data.
            _write_entry_fields(existing, overwriting=True)
            self._db_dirty = True
        # else: existing has real key and either (a) incoming is blank or
        # (b) --overwrite-keys not set — leave key_data alone.

        # Metadata fields (always allowed)
        entry = self.key_database[cache_key]
        roles = entry.setdefault("roles", ["dkim"])
        if role and role not in roles:
            roles.append(role)
            self._db_dirty = True
        used_by = entry.setdefault("used_by_files", [])
        if filename and filename not in used_by:
            used_by.append(filename)
            self._db_dirty = True
    
    def _database_entry(self, domain, selector):
        """Return (cache_key, entry) for a (domain, selector), or (None, None).

        Cache keys are built from the DNS query name, which carries the root
        dot (``example.com.``), but a hand-written or third-party database may
        well store the bare domain. Both spellings name the same selector, so
        try the form this tool writes first and the bare one second — otherwise
        a perfectly usable key sits in the file while every signature is
        reported as having no key at all.
        """
        bare_domain = (domain or '').rstrip('.')
        for suffix in ('.', ''):
            candidate = f"{bare_domain}{suffix}:{selector}"
            entry = self.key_database.get(candidate)
            if isinstance(entry, dict):
                return candidate, entry
        return None, None

    def create_cached_dns_function(self, current_filename=None, role="dkim"):
        """Create DNS function that checks the key database first.

        Behavior depends on the verifier's mode flags:

        - Default (online): use cached key if present and non-blank;
          otherwise live DNS lookup, store result. Existing non-blank keys
          are never overwritten by failed/empty fetches.
        - ``--overwrite-keys``: ignore the cache for retrieval, do a fresh
          DNS lookup, overwrite the cached entry with the new result. Only
          path that overwrites real key data.
        - ``--offline-only``: never call DNS. Use cached key if present;
          on miss, return b'' and record the reason for later attribution
          (no candidate for domain, or no key for this selector).

        @param role: "dkim" or "arc" — tagged onto any key entry that this
            lookup touches, so the database records which contexts each key
            has actually been used in.
        """
        def cached_dns_lookup(domain_bytes, timeout=5):
            # Convert bytes to string if necessary
            if isinstance(domain_bytes, bytes):
                domain_str = domain_bytes.decode('utf-8')
            else:
                domain_str = domain_bytes

            # Extract domain and selector from DNS query like "selector._domainkey.domain.com"
            if '._domainkey.' in domain_str:
                selector = domain_str.split('._domainkey.')[0]
                domain = domain_str.split('._domainkey.')[1]
            else:
                # Fallback parsing
                parts = domain_str.split('.')
                if len(parts) >= 3:
                    selector = parts[0]
                    domain = '.'.join(parts[2:])
                else:
                    selector = 'unknown'
                    domain = domain_str

            # _lookup_outcomes is consumed by verify_email_file using the
            # DKIM-Signature d=/s= values, which omit the trailing dot that
            # the DNS query form carries. Normalize on the storage side so
            # the consumer can use the d= value directly.
            outcome_key = (domain.rstrip('.'), selector)
            cache_key, entry = self._database_entry(domain, selector)
            has_real_cached_key = bool(entry and entry.get('key_data'))

            # Path 1: usable cached key + not in overwrite mode → return cache,
            # do not touch the network. (Also applies in --offline-only.)
            if has_real_cached_key and not self.overwrite_keys:
                self.stats['cache_hits'] += 1
                self._lookup_outcomes[outcome_key] = 'hit'

                # Update used_by_files and roles for this cached entry. A
                # hand-written entry only has to carry domain/selector/key_data,
                # so default the bookkeeping fields instead of indexing them.
                used_by = entry.setdefault('used_by_files', [])
                if not isinstance(used_by, list):
                    used_by = entry['used_by_files'] = list(used_by or [])
                roles = entry.setdefault('roles', [])
                if not isinstance(roles, list):
                    roles = entry['roles'] = list(roles or [])
                if current_filename and current_filename not in used_by:
                    used_by.append(current_filename)
                    self._db_dirty = True
                if role and role not in roles:
                    roles.append(role)
                    self._db_dirty = True

                key_data = entry['key_data']
                return key_data.encode('utf-8') if isinstance(key_data, str) else key_data

            # Path 2: --offline-only — never call DNS. Categorize the miss.
            if self.offline_only:
                self.stats['cache_misses'] += 1
                miss_kind = self._classify_offline_miss(domain, selector)
                self._lookup_outcomes[outcome_key] = miss_kind
                if miss_kind == 'OFFLINE-NO-DOMAIN':
                    self.stats['offline_no_domain'] += 1
                else:
                    self.stats['offline_no_key'] += 1
                return b''

            # Path 3: online lookup. Either no usable cache OR --overwrite-keys
            # is set and we're forcing a refresh.
            self.stats['cache_misses'] += 1
            try:
                result = dkim.dnsplug.get_txt(domain_bytes, timeout=timeout)

                if result:
                    key_data = result.decode('utf-8') if isinstance(result, bytes) else result
                    self.add_key_to_database(domain, selector, domain_str, key_data, current_filename, role=role)
                    self._lookup_outcomes[outcome_key] = 'dns-fresh'
                else:
                    self.add_key_to_database(domain, selector, domain_str, "", current_filename, "no_key", role=role)
                    self._lookup_outcomes[outcome_key] = 'dns-empty'

                return result

            except Exception as e:
                self.log(f"DNS lookup failed for {domain_str}: {e}")
                self.add_key_to_database(domain, selector, domain_str, "", current_filename, "dns_error", role=role)
                self.stats['dns_errors'] += 1
                self._lookup_outcomes[outcome_key] = 'dns-error'
                return b''

        return cached_dns_lookup

    def _classify_offline_miss(self, domain, selector):
        """In offline-only mode, classify why we have no key for this lookup.

        Returns one of:
        - 'OFFLINE-NO-DOMAIN': no entry in the database has a non-blank key for
          ``domain`` at any selector — we have nothing from this sender.
        - 'OFFLINE-NO-KEY': the database has at least one entry for ``domain``
          at some other selector, but not for this ``(domain, selector)``.
          Typical when the sender has rotated selectors since the cache was
          built.
        """
        bare_domain = (domain or '').rstrip('.')
        for v in self.key_database.values():
            if not isinstance(v, dict):
                continue
            if (v.get('domain') or '').rstrip('.') == bare_domain and v.get('key_data'):
                return 'OFFLINE-NO-KEY'
        return 'OFFLINE-NO-DOMAIN'
    
    def extract_dkim_headers(self, message):
        """Extract all DKIM-Signature headers from the email."""
        dkim_headers = []
        
        # Get all DKIM-Signature headers (there can be multiple)
        for header_name, header_value in message.items():
            if header_name.lower() == 'dkim-signature':
                dkim_headers.append(header_value)
        
        return dkim_headers
    
    def parse_dkim_signature(self, dkim_header):
        """Parse a DKIM-Signature header into its components."""
        # Remove line breaks and normalize whitespace
        dkim_header = re.sub(r'\s+', ' ', dkim_header.strip())
        
        # Parse key=value pairs
        params = {}
        pairs = re.findall(r'(\w+)=([^;]+)', dkim_header)
        
        for key, value in pairs:
            params[key.strip()] = value.strip().strip('"')
        
        return params
    
    
    def verify_dkim_with_library(self, message_bytes, current_filename=None, idx=0):
        """Verify one DKIM signature (by index) using the dkimpy library.

        @param idx: which DKIM-Signature header to verify (0 = topmost). The
            caller iterates every signature on the message and passes its
            index here, so each is independently verified rather than only
            the first.

        Returns (valid, message, diagnosis) where diagnosis is the dict from
        ``_diagnose_dkim_failure`` (or a minimal dict on the success path).
        On failure the diagnosis distinguishes the *reason* — a key that is no
        longer published (revoked/rotated out) is a fundamentally different
        outcome from a body that was altered, even though both surface as
        "verification failed".
        """
        try:
            # One cached DNS function for this verification. The same function
            # is reused for both the verify and the post-failure diagnosis so
            # we never re-hit the network or double-count cache statistics.
            cached_dns_func = self.create_cached_dns_function(current_filename)

            result = our_dkim_verify(message_bytes,
                                   logger=self._get_debug_logger() if self.verbose else None,
                                   dnsfunc=cached_dns_func,
                                   ignore_exp=True,
                                   idx=idx)

            if result:
                return True, "DKIM signature verified successfully", {
                    'classification': 'VALID',
                    'body_hash_match': True,
                    'key_status': 'present',
                }

            diagnosis = self._diagnose_dkim_failure(message_bytes, idx)
            return False, diagnosis['message'], diagnosis

        except dkim.ValidationError as e:
            return False, f"DKIM validation error: {str(e)}", {
                'classification': 'VALIDATION_ERROR', 'detail': str(e),
            }
        except Exception as e:
            return False, f"DKIM library error: {str(e)}", {
                'classification': 'LIBRARY_ERROR', 'detail': str(e),
            }

    def _key_status_for(self, domain, selector):
        """Return ('present'|'revoked'|'absent', record) for a (domain, selector).

        Reads the key database, which the just-completed verification has
        already populated, so this never triggers DNS. Cache keys carry the
        DNS-form trailing dot on the domain (e.g. "example.com."), so match on
        the dot-stripped domain plus selector.

        - 'present': a usable public key (non-empty p=) is on record.
        - 'revoked': a record exists but carries no usable p= value. An empty
          p= is the RFC 6376 signal that a key has been revoked; signers also
          publish this for selectors they have rotated away from.
        - 'absent': no record, or a blank placeholder (e.g. an offline miss, or
          a lookup that returned nothing).
        """
        domain = (domain or '').rstrip('.')
        record = None
        for v in self.key_database.values():
            if v.get('selector') == selector and (v.get('domain') or '').rstrip('.') == domain:
                record = v
                break
        if not record:
            return 'absent', None
        key_data = (record.get('key_data') or '').strip()
        if not key_data:
            return 'absent', record
        if (record.get('parsed_key') or {}).get('p', '').strip():
            return 'present', record
        # key_data present but no usable p= → empty/revoked record
        return 'revoked', record

    def _diagnose_dkim_failure(self, message_bytes, idx):
        """Explain *why* a DKIM signature failed, beyond a boolean.

        Returns a dict: {classification, message, body_hash_match, key_status}.

        The two orthogonal facts that determine everything:
          - body_hash_match: does the message body still hash to the signed
            bh=? If yes, the content is byte-for-byte what was signed.
          - key_status: is the public key still verifiable from DNS?

        From these we separate the genuinely different failure modes:
          - KEY_REVOKED / KEY_ABSENT: the verification key is no longer
            available, so the signature can never be re-verified regardless of
            content. Expected for any message older than the signer's key
            rotation interval. Not evidence of tampering.
          - SIGNATURE_INVALID_BODY_INTACT: body matches the signed hash but the
            signature does not validate against the *currently published* key.
            Almost always means the signing key was rotated after signing (the
            published key is newer than the one that signed); a signed header
            altered in transit produces the same symptom.
          - BODY_ALTERED: the body no longer hashes to bh=, so the content was
            modified after signing. The signature correctly fails.
        """
        diag = {
            'classification': 'UNKNOWN',
            'message': 'DKIM signature verification failed',
            'body_hash_match': None,
            'key_status': 'unknown',
        }
        try:
            d = OurDKIM(message_bytes, ignore_exp=True)
            prep = d.verify_headerprep(idx)
            if not prep:
                diag['classification'] = 'NO_SIGNATURE'
                diag['message'] = 'no DKIM-Signature at this index'
                return diag
            sig = prep[0]
            domain = sig[b'd'].decode('ascii', 'replace')
            selector = sig[b's'].decode('ascii', 'replace')
            canon_spec = sig.get(b'c', b'simple/simple')
            body_canon = canon_spec.split(b'/')[-1].decode('ascii', 'replace')
            target_bh = sig[b'bh'].decode('ascii', 'replace')
            # d.body is the CRLF-normalized body dkimpy itself canonicalizes,
            # so this body-hash check matches dkimpy's internal computation.
            diag['body_hash_match'] = self._body_hash_matches(d.body, target_bh, body_canon)
        except Exception as e:
            diag['classification'] = 'MALFORMED_SIGNATURE'
            diag['message'] = f'could not parse signature for diagnosis: {e}'
            return diag

        key_status, _ = self._key_status_for(domain, selector)
        diag['key_status'] = key_status
        body_ok = diag['body_hash_match']

        if key_status == 'revoked':
            diag['classification'] = 'KEY_REVOKED'
            diag['message'] = (
                'signing key revoked in DNS (empty p=) — the signer rotated this '
                'selector out, so the signature can no longer be verified. '
                + ('Body content is intact (body hash matches the signed value).'
                   if body_ok else
                   'Body hash also does not match.')
            )
        elif key_status == 'absent':
            diag['classification'] = 'KEY_ABSENT'
            diag['message'] = (
                'no public key published for this selector in DNS — likely rotated '
                'out or not resolvable, so the signature cannot be verified. '
                + ('Body content is intact (body hash matches the signed value).'
                   if body_ok else
                   'Body hash also does not match.')
            )
        elif body_ok:
            diag['classification'] = 'SIGNATURE_INVALID_BODY_INTACT'
            diag['message'] = (
                'body content is intact (body hash matches the signed value) but the '
                'signature does not validate against the currently published key — '
                'the signing key was most likely rotated after this message was '
                'signed, or a signed header was altered in transit.'
            )
        else:
            diag['classification'] = 'BODY_ALTERED'
            diag['message'] = (
                'message body was modified after signing (body hash does not match the '
                'signed value) — the signature correctly fails.'
            )
        return diag

    def verify_arc_with_library(self, message_bytes, current_filename=None):
        """Verify the ARC chain using dkimpy's arc_verify.

        Returns a dict:
            {
              'present': bool,                       # ARC headers found at all
              'cv': 'pass'|'fail'|'none'|'error',    # overall chain validation
              'reason': str,                         # human-readable detail
              'instances': [                         # per-hop detail
                  {'instance': int, 'ams_domain': str, 'ams_selector': str,
                   'ams_valid': bool, 'as_domain': str, 'as_selector': str,
                   'as_valid': bool, 'cv': str, 'aar': str},
                  ...
              ],
              'seals_valid_ams_invalid': bool,       # diagnostic for "body
                                                     # mutated after AMS"
            }
        """
        out = {
            'present': False,
            'cv': 'error',
            'effective_status': 'error',
            'reason': '',
            'instances': [],
            'seals_valid_ams_invalid': False,
            'trusted_assertions': [],
        }
        try:
            cached_dns_func = self.create_cached_dns_function(current_filename, role="arc")
            cv, results, reason = dkim.arc_verify(
                message_bytes,
                logger=self._get_debug_logger() if self.verbose else None,
                dnsfunc=cached_dns_func,
            )

            def _s(v):
                return v.decode('utf-8', 'ignore') if isinstance(v, (bytes, bytearray)) else (v or '')

            instances = []
            for r in results or []:
                instances.append({
                    'instance': r.get('instance'),
                    'ams_domain': _s(r.get('ams-domain', b'')),
                    'ams_selector': _s(r.get('ams-selector', b'')),
                    'ams_valid': bool(r.get('ams-valid', False)),
                    'as_domain': _s(r.get('as-domain', b'')),
                    'as_selector': _s(r.get('as-selector', b'')),
                    'as_valid': bool(r.get('as-valid', False)),
                    'cv': _s(r.get('cv', b'')),
                    'aar': _s(r.get('aar-value', b'')).strip(),
                })

            cv_str = _s(cv).lower() if cv else 'none'
            out['present'] = bool(instances)
            out['cv'] = cv_str if cv_str in ('pass', 'fail', 'none') else 'error'
            out['reason'] = _s(reason)
            out['instances'] = instances

            # Diagnostic: every seal verified, but the most recent AMS did not.
            # Strong signal that the body was mutated after ARC was applied.
            all_seals_valid = bool(instances) and all(i['as_valid'] for i in instances)
            any_ams_invalid = any(not i['ams_valid'] for i in instances)
            out['seals_valid_ams_invalid'] = bool(all_seals_valid and any_ams_invalid and cv_str == 'fail')

            # Effective status — a friendlier rollup than the RFC cv value.
            # PASS    : full chain validates (cv=pass)
            # PARTIAL : seals all valid (chain provably intact + AAR contents
            #           are signed and trustworthy) but body hash failed.
            #           This is the "Outlook download" case — meaningful
            #           cryptographic signal even though cv=fail.
            # FAIL    : chain itself broken (a seal failed)
            # NONE    : no ARC headers
            # ERROR   : verification hit an exception
            if not instances:
                out['effective_status'] = 'none' if cv_str == 'none' else 'error'
            elif cv_str == 'pass':
                out['effective_status'] = 'pass'
            elif cv_str == 'fail' and all_seals_valid:
                out['effective_status'] = 'partial'
            elif cv_str in ('fail', 'none'):
                out['effective_status'] = 'fail'
            else:
                out['effective_status'] = 'error'

            # When seals are valid, the AAR contents are themselves signed,
            # so each intermediary's "this is what I observed" statement is
            # a cryptographically trustworthy assertion *by that intermediary*.
            # Surface DKIM-related sub-claims for the user's benefit.
            if all_seals_valid:
                for inst in instances:
                    if not inst.get('as_valid'):
                        continue
                    aar = inst.get('aar') or ''
                    signer = inst.get('as_domain') or 'unknown'
                    for claim in re.findall(r'(?i)dkim=[a-z]+[^;]*', aar):
                        out['trusted_assertions'].append({
                            'instance': inst.get('instance'),
                            'signer': signer,
                            'claim': claim.strip(),
                        })

            return out
        except Exception as e:
            out['reason'] = f"ARC library error: {e}"
            return out

    # The exact byte sequence Microsoft Exchange Online injects at the start
    # of every HTML body part during delivery. Verified consistent across
    # outlook.com and hotmail.com on multiple sender accounts.
    MSOFT_META_INJECTION = b'<meta http-equiv="Content-Type" content="text/html; charset=utf-8">'

    # Exchange writes the injected tag with the PART's charset, not always
    # utf-8: an iso-8859-1 part carries an iso-8859-1 meta. Matching only the
    # utf-8 spelling silently no-ops on every other charset, so the strip is
    # matched by pattern. The literal above stays for Phase 1, which is a
    # raw-byte scan of the whole body and wants the exact common case.
    _MSOFT_META_RE = re.compile(
        rb'<meta http-equiv="Content-Type" content="text/html; charset=[^"]*">',
        re.IGNORECASE,
    )

    def _arc_has_microsoft(self, arc_result):
        """True if microsoft.com appears as any ARC signer in the chain."""
        for inst in arc_result.get('instances', []) or []:
            if 'microsoft.com' in (inst.get('as_domain') or '').lower():
                return True
            if 'microsoft.com' in (inst.get('ams_domain') or '').lower():
                return True
        return False

    # Trace headers that only Exchange Online writes. An ARC chain is NOT a
    # reliable Exchange marker: a chain is sealed when a provider RELAYS a
    # message onward, so mail delivered straight to an outlook.com/hotmail.com
    # mailbox (the exact case the body-mutation fix exists for) carries no ARC
    # headers at all. Gating the fix on ARC therefore skipped the most common
    # case outright.
    _MSOFT_TRANSIT_MARKERS = (
        b'x-ms-exchange-organization-',
        b'x-ms-exchange-crosstenant-',
        b'x-microsoft-antispam',
        b'.prod.outlook.com',
        b'.protection.outlook.com',
    )

    def _headers_show_microsoft(self, headers_bytes):
        """True if the message's trace headers show it transited Exchange."""
        lowered = headers_bytes.lower()
        return any(marker in lowered for marker in self._MSOFT_TRANSIT_MARKERS)

    def _body_hash_matches(self, body, target_bh, canon_name):
        """True if the canonicalized body hashes to the given bh= value."""
        canon_cls = Relaxed if canon_name == 'relaxed' else Simple
        try:
            canonicalized = canon_cls.canonicalize_body(body)
        except Exception:
            return False
        computed = base64.b64encode(hashlib.sha256(canonicalized).digest()).decode()
        return computed == target_bh

    def _collect_multipart_boundaries(self, body_bytes):
        """Return all MIME boundary tokens declared in body_bytes.

        Includes the body's opening boundary (if any) plus every nested
        boundary declared via a Content-Type: multipart/*; boundary= header
        anywhere in the body. Boundaries inside attached message/rfc822
        parts are picked up too, which is what makes nested-multipart
        handling work for both the QP-part scanner and the body-level fix
        post-processors.
        """
        boundaries = []
        opening = re.match(rb"--([A-Za-z0-9'()+_,./:=?-]+)\r\n", body_bytes)
        if opening:
            boundaries.append(opening.group(1))
        for m in re.finditer(
            rb'(?i)Content-Type:\s*multipart/[^\r\n;]+;\s*boundary=("([^"]+)"|([^\s;\r\n]+))',
            body_bytes,
        ):
            tok = m.group(2) or m.group(3)
            if tok and tok not in boundaries:
                boundaries.append(tok)
        return boundaries

    def _collect_mixed_boundaries(self, body_bytes):
        """Return boundary tokens declared as multipart/mixed in body_bytes,
        plus the body's opening boundary (which is declared at the message
        header level, not in the body — included defensively since for
        attachment-bearing emails it is virtually always multipart/mixed).

        Used by the body-level boundary-CRLF-collapse fix, which only needs
        to act on mixed boundaries because Microsoft empirically inserts
        blank lines before mixed-boundary occurrences but not before
        multipart/alternative ones.
        """
        boundaries = []
        opening = re.match(rb"--([A-Za-z0-9'()+_,./:=?-]+)\r\n", body_bytes)
        if opening:
            boundaries.append(opening.group(1))
        for m in re.finditer(
            rb'(?i)Content-Type:\s*multipart/mixed;\s*boundary=("([^"]+)"|([^\s;\r\n]+))',
            body_bytes,
        ):
            tok = m.group(2) or m.group(3)
            if tok and tok not in boundaries:
                boundaries.append(tok)
        return boundaries

    def _collect_alternative_boundaries(self, body_bytes):
        """Return boundary tokens declared as multipart/alternative in body.

        Used by the context-aware boundary-CRLF-collapse fix to distinguish
        the closing line of a nested ALT (which gmail emits with single
        CRLF before the next outer-mixed boundary) from the closing of a
        nested MIXED (which gmail emits with double CRLF).
        """
        boundaries = []
        for m in re.finditer(
            rb'(?i)Content-Type:\s*multipart/alternative;\s*boundary=("([^"]+)"|([^\s;\r\n]+))',
            body_bytes,
        ):
            tok = m.group(2) or m.group(3)
            if tok and tok not in boundaries:
                boundaries.append(tok)
        return boundaries

    def _find_html_part_ranges(self, body_bytes):
        """Find byte ranges of each QP-encoded text/html part body.

        Returns list of (start, end) offsets into body_bytes pointing at the
        QP payload of each matching part (excluding part headers and the
        trailing \\r\\n that precedes the next MIME boundary).

        Uses the actual MIME boundaries collected from any multipart
        Content-Type declarations in the body — necessary because:
        (a) QP content can contain byte sequences like "---------- Forwarded
            message --=" that a permissive regex would mis-match, and
        (b) multipart bodies can be NESTED (outer multipart/mixed containing
            inner multipart/alternative containing text/html). The smallest
            enclosing boundary must terminate the part, not the outermost.
        """
        boundaries = self._collect_multipart_boundaries(body_bytes)
        if not boundaries:
            return []
        boundary_line_re = re.compile(
            rb'\r\n--(?:' + rb'|'.join(re.escape(b) for b in boundaries) + rb')(?:--)?\r\n'
        )

        # Header block of a part: Content-Type: text/html..., possibly other
        # headers, must include Content-Transfer-Encoding: quoted-printable,
        # then a blank line. Order within the block isn't fixed, so allow
        # CTE either before or after the CT header.
        #
        # Every header may be FOLDED over continuation lines (RFC 5322 2.2.3 —
        # a following line starting with space or tab). That is not an edge
        # case: some widely used mailers emit each Content-Type parameter on
        # its own continuation line,
        #     Content-Type: text/html;\r\n charset=UTF-8\r\n
        # so without folding support this regex matched nothing at all for
        # those senders and Phase 2 silently never ran.
        header_line = rb'[A-Za-z-]+:[^\r\n]*\r\n(?:[ \t][^\r\n]*\r\n)*'
        part_header_re = re.compile(
            rb'(?:(?<=\r\n)|^)'
            rb'(?:' + header_line + rb')*?'
            rb'Content-Type:\s*text/html[^\r\n]*\r\n(?:[ \t][^\r\n]*\r\n)*'
            rb'(?:' + header_line + rb')*?'
            rb'\r\n',
            re.IGNORECASE,
        )

        results = []
        for m in part_header_re.finditer(body_bytes):
            header_block = body_bytes[m.start():m.end()]
            cte_m = re.search(
                rb'(?i)Content-Transfer-Encoding:\s*([A-Za-z0-9-]+)', header_block)
            cte = cte_m.group(1).lower().decode() if cte_m else '7bit'
            # base64 HTML parts are out of scope: the transforms operate on
            # markup, and a base64 part would need decode/re-encode with the
            # signer's line width, which is a separate unknown.
            if cte not in ('quoted-printable', '7bit', '8bit', 'binary'):
                continue
            body_start = m.end()
            tail = boundary_line_re.search(body_bytes, body_start)
            body_end = (tail.start() + 2) if tail else len(body_bytes)  # +2 keeps the CRLF
            results.append((body_start, body_end, cte))
        return results

    # HTML entity normalizations Microsoft Exchange applies to body content.
    # Each tuple: (bytes_found_in_outlook, bytes_to_restore_for_gmail). Reversing
    # these in the decoded HTML before re-encoding produces bytes that match
    # Gmail's signed bh=.
    #
    # Empirically observed Microsoft transformations:
    #   raw → entity:  U+00A0 (\xc2\xa0)  →  "&nbsp;"
    #   entity → raw:  "&#39;"             →  "'"   (numeric apostrophe entity decoded)
    #
    # Add more tuples here as new conversions are discovered (em-dash, smart
    # quotes, etc.). The reversal of "&#39;" → "'" is structurally identical:
    # find Microsoft's form in the body, replace with Gmail's form.
    MSOFT_ENTITY_REVERSALS = [
        (b'&nbsp;', b'\xc2\xa0'),   # U+00A0 non-breaking space
    ]

    # Microsoft Defender for Office 365 "Safe Links": rewrites every external
    # <a href="X"> in incoming HTML to
    #   <a href="https://<region>.safelinks.protection.outlook.com/?url=ENC&..."
    #      originalsrc="X" originalattributes="...">...
    # The originalsrc attribute preserves the pristine URL, so the reversal is
    # mechanical: find the safelinks-href + originalsrc pair, replace with a
    # simple href=originalsrc-value, drop the originalsrc attribute (and any
    # paired originalattributes).
    _SAFELINKS_HREF_RE = re.compile(
        rb'href="https://[^"]*safelinks\.protection\.outlook\.com[^"]*"'
        rb'\s+originalsrc="([^"]*)"'
        rb'(?:\s+originalattributes="[^"]*")?'
    )

    # Microsoft Exchange Online decodes numeric apostrophe entities (&#39;) in
    # HTML body content to literal apostrophes. Reversing requires substituting
    # all literal apostrophes back to &#39; — safe in practice because Gmail's
    # composer encodes apostrophes in body text as &#39; and rarely emits raw
    # apostrophes elsewhere. The bh= oracle catches any false-positive case.
    _APOS_DECODE_RE = re.compile(rb"'")

    @staticmethod
    def _exchange_qp_encode(data):
        """Quoted-printable encoder matching Exchange's own composer.

        A third dialect, distinct from both quopri and the Ruby mail gem, and
        the one that appears when Exchange ORIGINATED the message rather than
        merely relaying it. Its rule for line endings:

        - `\\r\\n` is a hard line break and is emitted literally
        - a bare `\\n` is CONTENT, escaped `=0A` — and Exchange then also takes
          a soft break there, emitting `=0A=\\r\\n`, so the encoded output keeps
          the source's visual line structure

        quopri gets this wrong in both directions: it treats a bare LF as a
        line break and so never emits `=0A`, which silently rewrites the body
        and costs the bh= match. Verified byte-exact against the
        Gmail-delivered copy of an Outlook-composed message.
        """
        def chunk(c):
            # istext=False escapes any stray CR/LF rather than treating it as
            # structure; the split below has already removed the real breaks.
            out = binascii.b2a_qp(c, quotetabs=False, istext=False)
            return out.replace(b'\r\n', b'\n').replace(b'\n', b'\r\n')
        return b'\r\n'.join(
            b'=0A=\r\n'.join(chunk(c) for c in hard_line.split(b'\n'))
            for hard_line in data.split(b'\r\n')
        )

    @staticmethod
    def _javamail_qp_encode(data, bytes_per_line=75):
        """Quoted-printable encoder matching javax.mail's QPEncoderStream.

        A fourth dialect, used by Java senders (JavaMail / Jakarta Mail; their
        MIME boundaries look like `----=_Part_<n>_<n>.<n>`). It differs from
        quopri in ways that each cost the bh= match:

        - every TAB is escaped `=09`, even mid-line (quopri leaves it literal)
        - a SPACE is escaped `=20` only before a line break
        - a soft break is taken *before* the character that would push the
          line past 75 payload bytes, and an escape is never split
        - a bare LF is written as CRLF

        Verified byte-exact against a JavaMail-signed text/plain part that the
        receiving service left untouched (870 of 870 bytes).
        """
        hexd = b'0123456789ABCDEF'
        out = bytearray()
        count = 0
        got_space = False
        got_cr = False

        def output(c, encode):
            nonlocal count
            if encode:
                count += 3
                if count > bytes_per_line:
                    out.extend(b'=\r\n')
                    count = 3
                out.append(0x3D)
                out.append(hexd[c >> 4])
                out.append(hexd[c & 15])
            else:
                count += 1
                if count > bytes_per_line:
                    out.extend(b'=\r\n')
                    count = 1
                out.append(c)

        for c in data:
            if got_space:
                output(0x20, c in (0x0D, 0x0A))
                got_space = False
            if c == 0x0D:
                got_cr = True
                out.extend(b'\r\n')
                count = 0
                continue
            if c == 0x0A:
                if not got_cr:
                    out.extend(b'\r\n')
                    count = 0
            elif c == 0x20:
                got_space = True
            elif c < 0x20 or c >= 0x7F or c == 0x3D:
                output(c, True)
            else:
                output(c, False)
            got_cr = False
        if got_space:
            output(0x20, True)
        return bytes(out)

    @staticmethod
    def _ruby_mail_qp_encode(data, maxlen=72):
        """Quoted-printable encoder matching Ruby's String#pack("M").

        Phase 2 has to re-encode a decoded HTML part into the *signer's* byte
        form, so the encoder has to be the signer's. Python's quopri is only
        one dialect; a large share of transactional senders run the Ruby mail
        gem, whose QuotedPrintable encoding is `[str].pack("M")` on LF-ending
        text, then LF→CRLF. It differs from quopri in two visible ways:

        - soft line breaks land after 73 payload characters (a 74-byte line
          including the trailing '='), not 75/76
        - trailing whitespace before a hard newline is protected by a soft
          break, `"a  \\n"` → `"a  =\\n\\n"`, where quopri escapes it as `=20`

        `data` is LF-terminated; the caller converts back to CRLF. Verified
        byte-exact against the untouched text/plain part of a Ruby-generated
        message that Exchange had mutated only in its HTML part.
        """
        out = bytearray()
        n = 0
        prev = -1
        for c in data:
            if c > 126 or (c < 32 and c != 0x0A and c != 0x09) or c == 0x3D:
                out += b'=%02X' % c
                n += 3
                prev = -1
            elif c == 0x0A:
                if prev in (0x20, 0x09):
                    out += b'=\n'
                out.append(0x0A)
                prev = 0x0A
                n = 0
            else:
                out.append(c)
                prev = c
                n += 1
            if n > maxlen:
                out += b'=\n'
                n = 0
                prev = 0x0A
        if n > 0:
            out += b'=\n'
        return bytes(out)

    def _attempt_phase2_qp_fix(self, body_bytes, target_bh, canon_name):
        """Phase 2: decode each QP HTML part, strip the meta tag, optionally
        reverse Microsoft's body mutations, then re-encode.

        Variants tried, in order (first bh= match wins):
        - 'meta-strip only': handles the common case where Microsoft's only
          mutation is the <meta> injection
        - 'meta-strip + entity-reverse': also reverses HTML entity
          normalizations (e.g. &nbsp; → U+00A0)
        - '+ safelinks-unwrap': also reverses Microsoft Defender Safe Links
          URL rewrapping (uses Microsoft's own originalsrc attribute as the
          authoritative source for the pre-wrap URL)
        - '+ apostrophe-encode': also restores Microsoft's decoded numeric
          apostrophe entities (&#39; → ' reversed)

        Each variant is a strict superset of the previous, so we try them in
        order of increasing aggressiveness.

        Returns (fixed_body_or_None, variant_label).
        """
        html_ranges = self._find_html_part_ranges(body_bytes)
        if not html_ranges:
            return None, 'no QP HTML parts'

        # Python's stdlib quopri with CRLF normalization was confirmed
        # byte-exact to Gmail's encoder via paired-sample roundtrip on
        # a ~9KB HTML body. It is also byte-exact to Exchange Online's own
        # re-encoder, which is why a body Microsoft touched round-trips
        # through it unchanged.
        def python_stdlib(raw):
            out = quopri.encodestring(raw, quotetabs=False)
            return out.replace(b'\r\n', b'\n').replace(b'\n', b'\r\n')

        # Not every signer encodes like Gmail. See _ruby_mail_qp_encode.
        def ruby_mail_gem(raw):
            lf = raw.replace(b'\r\n', b'\n')
            return self._ruby_mail_qp_encode(lf).replace(b'\n', b'\r\n')

        def no_entity_reverse(html):
            return html

        # The raw bytes an entity reverses to depend on the PART's charset:
        # U+00A0 is \xc2\xa0 in UTF-8 but the single byte \xa0 in ISO-8859-1
        # and the windows-125x family. Writing the UTF-8 form into a Latin-1
        # part silently corrupts every candidate. Set per part in the loop below.
        part_charset = ['utf-8']

        def reverse_entities(html):
            for entity, raw in self.MSOFT_ENTITY_REVERSALS:
                try:
                    raw = raw.decode('utf-8').encode(part_charset[0])
                except (LookupError, UnicodeError):
                    pass
                html = html.replace(entity, raw)
            return html

        def reverse_safelinks(html):
            html = reverse_entities(html)
            return self._SAFELINKS_HREF_RE.sub(rb'href="\1"', html)

        def reverse_safelinks_and_apos(html):
            html = reverse_safelinks(html)
            return html.replace(b"'", b'&#39;')

        # Body-level post-processing: collapse Microsoft's stray empty-line
        # insertions that appear before each outer-multipart boundary line.
        # This isn't an HTML-part transform — it operates on the whole body
        # after splice-back — so it's a separate stage.
        def collapse_outer_boundary_crlfs(body):
            op = re.match(rb"--([A-Za-z0-9'()+_,./:=?-]+)\r\n", body)
            if not op:
                return body
            outer = op.group(1)
            return re.sub(
                rb'\r\n\r\n(--' + re.escape(outer) + rb'(?:--)?\r\n)',
                rb'\r\n\1',
                body,
            )

        # Same idea but for ALL multipart/mixed boundaries declared in body
        # (outermost plus mixed-boundaries inside attached message/rfc822
        # parts), with context-aware selection of which `\r\n\r\n--<bnd>`
        # occurrences to collapse.
        #
        # Empirical pattern (from paired ground-truth diff): gmail emits
        # double-CRLF before a mixed-boundary occurrence when preceded by
        # either:
        #   - the end of a header block (last header line: e.g. Bcc: …)
        #   - the closing of a NESTED multipart/mixed (--<innerMIXED>--\r\n)
        # and single-CRLF when preceded by:
        #   - the closing of a nested multipart/ALTERNATIVE
        #     (--<innerALT>--\r\n)
        #   - base64 binary content ending (==\r\n)
        # Microsoft normalizes all of these to double-CRLF; we collapse only
        # the ones that gmail emits as single.
        def collapse_mixed_boundary_crlfs(body):
            mixed_bnds = self._collect_mixed_boundaries(body)
            if not mixed_bnds:
                return body
            alt_bnds = set(self._collect_alternative_boundaries(body))
            # NOTE: m.start() in the pattern points at the first \r of
            # \r\n\r\n — so `preceding` is the bytes BEFORE that, ending at
            # the closing line's content (the line's trailing \r\n is part
            # of the match, NOT of preceding). We anchor closing/base64
            # tests on the raw content ending, without trailing CRLF.
            closing_re = re.compile(
                rb"--([A-Za-z0-9'()+_,./:=?-]+)--$"
            )
            for bnd in mixed_bnds:
                pat = re.compile(
                    rb'\r\n\r\n(--' + re.escape(bnd) + rb'(?:--)?\r\n)'
                )
                # Right-to-left so earlier offsets stay valid.
                for m in reversed(list(pat.finditer(body))):
                    preceding = body[max(0, m.start() - 48):m.start()]
                    should_collapse = False
                    cm = closing_re.search(preceding)
                    if cm:
                        # The line directly before \r\n\r\n is a closing
                        # boundary. Collapse iff that closing is for a
                        # multipart/alternative.
                        if cm.group(1) in alt_bnds:
                            should_collapse = True
                    elif preceding.endswith(b'=='):
                        # Base64 binary content end (== padding).
                        should_collapse = True
                    # Otherwise (header-block-ending, or inner-MIXED close
                    # not captured above, or other unknown content) leave
                    # the double in place. The bh= oracle catches any
                    # mis-classification by simply failing to produce a fix.
                    if should_collapse:
                        body = body[:m.start()] + b'\r\n' + m.group(1) + body[m.end():]
            return body

        # RESTORE Microsoft's stripped trailing space on the two attachment-
        # introducing header value lines. Each is a continuation-style header
        # where the next line is whitespace-indented (tab or spaces). The
        # signed form has a single trailing space between the ';' and the
        # CRLF on the first line; Microsoft strips it on receive. Re-adding
        # it is unconditional — false positives are caught by the bh= oracle.
        def restore_attachment_header_trailing_space(body):
            body = re.sub(
                rb'(\r\nContent-Type:\s*message/rfc822;)(\r\n)',
                rb'\1 \2',
                body,
            )
            body = re.sub(
                rb'(\r\nContent-Disposition:\s*attachment;)(\r\n)',
                rb'\1 \2',
                body,
            )
            return body

        def mixed_boundary_crlfs_and_restore_trailing_space(body):
            return restore_attachment_header_trailing_space(
                collapse_mixed_boundary_crlfs(body)
            )

        # Same pairing but with the UNCONDITIONAL outer-boundary collapse.
        # Needed because collapse_mixed_boundary_crlfs only collapses a
        # boundary preceded by base64 when that base64 ends in '==', i.e.
        # only when the attachment's length happens to be ≡ 1 (mod 3). The
        # paired-send ground truth carried three attachments sized to end
        # with each of the three possible base64 paddings, and the
        # context-aware collapse recovered only the one ending '=='.
        def outer_boundary_crlfs_and_restore_trailing_space(body):
            return restore_attachment_header_trailing_space(
                collapse_outer_boundary_crlfs(body)
            )

        # Reverse Microsoft's rewrite of `Bcc:` headers inside attached
        # message/rfc822 parts. Microsoft uppercases the header name and
        # wraps the address in angle brackets:
        #   Bcc: user@example.com  →  BCC: <user@example.com>
        # The reversal is exact; bh= oracle catches any false positives.
        bcc_rewrite_re = re.compile(rb'\r\nBCC: <([^>\r\n]+)>\r\n')
        def reverse_bcc_rewrite(body):
            return bcc_rewrite_re.sub(rb'\r\nBcc: \1\r\n', body)

        # Reverse Microsoft's relocation of `MIME-Version: 1.0` inside an
        # attached message/rfc822's header block. Microsoft moves it to be
        # the LAST header (immediately before the blank line that separates
        # those attached headers from the attached body). Gmail's canonical
        # position is just before the EARLIEST content-class header in the
        # same block — empirically, the first of References / In-Reply-To /
        # From (whichever appears first in this attached eml's headers).
        #
        # Pattern: any occurrence of `\r\nMIME-Version: 1.0\r\n\r\n--<bnd>`
        # is by structure an attached eml's last header (because the blank
        # line + boundary follow). For each, remove the MIME-Version line
        # and re-insert it at the gmail-canonical position.
        mime_version_at_end_re = re.compile(
            rb'\r\nMIME-Version: 1\.0\r\n(\r\n--[A-Za-z0-9\'()+_,./:=?-]+\r\n)'
        )
        mime_anchor_re = re.compile(rb'\r\n(?:References|In-Reply-To|From): ')
        any_boundary_line_re = re.compile(
            rb'\r\n--[A-Za-z0-9\'()+_,./:=?-]+(?:--)?\r\n'
        )
        def reverse_mime_version_relocation(body):
            relocated = []  # track positions so we don't re-process them
            while True:
                m = mime_version_at_end_re.search(body)
                if not m or m.start() in relocated:
                    break
                mv_start = m.start()
                mv_end = mv_start + len(b'\r\nMIME-Version: 1.0')
                before = body[:mv_start]
                # The current attached eml's headers begin right after the
                # most-recent boundary line in `before`. (Attached eml header
                # blocks have no intermediate boundaries.) Anchors before
                # that block_start belong to an outer header block and must
                # be excluded.
                last_bnd = None
                for bm in any_boundary_line_re.finditer(before):
                    last_bnd = bm
                block_start = last_bnd.end() if last_bnd else 0
                in_block = [
                    am.start() for am in mime_anchor_re.finditer(before)
                    if am.start() >= block_start
                ]
                if not in_block:
                    # No suitable anchor in this block — skip this MV to
                    # avoid infinite loop, by marking position as processed.
                    relocated.append(mv_start)
                    continue
                insert_at = min(in_block)
                body = (
                    before[:insert_at]
                    + b'\r\nMIME-Version: 1.0'
                    + before[insert_at:]
                    + body[mv_end:]
                )
            return body

        def body_post_all(body):
            # Order matters: MIME-Version relocation uses the
            # `\r\nMIME-Version: 1.0\r\n\r\n--<bnd>\r\n` pattern to identify
            # the relocated header, so it must run BEFORE the boundary-CRLF
            # collapse (which would remove the blank line). BCC reverse is
            # independent and can go anywhere.
            body = reverse_bcc_rewrite(body)
            body = reverse_mime_version_relocation(body)
            body = collapse_mixed_boundary_crlfs(body)
            body = restore_attachment_header_trailing_space(body)
            return body

        def no_body_post(body):
            return body

        # SafeLinks unwrap variant that ALSO trims a trailing slash from
        # bare-host URLs. Microsoft's URL canonicalization appears to add
        # `/` to bare-host URLs (e.g., http://example.local → http://example.local/)
        # before storing in originalsrc. The plain href in the signed form
        # had no trailing slash; restoring that bare form is the reversal.
        bare_host_url_re = re.compile(rb'^https?://[^/?#]+/$')
        def reverse_safelinks_with_slash_trim(html):
            html = reverse_entities(html)
            def sub_fn(m):
                url = m.group(1)
                if bare_host_url_re.match(url):
                    url = url[:-1]
                return b'href="' + url + b'"'
            return self._SAFELINKS_HREF_RE.sub(sub_fn, html)

        def reverse_safelinks_trimmed_and_apos(html):
            html = reverse_safelinks_with_slash_trim(html)
            return html.replace(b"'", b'&#39;')

        # Exchange's mutations are INDEPENDENT of one another: whether it
        # injected a <meta>, rewrapped a link, converted an entity, inserted a
        # blank line before a boundary, or stripped a trailing space from a
        # header are separate facts about one message. A hand-picked list of
        # cumulative variants therefore misses real messages — the paired-send
        # ground truth needed safelinks slash-trim (which used to live only in
        # the last variant) together with outer-boundary-CRLF-collapse (only in
        # an earlier one), a pairing no single entry offered.
        #
        # So take the PRODUCT of the two ladders instead of a diagonal through
        # them. Both are ordered least- to most-aggressive, and `bh=` decides,
        # so a wider net costs a little time and cannot produce a false fix.
        # Entities, links and apostrophes are independent axes, not a ladder.
        # The ladder made every link reversal also reverse entities, so a
        # sender who wrote `&nbsp;` themselves (which Exchange leaves alone)
        # could never be matched once Safe Links had fired. Proven by an SMTP
        # paired send: the right answer was "unwrap links, keep &nbsp;".
        def unwrap_links(html):
            return self._SAFELINKS_HREF_RE.sub(rb'href="\1"', html)

        def unwrap_links_trim_slash(html):
            def sub_fn(m):
                url = m.group(1)
                if bare_host_url_re.match(url):
                    url = url[:-1]
                return b'href="' + url + b'"'
            return self._SAFELINKS_HREF_RE.sub(sub_fn, html)

        entity_options = [('entities-kept', lambda h: h), ('entity-reverse', reverse_entities)]
        link_options = [('links-as-is', lambda h: h),
                        ('safelinks-unwrap', unwrap_links),
                        ('safelinks-unwrap+slash-trim', unwrap_links_trim_slash)]
        apos_options = [('apos-as-is', lambda h: h),
                        ('apostrophe-encode', lambda h: h.replace(b"'", b'&#39;'))]
        content_transforms = [
            (f'{el} + {ll} + {al}',
             (lambda h, ef=ef, lf=lf, af=af: af(lf(ef(h)))))
            for ll, lf in link_options
            for el, ef in entity_options
            for al, af in apos_options
        ]
        # Stripping the <meta> was unconditional, which assumed every such tag
        # is Exchange's. Plenty of senders emit one themselves — it is stock
        # boilerplate in templated HTML mail — and for those, removing it
        # corrupts every candidate before the other transforms get a chance.
        # Whether the tag is the sender's or Exchange's is not decidable from
        # one copy, so try both and let bh= say.
        # When the document has a <head>, Exchange injects the tag as
        # `<head>\r\n<meta ...>`: the CRLF arrives WITH the tag. Removing only
        # the tag leaves that CRLF behind and the candidate never matches.
        # Proven by an SMTP paired send of a consistent-style HTML document.
        _meta_after_head_re = re.compile(
            rb'(<head[^>]*>)\r\n' + self._MSOFT_META_RE.pattern, re.IGNORECASE)
        meta_options = [
            ('meta-strip-with-CRLF', lambda h: _meta_after_head_re.sub(rb'\1', h, count=1)),
            ('meta-strip', lambda h: self._MSOFT_META_RE.sub(b'', h)),
            ('meta-kept',  lambda h: h),
        ]
        # Exchange deletes the line break between <html> and <head>, emitting
        # `<html><head>` where the signed body had `<html>\r\n<head>`. Two
        # bytes, and under `simple` body canonicalization that is the whole
        # difference between verifying and not. Proven on a paired send whose
        # Outlook-delivered copy differed from its Gmail-delivered copy by
        # exactly this and nothing else.
        _html_head_join_re = re.compile(rb'(<html[^>]*>)(<head[\s>])', re.IGNORECASE)
        structure_options = [
            ('as-is',              lambda h: h),
            ('html-head-CRLF-restore',
                                   lambda h: _html_head_join_re.sub(rb'\1\r\n\2', h)),
        ]
        # Exchange rewrites every self-closing void tag to plain `>`:
        # `<img ... />`, `<hr ... />`, `<br/>` and `<br />` all become `<... >`.
        # Proven by an SMTP paired send. The original form is lost, so it is an
        # axis: leave as-is, or restore ` />` / `/>` on every void tag. All-or-
        # none rather than per tag because a generator writes one style
        # consistently, and per-tag choices multiply out of reach. The <meta>
        # Exchange injected is excluded (it is stripped or kept by meta_options).
        _void_tag_re = re.compile(
            rb'<(?:img|hr|br|input|link|area|base|col|embed|source|track|wbr)\b[^>]*?(?<!/)>',
            re.IGNORECASE)
        def close_void(form):
            return lambda h: _void_tag_re.sub(lambda m: m.group(0)[:-1] + form, h)
        void_options = [
            ('void-as-is', lambda h: h),
            ('void-space-slash', close_void(b' />')),
            ('void-slash', close_void(b'/>')),
        ]
        # A reply often joins two generators' HTML: the reply editor's above a
        # quoted message rendered by a different serializer. Each writes its own
        # void-tag style, so one style for the whole part cannot match. Split at
        # quoted-message dividers (a dashed label like "--- Original Message ---",
        # or <blockquote>) and choose the style per side. Proven by an SMTP paired
        # send whose quoted region alone used " />".
        _divider_re = re.compile(rb'-{5,}[^<>\r\n-]{1,60}-{5,}|<blockquote\b', re.IGNORECASE)

        def close_void_by_region(before, after):
            def f(h):
                m = _divider_re.search(h)
                if not m:
                    return h
                head, tail = h[:m.start()], h[m.start():]
                if before:
                    head = _void_tag_re.sub(lambda t: t.group(0)[:-1] + before, head)
                if after:
                    tail = _void_tag_re.sub(lambda t: t.group(0)[:-1] + after, tail)
                return head + tail
            return f

        if _divider_re.search(quopri.decodestring(body_bytes)):
            label = {None: 'as-is', b' />': 'space-slash', b'/>': 'slash'}
            for before in (None, b' />', b'/>'):
                for after in (None, b' />', b'/>'):
                    if before != after:
                        void_options.append(
                            (f'void-{label[before]}-then-{label[after]}',
                             close_void_by_region(before, after)))
        html_transforms = [
            (f'{mlabel} / {slabel} / {vlabel} / {clabel}',
             (lambda h, mf=mf, sf=sf, vf=vf, cf=cf: cf(vf(sf(mf(h))))))
            for mlabel, mf in meta_options
            for slabel, sf in structure_options
            for vlabel, vf in void_options
            for clabel, cf in content_transforms
        ]
        # Whitespace-restoring variants come BEFORE their bare counterparts.
        # Under `relaxed` body canonicalization a restored trailing space is
        # invisible to bh=, so both orderings verify — but only one emits the
        # signer's actual bytes, and a forensic tool should write those. Trying
        # restore-first never costs a match: if the original truly had no
        # trailing space, the bare variant is still tried immediately after
        # (and under `simple` canonicalization bh= tells them apart anyway).
        body_transforms = [
            ('no body fixes',                        no_body_post),
            ('outer-boundary-collapse + trailing-space-restore',
                                                     outer_boundary_crlfs_and_restore_trailing_space),
            ('outer-boundary-CRLF-collapse',         collapse_outer_boundary_crlfs),
            ('mixed-boundary-collapse + trailing-space-restore',
                                                     mixed_boundary_crlfs_and_restore_trailing_space),
            ('all body fixes (BCC-reverse + MIME-Version-relocation)', body_post_all),
        ]
        # Every combination is tried under every candidate QP encoder, because
        # a correct content reversal still fails the oracle if re-encoded in
        # the wrong dialect. Gmail's dialect is first — it is also Exchange's,
        # so a part Exchange re-encoded round-trips through it unchanged.
        encoders = [
            ('quopri', python_stdlib),
            ('ruby-mail-gem', ruby_mail_gem),
            ('exchange-composer', self._exchange_qp_encode),
            ('javamail', self._javamail_qp_encode),
        ]

        # Decode each part once, not once per variant. With ~50 variants and
        # multi-megabyte forwarded messages the repeated decode dominated.
        #
        # A part encoded 7bit/8bit carries its markup literally, so decode and
        # re-encode are both the identity and the encoder choice is irrelevant.
        # Handling those matters: Exchange rewrites links and injects <meta> in
        # unencoded HTML parts exactly as it does in QP ones, and senders that
        # emit pure-ASCII HTML (JavaMail, for one) never use QP at all.
        decoded_parts = []
        for orig_start, orig_end, cte in html_ranges:
            part = body_bytes[orig_start:orig_end]
            is_qp = (cte == 'quoted-printable')
            decoded = quopri.decodestring(part) if is_qp else part
            hdr_at = body_bytes.rfind(b'\r\n\r\n', 0, orig_start - 1)
            cs = re.search(rb'(?i)charset="?([A-Za-z0-9_.:-]+)',
                           body_bytes[max(0, hdr_at):orig_start])
            charset = cs.group(1).decode('ascii').lower() if cs else 'utf-8'
            decoded_parts.append((orig_start, orig_end, decoded, is_qp, charset))

        variant_count = 0
        for enc_label, encoder in encoders:
            # The re-encode depends only on the HTML transform and the encoder,
            # so hoist it out of the body-transform loop.
            for html_label, post_strip in html_transforms:
                spliced = body_bytes
                offset_delta = 0
                ok = False          # did any transform actually change a part?
                broke = False
                for orig_start, orig_end, decoded, is_qp, charset in decoded_parts:
                    part_charset[0] = charset
                    # The <meta> strip is one axis of the variant product, not
                    # a precondition. Requiring it used to gate the whole
                    # search: a message whose only mutation was a Safe Links
                    # rewrite was rejected before a single variant was tried.
                    transformed = post_strip(decoded)
                    if transformed == decoded:
                        continue
                    try:
                        re_encoded = encoder(transformed) if is_qp else transformed
                    except Exception:
                        broke = True
                        break
                    ok = True
                    start = orig_start + offset_delta
                    end = orig_end + offset_delta
                    spliced = spliced[:start] + re_encoded + spliced[end:]
                    offset_delta += len(re_encoded) - (end - start)
                if broke:
                    continue
                for body_label, body_post in body_transforms:
                    fixed = body_post(spliced)
                    # A no-op chain (nothing changed in any part and no body
                    # transform applied) would just re-test the original body.
                    if not ok and fixed == body_bytes:
                        continue
                    variant_count += 1
                    if self._body_hash_matches(fixed, target_bh, canon_name):
                        enc_note = enc_label if any(p[3] for p in decoded_parts) else 'no re-encode'
                        return fixed, f'{html_label} / {body_label} [{enc_note}]'
            if not any(p[3] for p in decoded_parts):
                break   # no QP parts: the encoder axis is meaningless, don't repeat

        return None, f'tried {variant_count} variant(s), no match'

    # Exchange's HTML normalizer is MANY-TO-ONE in several independent places
    # (proven by an SMTP discovery probe whose two delivered copies were
    # diffed): it lowercases tag and attribute names, double-quotes every
    # value, rewrites &#160; / &#xA0; / a raw U+00A0 all to &nbsp;, &#38; and a
    # raw & to &amp;, &copy; / &#169; to the raw byte, &rsquo; to &#8217;,
    # drops a sender-written <meta> (and the whitespace around it) in favour of
    # its own, and turns a bare boolean attribute into attr="". The original
    # spelling is gone from the delivered copy, so it can only be guessed.
    #
    # Per occurrence that is hopeless (4^n). But a generator writes one style
    # consistently, so each feature is ONE choice per message, or per region of
    # a reply (the reply editor above a quoted message has its own style). The
    # extended search enumerates those choices ordered by how many differ from
    # what the delivered copy shows, so the likely reconstructions come first
    # and the cost stays bounded. It runs only after the proven Phase 2 search
    # has failed, so it cannot change any result Phase 2 already produces.
    # Cap on how many style choices may differ at once. 4 keeps a miss to
    # seconds; 6 searched ~750k variants (10-20 minutes) on a 20 KB reply,
    # which is too slow for directory scans. Raise it for one stubborn email.
    EXTENDED_MAX_DEVIATIONS = 4

    _DIVIDER_RE = re.compile(rb'-{5,}[^<>\r\n-]{1,60}-{5,}|<blockquote\b', re.IGNORECASE)
    _TAG_RE = re.compile(rb'<(/?)([A-Za-z][A-Za-z0-9]*)((?:[^>"\']|"[^"]*"|\'[^\']*\')*)>')
    _ATTR_NAME_RE = re.compile(rb'(\s)([A-Za-z][A-Za-z0-9-]*)(?==)')
    _VOID_RE = re.compile(
        rb'<(?:img|hr|br|input|link|area|base|col|embed|source|track|wbr)\b[^>]*?(?<!/)>',
        re.IGNORECASE)

    def _attempt_phase2_extended(self, body_bytes, target_bh, canon_name):
        """Deviation-ordered search over the many-to-one normalizations above.

        Returns (fixed_body_or_None, label)."""
        html_ranges = self._find_html_part_ranges(body_bytes)
        if not html_ranges:
            return None, 'no HTML parts'

        parts = []
        for start, end, cte in html_ranges:
            raw = body_bytes[start:end]
            is_qp = cte == 'quoted-printable'
            hdr_at = body_bytes.rfind(b'\r\n\r\n', 0, start - 1)
            cs = re.search(rb'(?i)charset="?([A-Za-z0-9_.:-]+)', body_bytes[max(0, hdr_at):start])
            charset = cs.group(1).decode('ascii').lower() if cs else 'utf-8'
            parts.append((start, end, quopri.decodestring(raw) if is_qp else raw, is_qp, charset))

        def raw_char(ch, charset):
            try:
                return ch.encode(charset)
            except (LookupError, UnicodeError):
                return ch.encode('utf-8')

        def regions(h):
            m = self._DIVIDER_RE.search(h)
            return [(0, len(h))] if not m else [(0, m.start()), (m.start(), len(h))]

        def make_region(k, fn):
            """An axis value that applies fn only inside region k."""
            def f(h, charset):
                rs = regions(h)
                if k >= len(rs):
                    return h
                a, b = rs[k]
                return h[:a] + fn(h[a:b], charset) + h[b:]
            return f

        # ---- axes: list of (name, [(label, fn(h, charset)), ...]); index 0 is
        # the default (what the delivered copy shows, after the reversals that
        # are certain: Safe Links unwrap and Exchange's own <meta> removed).
        meta_re = self._MSOFT_META_RE
        head_meta_re = re.compile(rb'(<head[^>]*>)\r\n' + meta_re.pattern, re.IGNORECASE)

        def strip_meta(h, cs):
            h2 = head_meta_re.sub(rb'\1', h, count=1)
            return h2 if h2 != h else meta_re.sub(b'', h, count=1)

        def own_meta(tag, sep):
            def f(h, cs):
                h = strip_meta(h, cs)
                return re.sub(rb'(<head[^>]*>)', lambda m: m.group(1) + sep + tag + sep, h, count=1)
            return f

        def unwrap(h, cs):
            return self._SAFELINKS_HREF_RE.sub(rb'href="\1"', h)

        def unwrap_trim(h, cs):
            def sub_fn(m):
                url = m.group(1)
                if re.match(rb'^https?://[^/?#]+/$', url):
                    url = url[:-1]
                return b'href="' + url + b'"'
            return self._SAFELINKS_HREF_RE.sub(sub_fn, h)

        axes = []
        head_alts = [('meta-strip', strip_meta), ('meta-kept', lambda h, cs: h)]
        cs_words = []
        for p in parts:
            cs_words += [p[4].upper().encode(), p[4].lower().encode()]
        cs_words += [b'UTF-8', b'utf-8']
        seen = set()
        for w in cs_words:
            if w in seen:
                continue
            seen.add(w)
            for tag in (b'<meta http-equiv="Content-Type" content="text/html; charset=' + w + b'">',
                        b'<meta charset="' + w + b'">'):
                for sep in (b'', b'\r\n'):
                    head_alts.append((f'own-meta[{tag.decode()}|{"CRLF" if sep else "none"}]',
                                      own_meta(tag, sep)))
        axes.append(('head', head_alts))
        axes.append(('html-head', [
            ('as-is', lambda h, cs: h),
            ('html-head-CRLF-restore',
             lambda h, cs: re.sub(rb'(<html[^>]*>)(<head[\s>])', rb'\1\r\n\2', h, count=1, flags=re.I))]))
        axes.append(('links', [('safelinks-unwrap', unwrap), ('safelinks-unwrap+slash-trim', unwrap_trim)]))
        axes.append(('apostrophe', [('as-is', lambda h, cs: h),
                                    ('&#39;', lambda h, cs: h.replace(b"'", b'&#39;'))]))
        nregions = max(len(regions(p[2])) for p in parts)
        for k in range(nregions):
            tag = f'r{k}'
            axes.append((f'void-{tag}', [
                ('as-is', lambda h, cs: h),
                (' />', make_region(k, lambda s, cs: self._VOID_RE.sub(lambda m: m.group(0)[:-1] + b' />', s))),
                ('/>', make_region(k, lambda s, cs: self._VOID_RE.sub(lambda m: m.group(0)[:-1] + b'/>', s)))]))
            axes.append((f'nbsp-{tag}', [
                ('&nbsp;', lambda h, cs: h),
                ('raw', make_region(k, lambda s, cs: s.replace(b'&nbsp;', raw_char('\xa0', cs)))),
                ('&#160;', make_region(k, lambda s, cs: s.replace(b'&nbsp;', b'&#160;'))),
                ('&#xA0;', make_region(k, lambda s, cs: s.replace(b'&nbsp;', b'&#xA0;')))]))
            axes.append((f'amp-{tag}', [
                ('&amp;', lambda h, cs: h),
                ('&#38;', make_region(k, lambda s, cs: s.replace(b'&amp;', b'&#38;'))),
                ('raw &', make_region(k, lambda s, cs: s.replace(b'&amp;', b'&')))]))
        axes.append(('copyright', [
            ('raw', lambda h, cs: h),
            ('&copy;', lambda h, cs: h.replace(raw_char('\xa9', cs), b'&copy;')),
            ('&#169;', lambda h, cs: h.replace(raw_char('\xa9', cs), b'&#169;'))]))
        axes.append(('rsquo', [('&#8217;', lambda h, cs: h),
                               ('&rsquo;', lambda h, cs: h.replace(b'&#8217;', b'&rsquo;'))]))
        axes.append(('boolean-attr', [('attr=""', lambda h, cs: h),
                                      ('bare', lambda h, cs: re.sub(rb'(\s[A-Za-z-]+)=""', rb'\1', h))]))

        def upper_tags(h, cs):
            return self._TAG_RE.sub(
                lambda m: b'<' + m.group(1) + m.group(2).upper()
                + self._ATTR_NAME_RE.sub(lambda a: a.group(1) + a.group(2).upper(), m.group(3)) + b'>', h)

        def single_quotes(h, cs):
            return self._TAG_RE.sub(
                lambda m: b'<' + m.group(1) + m.group(2)
                + re.sub(rb'="([^"\']*)"', rb"='\1'", m.group(3)) + b'>', h)

        axes.append(('tag-case', [('lower', lambda h, cs: h), ('UPPER', upper_tags)]))
        axes.append(('quotes', [('double', lambda h, cs: h), ('single', single_quotes)]))

        # Drop alternatives that change nothing in this message: they would
        # only re-test the same bytes and inflate the search.
        base = [p[2] for p in parts]
        live = []
        for name, alts in axes:
            default = alts[0][1]
            keep = [alts[0]]
            for label, fn in alts[1:]:
                if any(fn(b, p[4]) != default(b, p[4]) for b, p in zip(base, parts)):
                    keep.append((label, fn))
            if len(keep) > 1 or name in ('head', 'links'):
                live.append((name, keep))

        # Line-local encoders are cached per line: across variants nearly every
        # line is identical, and re-encoding whole parts dominated the runtime.
        def python_stdlib(raw):
            out = quopri.encodestring(raw, quotetabs=False)
            return out.replace(b'\r\n', b'\n').replace(b'\n', b'\r\n')

        encoders = [('javamail', self._javamail_qp_encode), ('quopri', python_stdlib),
                    ('exchange-composer', self._exchange_qp_encode)]

        def cached(fn):
            memo = {}

            def enc(h):
                out = []
                for line in h.split(b'\r\n'):
                    r = memo.get(line)
                    if r is None:
                        r = memo[line] = fn(line)
                    out.append(r)
                return b'\r\n'.join(out)
            return enc

        any_qp = any(p[3] for p in parts)
        tried = 0
        from itertools import combinations, product
        n = len(live)
        for k in range(0, self.EXTENDED_MAX_DEVIATIONS + 1):
            for enc_label, enc_fn in (encoders if any_qp else encoders[:1]):
                enc = cached(enc_fn)
                for chosen in combinations(range(n), k):
                    choice_lists = [range(1, len(live[i][1])) for i in chosen]
                    for picks in product(*choice_lists):
                        sel = [0] * n
                        for i, j in zip(chosen, picks):
                            sel[i] = j
                        spliced = body_bytes
                        delta = 0
                        for (start, end, dec, is_qp, cs) in parts:
                            h = dec
                            for i, (name, alts) in enumerate(live):
                                h = alts[sel[i]][1](h, cs)
                            new = enc(h) if is_qp else h
                            s, e = start + delta, end + delta
                            spliced = spliced[:s] + new + spliced[e:]
                            delta += len(new) - (end - start)
                        tried += 1
                        if self._body_hash_matches(spliced, target_bh, canon_name):
                            desc = ', '.join(f'{live[i][0]}={live[i][1][sel[i]][0]}'
                                             for i in range(n) if sel[i] or live[i][0] in ('head', 'links'))
                            return spliced, f'extended search: {desc} [{enc_label if any_qp else "no re-encode"}]'
        return None, f'extended search tried {tried} variant(s), no match'

    def attempt_microsoft_fix(self, message_bytes, file_path, dkim_params, arc_result):
        """Reverse Microsoft Exchange's HTML <meta> injection on DKIM-failing
        emails. Two phases tried in order:

        - Phase 1: raw-byte strip of the meta tag (handles non-QP bodies)
        - Phase 2: QP-aware decode → strip → re-encode (handles QP bodies)

        The DKIM bh= acts as the cryptographic oracle in both phases — we
        only declare success when the reconstructed body hashes to the exact
        signed value, and only write <name>.fixed.eml in that case. Phase 1
        is cheap and idempotent on QP bodies (meta-in-QP doesn't match the
        raw pattern), so a body with mixed QP and non-QP parts would have
        Phase 1 strip the non-QP occurrences first and then Phase 2 handle
        the QP ones.
        """
        out = {
            'attempted': True,
            'succeeded': False,
            'phase': None,
            'variant': None,
            'phases_attempted': [],
            'skipped_reason': None,
            'fixed_path': None,
            'transformations_applied': [],
            'message': '',
        }

        # Split into header and body.
        header_end = message_bytes.find(b'\r\n\r\n')
        if header_end == -1:
            out['skipped_reason'] = 'malformed message (no header/body boundary)'
            out['message'] = out['skipped_reason']
            self.stats['msoft_fix_failed'] += 1
            return out
        headers_bytes = message_bytes[:header_end]
        body_bytes = message_bytes[header_end + 4:]

        # Pre-check: the message must have transited Exchange Online, else
        # the mutations this reverses never happened. ARC alone is not the
        # test — a provider seals an ARC chain when it RELAYS a message on,
        # so mail delivered straight into an outlook.com/hotmail.com mailbox
        # arrives with no ARC headers whatsoever. Exchange's own trace
        # headers are the reliable marker; ARC is kept as a second signal
        # for messages that Microsoft relayed rather than delivered.
        if not (self._arc_has_microsoft(arc_result)
                or self._headers_show_microsoft(headers_bytes)):
            out['skipped_reason'] = 'no sign the message transited Microsoft Exchange'
            out['message'] = out['skipped_reason']
            self.stats['msoft_fix_skipped_no_msoft'] += 1
            return out

        target_bh = dkim_params.get('bh', '')
        canon_spec = dkim_params.get('c', 'simple/simple')
        canon_name = canon_spec.split('/')[-1] if '/' in canon_spec else canon_spec

        candidate_body = None

        # Phase 1: raw-byte meta-strip
        phase1_occurrences = body_bytes.count(self.MSOFT_META_INJECTION)
        if phase1_occurrences > 0:
            out['phases_attempted'].append('Phase 1 (raw meta-strip)')
            stripped = body_bytes.replace(self.MSOFT_META_INJECTION, b'')
            if self._body_hash_matches(stripped, target_bh, canon_name):
                candidate_body = stripped
                out['phase'] = 'phase1'
                out['variant'] = 'meta-strip'
                out['transformations_applied'].append(
                    f'Phase 1: stripped {phase1_occurrences} raw <meta> injection(s)'
                )

        # Phase 2: QP-aware decode/strip/re-encode
        if candidate_body is None:
            html_ranges = self._find_html_part_ranges(body_bytes)
            if html_ranges:
                kinds = ', '.join(sorted({c for *_, c in html_ranges}))
                out['phases_attempted'].append(
                    f'Phase 2 (HTML part rewrite, {len(html_ranges)} part(s): {kinds})')
                phase2_body, phase2_info = self._attempt_phase2_qp_fix(body_bytes, target_bh, canon_name)
                if phase2_body is None:
                    out['phases_attempted'].append('Phase 2 extended (style-choice search)')
                    phase2_body, phase2_info = self._attempt_phase2_extended(
                        body_bytes, target_bh, canon_name)
                if phase2_body is not None:
                    candidate_body = phase2_body
                    out['phase'] = 'phase2'
                    out['variant'] = phase2_info
                    out['transformations_applied'].append(
                        f'Phase 2: QP decode → meta-strip → re-encode ({phase2_info})'
                    )

        if candidate_body is None:
            # Diagnose: did we even find a meta tag to strip?
            if not out['phases_attempted']:
                out['skipped_reason'] = 'no meta-tag injection found in body (raw or QP HTML)'
                out['message'] = out['skipped_reason']
                self.stats['msoft_fix_skipped_no_meta'] += 1
            else:
                phases_str = ' and '.join(out['phases_attempted'])
                out['message'] = (
                    f'tried {phases_str} — none produced bytes matching signed bh=. '
                    'Other Microsoft mutations may also be involved (e.g. BCC rewrite, '
                    'MIME-Version relocation, header whitespace stripping, extra CRLF '
                    'insertions near MIME boundaries, re-serialized attachment part '
                    'headers, or base64 re-wrapping at a different line width).'
                )
                self.stats['msoft_fix_failed'] += 1
            return out

        # We have a body that hashes to bh=. Confirm with full DKIM verify
        # — free insurance, catches header mutation we might also need to
        # handle later.
        fixed_message = headers_bytes + b'\r\n\r\n' + candidate_body
        cached_dns_func = self.create_cached_dns_function(file_path.name, role='dkim')
        try:
            full_ok = our_dkim_verify(
                fixed_message,
                dnsfunc=cached_dns_func,
                ignore_exp=True,
            )
        except Exception as e:
            out['message'] = f'body hash matched ({out["phase"]}) but full DKIM verify raised: {e}'
            self.stats['msoft_fix_failed'] += 1
            return out

        if not full_ok:
            out['message'] = (
                f'body hash matched ({out["phase"]}) but full DKIM verify failed — '
                'header mutation likely also present'
            )
            self.stats['msoft_fix_failed'] += 1
            return out

        # Write the fixed bytes. With --replace, overwrite the original .eml
        # (destructive — replaces the Microsoft-mutated copy with the bit-exact
        # original signed body). Without --replace, write a side-by-side
        # <name>.fixed.eml and leave the original untouched.
        if self.replace_original:
            fixed_path = file_path
            action_label = 'replaced'
        else:
            fixed_path = file_path.parent / f'{file_path.stem}.fixed.eml'
            action_label = 'wrote'

        try:
            with open(fixed_path, 'wb') as f:
                f.write(fixed_message)
        except Exception as e:
            out['message'] = f'reconstruction verified but failed to write {fixed_path.name}: {e}'
            self.stats['msoft_fix_failed'] += 1
            return out

        out['succeeded'] = True
        out['fixed_path'] = str(fixed_path)
        phase_label = (
            'Phase 1: meta-strip' if out['phase'] == 'phase1'
            else f'Phase 2: QP re-encode (variant: {out["variant"]})'
        )
        out['message'] = (
            f'{action_label} {fixed_path.name} [{phase_label}] — body hash matches '
            f'signed bh=, full DKIM verification confirmed'
        )
        if out['phase'] == 'phase1':
            self.stats['msoft_fix_succeeded_phase1'] += 1
        else:
            self.stats['msoft_fix_succeeded_phase2'] += 1
        return out

    def _get_debug_logger(self):
        """Get a debug logger for DKIM verification."""
        import logging
        logger = logging.getLogger('dkim_debug')
        if not logger.handlers:
            handler = logging.StreamHandler()
            handler.setLevel(logging.DEBUG)
            logger.addHandler(handler)
            logger.setLevel(logging.DEBUG)
        return logger
    
    def analyze_authentication_results(self, message):
        """Analyze Authentication-Results headers for DKIM info."""
        auth_results = []
        
        for header_name, header_value in message.items():
            if header_name.lower() == 'authentication-results':
                auth_results.append(header_value)
        
        dkim_results = []
        for auth_header in auth_results:
            # Look for DKIM results in Authentication-Results
            if 'dkim=' in auth_header.lower():
                dkim_results.append(auth_header)
        
        return dkim_results
    
    @staticmethod
    def _header_block_end(message_bytes):
        """Offset of the blank line that ends the header block.

        RFC 5322 terminates headers with CRLF CRLF, but extracted files are
        often LF LF once a tool has rewritten them, so accept either and take
        whichever comes first. Returns len(message_bytes) when the message has
        no header/body separator at all.
        """
        crlf_end = message_bytes.find(b'\r\n\r\n')
        lf_end = message_bytes.find(b'\n\n')
        candidates = [pos for pos in (crlf_end, lf_end) if pos != -1]
        return min(candidates) if candidates else len(message_bytes)

    def clean_gmail_export(self, message_bytes):
        """Remove Gmail export headers before Delivered-To to restore original email.

        Works on the raw bytes. Decoding to str and re-encoding (which this used
        to do) silently drops every byte that is not valid UTF-8 — 8-bit headers
        and latin-1/cp1252 bodies are ordinary in mail — so the body changed
        under a signature that was perfectly intact and the message was reported
        as "body altered after signing".

        Only searches within the actual header section (before the headers/body
        separator). A naive whole-file search can match a Delivered-To: line
        inside the message body — e.g. a forwarded or attached .eml — and would
        then strip the real headers (including DKIM-Signature), guaranteeing a
        verification failure.
        """
        try:
            header_end = self._header_block_end(message_bytes)

            # Header lines only: anchored at a line start inside the header block,
            # with any folded continuation lines consumed as part of the header
            # that is being removed.
            delivered_to_pattern = re.compile(
                rb'^delivered-to:[^\r\n]*(?:\r\n[ \t][^\r\n]*)*',
                re.MULTILINE | re.IGNORECASE,
            )
            match = delivered_to_pattern.search(message_bytes[:header_end])

            if match and match.start() > 0:
                cleaned_bytes = message_bytes[match.start():]
                self.log(f"Found Delivered-To at position {match.start()}, removing {match.start()} bytes of Gmail headers")
                return cleaned_bytes, True

            if match:
                self.log("Delivered-To is already the first header; nothing to clean")
            else:
                self.log("No Delivered-To header in header block, using original content")
            return message_bytes, False

        except Exception as e:
            self.log(f"Error cleaning Gmail export: {e}")
            return message_bytes, False

    def analyze_email_structure(self, original_bytes, cleaned_bytes, message):
        """Analyze email structure for potential DKIM issues."""
        analysis = {
            'line_endings': 'unknown',
            'has_extra_headers': False,
            'extra_headers': [],
            'gmail_headers_removed': False,
            'bytes_removed': 0
        }
        
        # Check if Gmail headers were removed
        if len(cleaned_bytes) < len(original_bytes):
            analysis['gmail_headers_removed'] = True
            analysis['bytes_removed'] = len(original_bytes) - len(cleaned_bytes)
        
        # Check line endings. A CRLF file always contains b'\n' as part of
        # every CRLF pair, so testing "CRLF present AND LF present" labels
        # every Windows-style message "mixed" and the report then advises
        # dos2unix on every run. Count the LF bytes that are not part of a
        # CRLF pair instead.
        bare_lf = cleaned_bytes.replace(b'\r\n', b'').count(b'\n')
        if b'\r\n' in cleaned_bytes and bare_lf:
            analysis['line_endings'] = 'mixed'
        elif b'\r\n' in cleaned_bytes:
            analysis['line_endings'] = 'CRLF'
        elif bare_lf:
            analysis['line_endings'] = 'LF'
        
        # Look for potentially problematic headers still remaining
        problematic_headers = [
            'x-mozilla-status', 'x-mozilla-status2', 'x-mozilla-keys',
            'x-uidl', 'x-evolution-source', 'x-gm-thrid', 'x-gmail-labels',
            'status', 'x-status', 'x-keywords', 'x-uid'
        ]
        
        for header_name, header_value in message.items():
            if header_name.lower() in problematic_headers:
                analysis['has_extra_headers'] = True
                analysis['extra_headers'].append(f"{header_name}: {header_value[:50]}...")
        
        return analysis

    def _record_arc_stats(self, arc):
        """Update aggregate ARC stats from a per-email arc result dict."""
        eff = arc.get('effective_status', 'error')
        if eff == 'pass':
            self.stats['arc_pass'] += 1
        elif eff == 'partial':
            self.stats['arc_partial'] += 1
        elif eff == 'fail':
            self.stats['arc_fail'] += 1
        elif eff == 'none':
            self.stats['arc_none'] += 1
        else:
            self.stats['arc_error'] += 1
        if arc.get('seals_valid_ams_invalid'):
            self.stats['arc_seals_valid_ams_invalid'] += 1

    def verify_email_file(self, file_path):
        """Verify DKIM signatures in a single email file."""
        result = {
            'file': file_path.name,
            'path': str(file_path),
            'dkim_signatures': [],
            'authentication_results': [],
            'overall_status': 'no_dkim',
            'verification_details': [],
            'structure_analysis': {},
            'arc': {},
            'offline_failure_reason': None,
        }

        # Reset per-file lookup outcome tracking before either DKIM or ARC
        # verification touches the cache. Used to attribute offline failures
        # to the specific signature that needed a key we didn't have.
        self._lookup_outcomes = {}

        try:
            # Read the email file
            with open(file_path, 'rb') as f:
                original_message_bytes = f.read()

            # Clean Gmail export headers
            cleaned_message_bytes, was_cleaned = self.clean_gmail_export(original_message_bytes)

            # Parse the cleaned message for header analysis
            message = email.message_from_string(cleaned_message_bytes.decode('utf-8', errors='ignore'))

            # Analyze email structure for potential issues
            result['structure_analysis'] = self.analyze_email_structure(
                original_message_bytes, cleaned_message_bytes, message
            )

            # ARC verification runs independently of DKIM and is recorded
            # regardless of DKIM outcome. It's the only meaningful signal we
            # have on messages that have been mutated by intermediaries
            # (e.g., Outlook's HTML normalization).
            arc_result = self.verify_arc_with_library(cleaned_message_bytes, file_path.name)
            result['arc'] = arc_result
            self._record_arc_stats(arc_result)

            # Extract DKIM signatures
            dkim_headers = self.extract_dkim_headers(message)
            if not dkim_headers:
                # Check Authentication-Results headers
                auth_results = self.analyze_authentication_results(message)
                if auth_results:
                    result['authentication_results'] = auth_results
                    result['overall_status'] = 'no_dkim_signature'
                self.stats['no_dkim'] += 1
                return result
            
            self.stats['emails_with_dkim'] += 1
            result['overall_status'] = 'has_dkim'
            
            if len(dkim_headers) > 1:
                self.stats['multiple_signatures'] += 1
            
            has_valid_signature = False
            
            # Verify each DKIM signature
            for i, dkim_header in enumerate(dkim_headers):
                self.log(f"Processing DKIM signature {i+1}/{len(dkim_headers)}")
                
                try:
                    # Parse DKIM signature
                    dkim_params = self.parse_dkim_signature(dkim_header)
                    result['dkim_signatures'].append({
                        'index': i + 1,
                        'domain': dkim_params.get('d', 'unknown'),
                        'selector': dkim_params.get('s', 'unknown'),
                        'algorithm': dkim_params.get('a', 'unknown'),
                        'headers': dkim_params.get('h', 'unknown'),
                        'raw_header': dkim_header[:100] + '...' if len(dkim_header) > 100 else dkim_header
                    })
                    
                    valid, message_text, diagnosis = self.verify_dkim_with_library(
                        cleaned_message_bytes, file_path.name, idx=i)
                    verification_method = "dkimpy library (full verification)"
                    if was_cleaned:
                        verification_method += " - Gmail headers cleaned"

                    # In offline-only mode, attribute a failure to the exact
                    # reason the key was missing (or that the key was present
                    # but verification still failed — the most informative
                    # case, e.g. body mutated by an intermediary).
                    offline_reason = None
                    if self.offline_only and not valid:
                        d = dkim_params.get('d', 'unknown')
                        s = dkim_params.get('s', 'unknown')
                        outcome = self._lookup_outcomes.get((d, s))
                        if outcome == 'hit':
                            offline_reason = 'OFFLINE-KEY-MATCHED-VERIFY-FAILED'
                            self.stats['offline_key_matched_verify_failed'] += 1
                            # A cached "hit" can itself be a revoked/empty key,
                            # so defer to the diagnosis rather than assuming the
                            # body was altered — body_hash_match tells the truth.
                            message_text = (f"key {d}:{s} present in database but verification "
                                            f"failed — {diagnosis['message']}")
                        elif outcome in ('OFFLINE-NO-DOMAIN', 'OFFLINE-NO-KEY'):
                            offline_reason = outcome
                            if outcome == 'OFFLINE-NO-DOMAIN':
                                message_text = (f"offline-only: no candidate key in database "
                                                f"for domain {d}")
                            else:
                                message_text = (f"offline-only: database has no key for "
                                                f"{d}:{s}")

                    detail = {
                        'signature_index': i + 1,
                        'domain': dkim_params.get('d', 'unknown'),
                        'valid': valid,
                        'message': message_text,
                        'method': verification_method,
                        'classification': diagnosis.get('classification'),
                        'body_hash_match': diagnosis.get('body_hash_match'),
                        'key_status': diagnosis.get('key_status'),
                    }
                    if offline_reason:
                        detail['offline_reason'] = offline_reason
                    result['verification_details'].append(detail)

                    if valid:
                        has_valid_signature = True
                        self.log(f"✓ Valid DKIM signature for domain: {dkim_params.get('d', 'unknown')}")
                    else:
                        self.log(f"✗ Invalid DKIM signature: {message_text}")
                        
                except Exception as e:
                    result['verification_details'].append({
                        'signature_index': i + 1,
                        'valid': False,
                        'message': f"Error processing signature: {str(e)}",
                        'method': 'error'
                    })
                    self.stats['verification_errors'] += 1
            
            # Set overall status
            if has_valid_signature:
                result['overall_status'] = 'valid_dkim'
                self.stats['valid_dkim'] += 1
            else:
                result['overall_status'] = 'invalid_dkim'
                self.stats['invalid_dkim'] += 1

                # File-level offline reason: pick the most informative across
                # per-signature reasons. KEY-MATCHED-VERIFY-FAILED beats
                # NO-KEY which beats NO-DOMAIN. (If any signature's key was
                # found and merely failed crypto, that's the headline.)
                if self.offline_only:
                    priority = {
                        'OFFLINE-KEY-MATCHED-VERIFY-FAILED': 3,
                        'OFFLINE-NO-KEY': 2,
                        'OFFLINE-NO-DOMAIN': 1,
                    }
                    best = None
                    best_rank = 0
                    for detail in result['verification_details']:
                        r = detail.get('offline_reason')
                        if r and priority.get(r, 0) > best_rank:
                            best = r
                            best_rank = priority[r]
                    result['offline_failure_reason'] = best

            # Microsoft fix attempt — only when DKIM failed and the user
            # opted in. Uses the first DKIM signature's bh= as the oracle.
            if (self.attempt_fix
                    and not has_valid_signature
                    and dkim_headers):
                first_sig_params = self.parse_dkim_signature(dkim_headers[0])
                result['msoft_fix'] = self.attempt_microsoft_fix(
                    cleaned_message_bytes, file_path, first_sig_params, arc_result
                )

        except Exception as e:
            result['overall_status'] = 'error'
            result['error'] = str(e)
            self.stats['verification_errors'] += 1
            self.log(f"Error processing {file_path}: {e}")

        return result
    
    def scan_paths(self, paths):
        """Verify an explicit list of .eml files, in the order given.

        The single place that counts files and drives the per-file loop, so
        every entry point -- a directory, a glob, a list of names -- reaches
        verification and the statistics the same way.
        """
        paths = [Path(p) for p in paths]
        if not paths:
            print("No .eml files to process.", file=self.console)
            return

        self._multi_dir = len({str(p.parent.resolve()) for p in paths}) > 1
        self.stats['total_files'] = len(paths)
        print(f"Found {len(paths)} .eml files to process...", file=self.console)

        for i, file_path in enumerate(paths, 1):
            if i % 50 == 0 or self.verbose:
                print(f"Processing {i}/{len(paths)}: {file_path.name}", file=self.console)

            result = self.verify_email_file(file_path)
            self.results.append(result)

    def scan_directory(self, directory):
        """Verify every .eml file directly inside directory."""
        directory = Path(directory)
        if not directory.exists():
            raise FileNotFoundError(f"Directory not found: {directory}")

        eml_files = sorted(directory.glob("*.eml"))
        if not eml_files:
            print(f"No .eml files found in {directory}", file=self.console)
            return

        self.scan_paths(eml_files)
    
    def print_report(self, output_file=None, echo=True):
        """Print DKIM verification report.

        With echo=False the report is still written to output_file (if given)
        but not echoed to the console -- used when JSON owns stdout.
        """
        report_lines = []
        
        # Summary
        report_lines.append("=" * 60)
        report_lines.append("DKIM SIGNATURE VERIFICATION REPORT")
        report_lines.append("=" * 60)
        report_lines.append(f"Total emails read/checked: {self.stats['total_files']}")
        report_lines.append(f"Emails with valid DKIM signatures: {self.stats['valid_dkim']}")
        report_lines.append(f"Emails with invalid DKIM signatures: {self.stats['invalid_dkim']}")
        report_lines.append(f"Emails without DKIM signatures: {self.stats['no_dkim']}")
        report_lines.append(f"Emails with multiple signatures: {self.stats['multiple_signatures']}")
        report_lines.append(f"Verification errors: {self.stats['verification_errors']}")

        # ARC summary — separate axis from DKIM; reported on every email
        report_lines.append("")
        report_lines.append("ARC CHAIN VERIFICATION:")
        report_lines.append("-" * 30)
        report_lines.append(f"ARC pass (full chain validates): {self.stats['arc_pass']}")
        report_lines.append(
            f"ARC partial (seal chain valid, body not provable): {self.stats['arc_partial']}"
        )
        report_lines.append(f"ARC fail (chain broken): {self.stats['arc_fail']}")
        report_lines.append(f"ARC none (no ARC headers): {self.stats['arc_none']}")
        if self.stats['arc_error']:
            report_lines.append(f"ARC errors: {self.stats['arc_error']}")

        # Microsoft fix summary — only rendered when the flag was enabled
        if self.attempt_fix:
            report_lines.append("")
            mode_suffix = ' + --replace (in-place)' if self.replace_original else ''
            report_lines.append(f"MICROSOFT FIX ATTEMPTS (--attempt-fix{mode_suffix}):")
            report_lines.append("-" * 30)
            report_lines.append(f"Reconstructed via Phase 1 (raw meta-strip): {self.stats['msoft_fix_succeeded_phase1']}")
            report_lines.append(f"Reconstructed via Phase 2 (QP re-encode):   {self.stats['msoft_fix_succeeded_phase2']}")
            report_lines.append(f"Failed (no reconstruction matched bh=):     {self.stats['msoft_fix_failed']}")
            report_lines.append(f"Skipped — no Microsoft transit detected:    {self.stats['msoft_fix_skipped_no_msoft']}")
            report_lines.append(f"Skipped — no meta-tag injection found:      {self.stats['msoft_fix_skipped_no_meta']}")

        # Key caching statistics (always present — DB is always active)
        report_lines.append("")
        report_lines.append("KEY CACHING STATISTICS:")
        report_lines.append("-" * 30)
        report_lines.append(f"Key database file: {self.key_database_file}")
        report_lines.append(f"Keys loaded from database: {self.stats['keys_loaded']}")
        report_lines.append(f"New keys saved to database: {self.stats['keys_saved']}")
        report_lines.append(f"Cache hits: {self.stats['cache_hits']}")
        report_lines.append(f"Cache misses: {self.stats['cache_misses']}")
        total_lookups = self.stats['cache_hits'] + self.stats['cache_misses']
        if total_lookups > 0:
            hit_rate = (self.stats['cache_hits'] / total_lookups) * 100
            report_lines.append(f"Cache hit rate: {hit_rate:.1f}%")
        report_lines.append(f"Total keys in database: {len(self.key_database)}")
        if self.stats.get('keys_overwritten'):
            report_lines.append(f"Keys overwritten (--overwrite-keys): {self.stats['keys_overwritten']}")

        # Offline-only diagnostic breakdown (only meaningful in that mode).
        if self.offline_only:
            report_lines.append("")
            report_lines.append("OFFLINE-ONLY FAILURE BREAKDOWN:")
            report_lines.append("-" * 30)
            report_lines.append(f"Signatures with no candidate key for domain (NO-DOMAIN): {self.stats['offline_no_domain']}")
            report_lines.append(f"Signatures with no key for this selector (NO-KEY):       {self.stats['offline_no_key']}")
            report_lines.append(f"Signatures with key matched but verify failed:           {self.stats['offline_key_matched_verify_failed']}")
        
        if self.stats['total_files'] > 0:
            valid_rate = (self.stats['valid_dkim'] / self.stats['total_files']) * 100
            report_lines.append(f"Valid DKIM rate: {valid_rate:.1f}% of all emails")
        
        if self.stats['emails_with_dkim'] > 0:
            success_rate = (self.stats['valid_dkim'] / self.stats['emails_with_dkim']) * 100
            report_lines.append(f"DKIM success rate: {success_rate:.1f}% of emails with DKIM")
        
        report_lines.append("")
        
        # Key database details
        if (self.verbose or output_file) and self.key_database:
            report_lines.append("KEY DATABASE DETAILS:")
            report_lines.append("-" * 40)
            for cache_key, key_info in sorted(self.key_database.items()):
                if not isinstance(key_info, dict):
                    key_info = {}
                status = key_info.get('status') or 'unknown'
                retrieved = str(key_info.get('retrieved') or '')[:19]
                used_by = key_info.get('used_by_files') or []
                if not isinstance(used_by, (list, tuple, set)):
                    used_by = [used_by]
                roles = key_info.get('roles') or ['dkim']
                if not isinstance(roles, (list, tuple, set)):
                    roles = [roles]
                parsed_key = key_info.get('parsed_key') or {}
                if not isinstance(parsed_key, dict):
                    parsed_key = {}
                report_lines.append(f"Key: {cache_key}")
                report_lines.append(f"  DNS Query: {key_info.get('dns_query') or '(not recorded)'}")
                report_lines.append(f"  Status: {status}")
                report_lines.append(f"  Retrieved: {retrieved or '(not recorded)'}")
                report_lines.append(f"  Used by {len(used_by)} files")
                report_lines.append(f"  Roles: {', '.join(str(r) for r in roles)}")
                if parsed_key.get('k'):
                    report_lines.append(f"  Key type: {parsed_key['k']}")
                if status != 'success':
                    report_lines.append(f"  Issue: {status}")
                report_lines.append("")
        
        # Detailed results
        if self.verbose or output_file:
            report_lines.append("DETAILED RESULTS:")
            report_lines.append("-" * 40)
            
            for result in self.results:
                report_lines.append(f"File: {self._display_name(result)}")
                report_lines.append(f"Status: {result['overall_status'].upper()}")
                
                if result['dkim_signatures']:
                    report_lines.append(f"DKIM signatures found: {len(result['dkim_signatures'])}")
                    
                    for sig in result['dkim_signatures']:
                        report_lines.append(f"  Signature {sig['index']}: domain={sig['domain']}, selector={sig['selector']}")
                    
                    for verification in result['verification_details']:
                        status = "✓ VALID" if verification['valid'] else "✗ INVALID"
                        report_lines.append(f"  Verification {verification['signature_index']}: {status}")
                        report_lines.append(f"    Domain: {verification.get('domain', 'unknown')}")
                        report_lines.append(f"    Method: {verification['method']}")
                        if not verification['valid'] and verification.get('classification'):
                            report_lines.append(f"    Cause: {verification['classification']}")
                            bhm = verification.get('body_hash_match')
                            if bhm is not None:
                                report_lines.append(
                                    f"    Body integrity: {'INTACT (body hash matches signed value)' if bhm else 'ALTERED (body hash mismatch)'}"
                                )
                            ks = verification.get('key_status')
                            if ks and ks != 'unknown':
                                report_lines.append(f"    Public key in DNS: {ks}")
                        report_lines.append(f"    Result: {verification['message']}")
                
                # ARC detail — always rendered, since ARC runs on every email
                arc = result.get('arc') or {}
                if arc:
                    eff = arc.get('effective_status', 'error')
                    cv = arc.get('cv', 'error')
                    headline_tail = {
                        'pass':    'full chain validates',
                        'partial': 'seal chain valid, body integrity not provable',
                        'fail':    'chain broken',
                        'none':    'no ARC headers',
                        'error':   'verification error',
                    }.get(eff, '')
                    report_lines.append(f"ARC: {eff.upper()} — {headline_tail} (cv={cv})")
                    if arc.get('reason') and eff != 'pass':
                        report_lines.append(f"  Reason: {arc['reason']}")

                    for claim in arc.get('trusted_assertions', []):
                        report_lines.append(
                            f"  Trusted assertion (signed by {claim['signer']}, i={claim['instance']}): "
                            f"{claim['claim']}"
                        )

                    for inst in arc.get('instances', []):
                        report_lines.append(
                            f"  i={inst.get('instance')}: "
                            f"AS={inst.get('as_domain')}/{inst.get('as_selector')} "
                            f"valid={inst.get('as_valid')}, "
                            f"AMS={inst.get('ams_domain')}/{inst.get('ams_selector')} "
                            f"valid={inst.get('ams_valid')}, "
                            f"cv={inst.get('cv')}"
                        )

                # Microsoft fix detail
                msoft = result.get('msoft_fix')
                if msoft:
                    if msoft.get('succeeded'):
                        report_lines.append(f"Microsoft fix: SUCCESS — {msoft['message']}")
                    elif msoft.get('skipped_reason'):
                        report_lines.append(f"Microsoft fix: SKIPPED — {msoft['skipped_reason']}")
                    else:
                        report_lines.append(f"Microsoft fix: FAILED — {msoft['message']}")
                    if msoft.get('phases_attempted'):
                        report_lines.append(f"  Phases tried: {', '.join(msoft['phases_attempted'])}")
                    for t in msoft.get('transformations_applied', []):
                        report_lines.append(f"  Applied: {t}")

                if result['authentication_results']:
                    report_lines.append("Authentication-Results headers found:")
                    for auth in result['authentication_results']:
                        report_lines.append(f"  {auth[:100]}...")

                # Structure analysis
                if result['structure_analysis']:
                    analysis = result['structure_analysis']
                    report_lines.append("Email Structure Analysis:")
                    report_lines.append(f"  Line endings: {analysis['line_endings']}")
                    
                    if analysis.get('gmail_headers_removed'):
                        report_lines.append(f"  Gmail headers removed: {analysis['bytes_removed']} bytes")
                    
                    if analysis['has_extra_headers']:
                        report_lines.append(f"  Extra headers found: {len(analysis['extra_headers'])}")
                        for header in analysis['extra_headers'][:3]:  # Show first 3
                            report_lines.append(f"    {header}")
                        if len(analysis['extra_headers']) > 3:
                            report_lines.append(f"    ... and {len(analysis['extra_headers']) - 3} more")
                
                if 'error' in result:
                    report_lines.append(f"Error: {result['error']}")
                
                report_lines.append("")
        
        # Common issues analysis
        if self.results:
            line_ending_stats = {}
            extra_header_count = 0
            gmail_cleaned_count = 0
            total_bytes_removed = 0
            
            for result in self.results:
                analysis = result.get('structure_analysis', {})
                line_ending = analysis.get('line_endings', 'unknown')
                line_ending_stats[line_ending] = line_ending_stats.get(line_ending, 0) + 1
                
                if analysis.get('has_extra_headers'):
                    extra_header_count += 1
                    
                if analysis.get('gmail_headers_removed'):
                    gmail_cleaned_count += 1
                    total_bytes_removed += analysis.get('bytes_removed', 0)
            
            report_lines.append("COMMON ISSUES DETECTED:")
            report_lines.append("-" * 40)
            report_lines.append("Line ending distribution:")
            for ending, count in line_ending_stats.items():
                percentage = (count / len(self.results)) * 100
                report_lines.append(f"  {ending}: {count} files ({percentage:.1f}%)")
            
            if gmail_cleaned_count > 0:
                percentage = (gmail_cleaned_count / len(self.results)) * 100
                avg_bytes = total_bytes_removed / gmail_cleaned_count if gmail_cleaned_count > 0 else 0
                report_lines.append(f"Gmail headers cleaned: {gmail_cleaned_count} files ({percentage:.1f}%)")
                report_lines.append(f"  Average bytes removed: {avg_bytes:.0f}")
            
            if extra_header_count > 0:
                percentage = (extra_header_count / len(self.results)) * 100
                report_lines.append(f"Files with remaining extra headers: {extra_header_count} ({percentage:.1f}%)")
            
            report_lines.append("")
            
            # Recommendations
            report_lines.append("RECOMMENDATIONS:")
            report_lines.append("-" * 40)
            if gmail_cleaned_count > 0:
                report_lines.append("✓ Gmail export headers automatically cleaned")
            if line_ending_stats.get('mixed', 0) > 0 or line_ending_stats.get('LF', 0) > 0:
                report_lines.append("• Mixed or LF-only line endings detected - DKIM signs CRLF, so check how the mailbox was extracted")
            if extra_header_count > 0:
                report_lines.append("• Extra headers still detected after cleaning")
            if self.stats['valid_dkim'] > self.stats['invalid_dkim']:
                report_lines.append("✓ Good DKIM verification rate - Gmail header cleaning appears successful")
            elif self.stats['invalid_dkim'] > self.stats['valid_dkim'] and gmail_cleaned_count > 0:
                report_lines.append("• DKIM failures persist after Gmail header cleaning - may be key expiration or other issues")
            report_lines.append("")
        
        # Statistics by domain
        if self.results:
            domain_stats = {}
            for result in self.results:
                for sig in result.get('dkim_signatures', []):
                    domain = sig['domain']
                    if domain not in domain_stats:
                        domain_stats[domain] = {'total': 0, 'valid': 0}
                    domain_stats[domain]['total'] += 1
                    
                    # Check if this signature was valid
                    for verification in result.get('verification_details', []):
                        if (verification['signature_index'] == sig['index'] and 
                            verification.get('domain') == domain and verification['valid']):
                            domain_stats[domain]['valid'] += 1
                            break
            
            # Enhance per-domain stats: count fix-recovered emails for the
            # signing domain so the percentages reflect *effective* DKIM
            # verifiability (natural + recovered).
            if self.attempt_fix:
                for result in self.results:
                    msoft = result.get('msoft_fix') or {}
                    if not msoft.get('succeeded'):
                        continue
                    for sig in result.get('dkim_signatures', []):
                        domain = sig['domain']
                        if domain in domain_stats:
                            domain_stats[domain].setdefault('fixed', 0)
                            domain_stats[domain]['fixed'] += 1

            if domain_stats:
                header = "DKIM STATISTICS BY DOMAIN"
                if self.attempt_fix:
                    header += " (includes fix recoveries)"
                header += ":"
                report_lines.append(header)
                report_lines.append("-" * 40)
                for domain, stats in sorted(domain_stats.items()):
                    fixed = stats.get('fixed', 0)
                    effective_valid = stats['valid'] + fixed
                    rate = (effective_valid / stats['total']) * 100 if stats['total'] > 0 else 0
                    suffix = f"  [{fixed} via fix]" if fixed else ""
                    report_lines.append(
                        f"{domain}: {effective_valid}/{stats['total']} ({rate:.1f}%){suffix}"
                    )
                report_lines.append("")

        # Final bottom-line summary — last thing the user sees so the headline
        # numbers are visible without sifting through the verbose detail above.
        total = self.stats['total_files']
        if total > 0:
            natural_valid = self.stats['valid_dkim']
            fix_recovered = (
                self.stats['msoft_fix_succeeded_phase1']
                + self.stats['msoft_fix_succeeded_phase2']
            )
            no_dkim = self.stats['no_dkim']

            def pct(n):
                return f"{(n / total) * 100:.1f}%"

            # Failure-cause breakdown — explains *why* failures occurred so an
            # expected outcome (the signer rotated its key out of DNS, common
            # for any message older than the rotation interval) isn't read as
            # tampering. body_hash_match is a file-level fact (all signatures
            # cover the same body), so the most informative per-signature
            # classification represents the email. BODY_ALTERED ranks highest
            # so genuine content modification is never masked by a key issue.
            cause_rank = [
                ('BODY_ALTERED',                  'Body altered after signing (content modified)'),
                ('SIGNATURE_INVALID_BODY_INTACT', 'Body intact; signature unverifiable vs current key (likely key rotation)'),
                ('KEY_REVOKED',                   'Signing key revoked/rotated out of DNS (expected for older mail)'),
                ('KEY_ABSENT',                    'No public key in DNS for this selector (rotated out/unresolvable)'),
            ]
            rank_index = {code: i for i, (code, _) in enumerate(cause_rank)}
            cause_counts = {}
            for r in self.results:
                if r.get('overall_status') != 'invalid_dkim':
                    continue
                best_code, best_i = 'OTHER', len(cause_rank)
                for det in r.get('verification_details', []):
                    code = det.get('classification')
                    idx = rank_index.get(code, len(cause_rank))
                    if idx < best_i:
                        best_i, best_code = idx, code
                cause_counts[best_code] = cause_counts.get(best_code, 0) + 1
            if cause_counts:
                report_lines.append("=" * 60)
                report_lines.append("DKIM FAILURE BREAKDOWN (by email)")
                report_lines.append("=" * 60)
                for code, label in cause_rank:
                    if cause_counts.get(code):
                        report_lines.append(f"  {cause_counts[code]:>4}  {label}")
                if cause_counts.get('OTHER'):
                    report_lines.append(f"  {cause_counts['OTHER']:>4}  Other (verification/parse error)")
                report_lines.append("")
                report_lines.append("  Note: revoked/rotated keys and body-intact signature")
                report_lines.append("  failures are NOT content tampering — the message body is")
                report_lines.append("  byte-intact; the key needed to re-verify is simply gone.")
                report_lines.append("  ARC (above) preserves the original verdict in these cases.")
                report_lines.append("")

            report_lines.append("=" * 60)
            report_lines.append("OVERALL VERIFICATION SUMMARY")
            report_lines.append("=" * 60)
            if self.attempt_fix:
                total_verifiable = natural_valid + fix_recovered
                remaining_failed = self.stats['invalid_dkim'] - fix_recovered
                report_lines.append(f"DKIM verified naturally (no fix needed): {natural_valid:>4} / {total} ({pct(natural_valid)})")
                report_lines.append(f"DKIM verified after fix:                 {fix_recovered:>4} / {total} ({pct(fix_recovered)})")
                if no_dkim:
                    report_lines.append(f"No DKIM signature present:               {no_dkim:>4} / {total} ({pct(no_dkim)})")
                report_lines.append("-" * 60)
                report_lines.append(f"Total DKIM-verifiable:                   {total_verifiable:>4} / {total} ({pct(total_verifiable)})")
                report_lines.append(f"Could not be verified or fixed:          {remaining_failed:>4} / {total} ({pct(remaining_failed)})")
            else:
                invalid = self.stats['invalid_dkim']
                report_lines.append(f"DKIM verified:                           {natural_valid:>4} / {total} ({pct(natural_valid)})")
                if no_dkim:
                    report_lines.append(f"No DKIM signature present:               {no_dkim:>4} / {total} ({pct(no_dkim)})")
                report_lines.append(f"DKIM failed:                             {invalid:>4} / {total} ({pct(invalid)})")
                if invalid:
                    report_lines.append("")
                    report_lines.append("(Tip: try --attempt-fix to reverse known intermediary body mutations.)")
            report_lines.append("")

        # Print to console
        if echo:
            for line in report_lines:
                print(line, file=self.console)
        
        # Write to file if specified
        if output_file:
            with open(output_file, 'w', encoding='utf-8') as f:
                f.write('\n'.join(report_lines))
            print(f"Report saved to: {output_file}", file=self.console)

    def _display_name(self, result):
        """How to name a file in the report.

        A bare filename reads best, but stops identifying anything once the
        run spans directories -- two folders can each hold a message.eml.
        """
        if not self._multi_dir:
            return result['file']
        path = Path(result['path'])
        try:
            return str(path.relative_to(Path.cwd()))
        except ValueError:
            return str(path)

    def json_report(self):
        """Return the full run as a JSON-serializable dict.

        Carries the same facts as print_report, minus the prose: every
        per-file result dict verify_email_file built (DKIM verdicts with
        their failure classification, ARC instances, fix attempts) plus the
        run-level stats and the options that produced them.
        """
        return {
            'schema_version': JSON_SCHEMA_VERSION,
            'generated': datetime.now(timezone.utc).isoformat(),
            'options': {
                'key_database': str(self.key_database_file),
                'attempt_fix': self.attempt_fix,
                'replace_original': self.replace_original,
                'offline_only': self.offline_only,
                'overwrite_keys': self.overwrite_keys,
            },
            'stats': self.stats,
            'results': self.results,
        }


def _percent(value):
    """argparse type for a 0-100 percentage."""
    try:
        percent = float(value)
    except ValueError:
        raise argparse.ArgumentTypeError(f"not a number: {value!r}")
    if not 0 <= percent <= 100:
        raise argparse.ArgumentTypeError(f"must be between 0 and 100, got {value}")
    return percent


def main(argv=None):
    # The help text, the report's verdict glyphs and message headers all carry
    # characters a legacy console code page cannot encode, and an encode error
    # raised mid-run aborts it -- losing the report, the key database save and
    # the JSON write. This runs before the parser so --help is covered too.
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding='utf-8', errors='replace')
        except (AttributeError, OSError):
            pass

    parser = argparse.ArgumentParser(description='Verify DKIM signatures in extracted .eml files')
    parser.add_argument('specs', nargs='*', default=[], metavar='SPEC',
                        help='Files to verify: a filename, a glob such as "mail*.eml", '
                             'or a directory (meaning every *.eml directly '
                             'inside it). Repeatable, so several names, patterns and '
                             'directories can be mixed in one run. Defaults to *.eml in '
                             'the current directory. Quote globs so the shell does not '
                             'expand them.')
    parser.add_argument('--recurse', action='store_true',
                        help="Match each spec's pattern in its directory and every "
                             'directory below it.')
    parser.add_argument('--include-fixed', action='store_true',
                        help='Include the .fixed.eml sidecars written by --attempt-fix. '
                             'They are skipped by default so a later sweep of *.eml does '
                             "not re-verify this tool's own output as though it were "
                             'another delivered message; a sidecar named explicitly is '
                             'always verified.')
    parser.add_argument('--verbose', '-v', action='store_true', help='Verbose output')
    parser.add_argument('--output', '-o', help='Output report to file')
    parser.add_argument('--key-database', default='./key-database.json',
                        help='JSON file to cache DKIM keys. Always active; defaults to '
                             './key-database.json in the current directory. Created on '
                             'first save if it does not exist. On save, any existing file '
                             'is rotated to <path>.bak (overwriting any prior .bak).')
    parser.add_argument('--single-file', action='append', metavar='FILE',
                        help='Deprecated: name the file as a positional SPEC instead. '
                             'Still accepted, and repeatable; each FILE is added to the '
                             'files to verify.')
    parser.add_argument('--json', dest='json_path', metavar='PATH',
                        help='Also emit the complete per-file results as JSON to PATH, '
                             "or to stdout with '-'. Carries the same facts as the text "
                             'report in machine-readable form: per file, the DKIM verdict '
                             'for every signature with its failure classification, the ARC '
                             'chain detail, any fix attempt, plus run-level stats. With '
                             "'-', stdout carries only the JSON: progress messages move to "
                             'stderr and the text report is suppressed unless --verbose or '
                             '--output asks for it. The key database is a key cache, not a '
                             'results log, so this is the only structured record of '
                             'verdicts.')
    parser.add_argument('--attempt-fix', action='store_true',
                        help='When DKIM fails, try to reverse known intermediary body '
                             'mutations and write <name>.fixed.eml alongside the original '
                             'if the reconstructed body matches the signed bh=. Currently '
                             "reverses Microsoft Exchange Online's <meta> injection (Phase "
                             '1 raw-byte strip for non-QP HTML, Phase 2 QP-aware '
                             'decode/strip/re-encode for QP-encoded HTML, plus HTML entity '
                             "reversals like &nbsp; → U+00A0). A .fixed.eml is only ever "
                             'written when the body hashes byte-exactly to the signed bh=.')
    parser.add_argument('--replace', action='store_true',
                        help='With --attempt-fix: replace the original .eml file in place '
                             'with the reconstructed bytes instead of writing a separate '
                             '<name>.fixed.eml sidecar. Only acts when reconstruction '
                             'succeeds (DKIM bh= match + full DKIM verify). DESTRUCTIVE: '
                             'the Microsoft-mutated copy on disk is overwritten by the '
                             'bit-exact original signed body. Requires --attempt-fix.')
    parser.add_argument('--offline-only', action='store_true',
                        help='Never perform DNS lookups. Verify only against keys already '
                             'in --key-database. Per-signature failures are categorized as '
                             'NO-DOMAIN (no candidate key for the signing domain), NO-KEY '
                             '(have keys for the domain but not for this selector), or '
                             'KEY-MATCHED-VERIFY-FAILED (key in cache but signature failed; '
                             'usually indicates body was altered after signing).')
    parser.add_argument('--overwrite-keys', action='store_true',
                        help='Allow overwriting existing keys in --key-database with '
                             'fresh DNS results. Off by default (key data is preserved '
                             'once stored, since it may no longer be retrievable). With '
                             'this flag, DNS is queried even when a usable cached key '
                             'exists, and the cached entry is replaced. Incompatible '
                             'with --offline-only.')

    parser.add_argument('--version', action='version', version=f'%(prog)s {VERSION}')
    parser.add_argument('--fail-under', type=_percent, default=None, metavar='PERCENT',
                        help='Exit with status 3 when fewer than PERCENT of the scanned '
                             'files verify. The denominator is every file scanned, so '
                             'unsigned mail counts against the rate; useful as a gate on '
                             'a known-good mailbox export.')

    args = parser.parse_args(argv)

    # With JSON on stdout, stdout belongs to the JSON alone; everything a human
    # reads moves to stderr so a consumer can parse stdout unconditionally.
    json_to_stdout = args.json_path == '-'
    console = sys.stderr if json_to_stdout else sys.stdout

    if args.replace and not args.attempt_fix:
        parser.error('--replace requires --attempt-fix')
    if args.offline_only and args.overwrite_keys:
        parser.error('--offline-only and --overwrite-keys are incompatible '
                     '(one says "no DNS", the other says "DNS and replace")')
    
    # Run verification
    verifier = DKIMVerifier(
        verbose=args.verbose,
        key_database_file=args.key_database,
        attempt_fix=args.attempt_fix,
        replace_original=args.replace,
        offline_only=args.offline_only,
        overwrite_keys=args.overwrite_keys,
        console=console,
    )
    try:
        specs = list(args.specs) + list(args.single_file or [])
        if not specs:
            specs = [DEFAULT_SPEC]

        paths, spec_warnings = expand_specs(specs, recurse=args.recurse,
                                            include_fixed=args.include_fixed)
        for warning in spec_warnings:
            print(f"Warning: {warning}", file=console)

        verifier.scan_paths(paths)
        
        verifier.print_report(args.output,
                              echo=not json_to_stdout or args.verbose)

        if args.json_path:
            payload = json.dumps(verifier.json_report(), indent=2,
                                 default=_json_default, ensure_ascii=False)
            if json_to_stdout:
                sys.stdout.write(payload + '\n')
            else:
                with open(args.json_path, 'w', encoding='utf-8') as f:
                    f.write(payload + '\n')
                print(f"JSON results saved to: {args.json_path}", file=console)
        
        # Save key database if specified
        if args.key_database:
            verifier.save_key_database()

        # Optional CI gate. Runs after the report, the JSON payload and the key
        # database are written, so a failing run still leaves its evidence.
        if args.fail_under is not None:
            total = verifier.stats['total_files']
            if not total:
                print(f"--fail-under {args.fail_under:g}: no files were verified",
                      file=console)
                sys.exit(3)
            verified_rate = verifier.stats['valid_dkim'] / total * 100
            if verified_rate < args.fail_under:
                print(f"--fail-under {args.fail_under:g}: only {verified_rate:.1f}% of "
                      f"{total} files verified ({verifier.stats['valid_dkim']} passed)",
                      file=console)
                sys.exit(3)

        # A high failure rate only points at extraction problems when failures
        # are NOT explained by unavailable keys. Revoked/rotated keys and
        # body-intact signature failures are expected for older mail and have
        # nothing to do with how the .eml was extracted — counting them here
        # would send the user chasing a non-existent extraction bug. So only
        # consider failures whose body hash actually mismatches (or that errored
        # out) as extraction-suspicious.
        extraction_suspicious = 0
        for r in verifier.results:
            if r.get('overall_status') != 'invalid_dkim':
                continue
            codes = [d.get('classification') for d in r.get('verification_details', [])]
            if any(c in ('BODY_ALTERED', 'UNKNOWN', None) for c in codes) and not any(
                    c in ('KEY_REVOKED', 'KEY_ABSENT', 'SIGNATURE_INVALID_BODY_INTACT') for c in codes):
                extraction_suspicious += 1

        if extraction_suspicious > 5:
            print("\n" + "="*60, file=console)
            print("HIGH DKIM FAILURE RATE DETECTED!", file=console)
            print("="*60, file=console)
            print("Several emails failed with a body-hash mismatch, which often", file=console)
            print("indicates an extraction/line-ending problem. To test:", file=console)
            print("1. Manually extract one email from your original mbox:", file=console)
            print("   formail -1 < your.mbox > test_manual.eml", file=console)
            print("2. Test this single file:", file=console)
            print(f"   python {sys.argv[0]} --single-file test_manual.eml --verbose", file=console)
            print("3. Compare results to identify extraction issues", file=console)
            
    except Exception as e:
        print(f"Error: {e}", file=console)
        sys.exit(1)

if __name__ == "__main__":
    main()