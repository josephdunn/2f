#!/usr/bin/env python3
"""Terminal OTP viewer.

Usage: otp.py [EXPORT [SEARCH...]]   (default: newest aegis-export*.json in cwd)

SEARCH, if given, is the starting filter, as if typed after startup.

Reads Aegis JSON exports (plain or encrypted), 2FAS .2fas/.json backups (plain or
encrypted), and text files of otpauth:// or Google Authenticator
otpauth-migration:// URIs, one per line. Encrypted exports prompt for the password
and need the `cryptography` package.

Type to filter (case-insensitive), Backspace edits, Esc clears the filter.
Up/Down/PgUp/PgDn/Home/End scroll. q (with an empty filter) or Ctrl-C quits.
"""

import base64
import binascii
import curses
import getpass
import hashlib
import hmac
import json
import struct
import sys
import time
import urllib.parse
from collections import Counter
from collections.abc import Callable, Iterator
from dataclasses import dataclass
from functools import cached_property
from pathlib import Path

STEAM_CHARS = "23456789BCDFGHJKMNPQRTVWXY"
HASHES = {"sha1", "sha256", "sha512", "md5"}
TICK_MS = 250


class LoadError(Exception):
    """User-facing problem with an export file. Messages never include secrets."""


@dataclass(frozen=True)
class Entry:
    issuer: str
    name: str
    kind: str  # "totp", "steam", "hotp"; anything else is unsupported
    key: bytes | None  # None when the secret is missing or not valid base32
    algo: str = "sha1"
    digits: int = 6
    period: int = 30
    counter: int = 0

    @cached_property
    def label(self) -> str:
        if self.issuer and self.name:
            return f"{self.issuer} ({self.name})"
        return self.issuer or self.name or "?"

    @cached_property
    def search(self) -> str:
        return self.label.casefold()

    def otp(self, now: float) -> str:
        """Raw code at `now`; ValueError with a short display reason if impossible."""
        if self.key is None:
            raise ValueError("bad secret")
        if self.algo not in HASHES:
            raise ValueError(f"{self.algo}?")
        if self.kind in ("totp", "steam"):
            counter = int(now) // self.period
        elif self.kind == "hotp":
            counter = self.counter
        else:
            raise ValueError(f"{self.kind}?")
        mac = hmac.new(self.key, struct.pack(">Q", counter), self.algo).digest()
        off = mac[-1] & 0x0F
        n = struct.unpack(">I", mac[off : off + 4])[0] & 0x7FFFFFFF
        if self.kind == "steam":
            chars = []
            for _ in range(5):
                n, r = divmod(n, len(STEAM_CHARS))
                chars.append(STEAM_CHARS[r])
            return "".join(chars)
        return str(n % 10**self.digits).zfill(self.digits)

    def code(self, now: float) -> str:
        """Code formatted for display, or the reason there is none."""
        try:
            code = self.otp(now)
        except ValueError as e:
            return str(e)
        if self.kind == "steam":
            return code
        half = (len(code) + 1) // 2
        return f"{code[:half]} {code[half:]}"


def make_entry(issuer, name, kind, key, algo=None, digits=None, period=None, counter=None) -> Entry:
    """Build an Entry from loosely typed export fields; None/empty means default."""
    return Entry(
        issuer=(issuer or "").strip(),
        name=(name or "").strip(),
        kind=(kind or "totp").lower(),
        key=key,
        algo=(algo or "sha1").lower(),
        digits=int(digits or 6),
        period=int(period or 30),
        counter=int(counter or 0),
    )


def decode_secret(secret: str) -> bytes | None:
    s = secret.upper().replace(" ", "").rstrip("=")
    if not s:
        return None
    try:
        return base64.b32decode(s + "=" * (-len(s) % 8))
    except (binascii.Error, ValueError):
        return None


def split_label(label: str, issuer: str) -> tuple[str, str]:
    """Split an "Issuer:account" label (Key URI format) into (issuer, name)."""
    prefix, sep, rest = label.partition(":")
    if sep and (not issuer or prefix.strip() == issuer.strip()):
        return issuer or prefix, rest
    return issuer, label


def aes_gcm_open(key: bytes, nonce: bytes, data_and_tag: bytes) -> bytes | None:
    """Decrypt AES-GCM; None when authentication fails (wrong key)."""
    try:
        from cryptography.exceptions import InvalidTag
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    except ImportError:
        raise LoadError("encrypted exports need the 'cryptography' package") from None
    try:
        return AESGCM(key).decrypt(nonce, data_and_tag, None)
    except InvalidTag:
        return None


def parse_aegis(data: dict, get_password: Callable[[], str]) -> list[Entry]:
    db = data["db"]
    if isinstance(db, str):
        db = json.loads(decrypt_aegis(data["header"], db, get_password()))
    entries = []
    for e in db.get("entries", []):
        info = e.get("info") or {}
        entries.append(
            make_entry(
                e.get("issuer"), e.get("name"), e.get("type"), decode_secret(info.get("secret", "")),
                info.get("algo"), info.get("digits"), info.get("period"), info.get("counter"),
            )
        )
    return entries


def decrypt_aegis(header: dict, db: str, password: str) -> bytes:
    """Unwrap the master key from a password slot, then decrypt the vault contents."""
    for slot in header.get("slots") or []:
        if slot.get("type") != 1:  # 1 = password; other slots need the phone's keystore
            continue
        n, r, p = slot["n"], slot["r"], slot["p"]
        slot_key = hashlib.scrypt(
            password.encode(), salt=bytes.fromhex(slot["salt"]), n=n, r=r, p=p, maxmem=256 * n * r * p, dklen=32
        )
        kp = slot["key_params"]
        master = aes_gcm_open(slot_key, bytes.fromhex(kp["nonce"]), bytes.fromhex(slot["key"] + kp["tag"]))
        if master is None:
            continue
        params = header["params"]
        content = aes_gcm_open(master, bytes.fromhex(params["nonce"]), base64.b64decode(db) + bytes.fromhex(params["tag"]))
        if content is None:
            raise LoadError("vault contents failed authentication")
        return content
    raise LoadError("wrong password")


def parse_2fas(data: dict, get_password: Callable[[], str]) -> list[Entry]:
    services = data.get("services") or []
    if encrypted := data.get("servicesEncrypted"):
        parts = encrypted.split(":")
        if len(parts) < 3:
            raise LoadError("unexpected 2FAS encrypted data")
        ciphertext, salt, iv = (base64.b64decode(part) for part in parts[:3])
        key = hashlib.pbkdf2_hmac("sha256", get_password().encode(), salt, 10_000, 32)
        plain = aes_gcm_open(key, iv, ciphertext)
        if plain is None:
            raise LoadError("wrong password")
        services = json.loads(plain)
    entries = []
    for s in services:
        otp = s.get("otp") or {}
        entries.append(
            make_entry(
                s.get("name") or otp.get("issuer"), otp.get("account"), otp.get("tokenType"),
                decode_secret(s.get("secret", "")),
                otp.get("algorithm"), otp.get("digits"), otp.get("period"), otp.get("counter"),
            )
        )
    return entries


def parse_uri(uri: str) -> Entry:
    parts = urllib.parse.urlsplit(uri)
    q = dict(urllib.parse.parse_qsl(parts.query))
    issuer, name = split_label(urllib.parse.unquote(parts.path.lstrip("/")), q.get("issuer", ""))
    return make_entry(
        issuer, name, parts.netloc, decode_secret(q.get("secret", "")),
        q.get("algorithm"), q.get("digits"), q.get("period"), q.get("counter"),
    )


def protobuf_fields(buf: bytes) -> Iterator[tuple[int, int | bytes]]:
    """Minimal protobuf decoder: yields (field number, int or bytes)."""

    def varint(i: int) -> tuple[int, int]:
        n = shift = 0
        while True:
            b = buf[i]
            n |= (b & 0x7F) << shift
            shift += 7
            i += 1
            if b < 0x80:
                return n, i

    i = 0
    while i < len(buf):
        tag, i = varint(i)
        wire = tag & 7
        if wire == 0:
            value, i = varint(i)
        elif wire == 2:
            size, i = varint(i)
            if i + size > len(buf):
                raise IndexError
            value, i = buf[i : i + size], i + size
        elif wire in (1, 5):
            size = 8 if wire == 1 else 4
            value, i = buf[i : i + size], i + size
        else:
            raise IndexError
        yield tag >> 3, value


MIGRATION_KINDS = {1: "hotp", 2: "totp"}
MIGRATION_ALGOS = {1: "sha1", 2: "sha256", 3: "sha512", 4: "md5"}
MIGRATION_DIGITS = {1: 6, 2: 8}


def parse_migration(uri: str) -> list[Entry]:
    """Google Authenticator "Transfer accounts" URI (protobuf MigrationPayload)."""
    query = urllib.parse.urlsplit(uri).query
    # Not parse_qs: an unescaped "+" in the base64 payload must not become a space.
    data = next((urllib.parse.unquote(v) for k, _, v in (p.partition("=") for p in query.split("&")) if k == "data"), None)
    if not data:
        raise LoadError("otpauth-migration URI without data")
    try:
        payload = base64.b64decode(data + "=" * (-len(data) % 4))
        entries = []
        for num, raw in protobuf_fields(payload):
            if num != 1:  # 1 = OtpParameters; the rest is batch metadata
                continue
            f = dict(protobuf_fields(raw))
            issuer, name = split_label(f.get(2, b"").decode(), f.get(3, b"").decode())
            entries.append(
                make_entry(
                    issuer, name, MIGRATION_KINDS.get(f.get(6), "totp"), f.get(1) or None,
                    MIGRATION_ALGOS.get(f.get(4)), MIGRATION_DIGITS.get(f.get(5)), None, f.get(7),
                )
            )
    except (binascii.Error, IndexError, TypeError, UnicodeDecodeError, AttributeError):
        raise LoadError("malformed otpauth-migration data") from None
    return entries


def load_entries(path: Path, get_password: Callable[[], str]) -> list[Entry]:
    """Detect the export format from its content; get_password is called only if encrypted."""
    text = path.read_text(encoding="utf-8-sig")
    if text.lstrip().startswith("{"):
        data = json.loads(text)
        if "db" in data and "header" in data:
            return parse_aegis(data, get_password)
        if "schemaVersion" in data:
            return parse_2fas(data, get_password)
        raise LoadError("unrecognized JSON export (supported: Aegis, 2FAS)")
    entries = []
    for lineno, line in enumerate(text.splitlines(), 1):
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        scheme = line.partition(":")[0].lower()
        if scheme == "otpauth":
            entries.append(parse_uri(line))
        elif scheme == "otpauth-migration":
            entries.extend(parse_migration(line))
        else:
            raise LoadError(f"line {lineno}: expected an otpauth:// or otpauth-migration:// URI")
    return entries


def put(scr, y: int, x: int, text: str, attr: int = 0) -> None:
    h, w = scr.getmaxyx()
    if 0 <= y < h and 0 <= x < w:
        try:
            scr.addnstr(y, x, text, w - x, attr)
        except curses.error:  # writing the bottom-right cell raises after succeeding
            pass


def run(scr, entries: list[Entry], query: str) -> None:
    try:
        curses.curs_set(0)
    except curses.error:
        pass
    curses.set_escdelay(25)
    scr.keypad(True)
    scr.timeout(TICK_MS)
    green = yellow = red = dim = 0
    if curses.has_colors():
        curses.start_color()
        curses.use_default_colors()
        for i, c in enumerate((curses.COLOR_GREEN, curses.COLOR_YELLOW, curses.COLOR_RED), 1):
            curses.init_pair(i, c, -1)
        green, yellow, red = (curses.color_pair(i) for i in (1, 2, 3))
        dim = curses.A_DIM

    periods = Counter(e.period for e in entries if e.kind in ("totp", "steam"))
    period = periods.most_common(1)[0][0] if periods else 30
    sel = top = 0

    while True:
        needle = query.casefold()
        shown = [e for e in entries if needle in e.search]
        h, w = scr.getmaxyx()
        list_h = max(1, h - 3)
        sel = max(0, min(sel, len(shown) - 1))
        if sel < top:
            top = sel
        elif sel >= top + list_h:
            top = sel - list_h + 1
        top = max(0, min(top, len(shown) - list_h))

        now = time.time()
        left = period - now % period
        secs = period - int(now) % period
        urgency = red if secs <= 5 else yellow if secs <= 10 else green

        scr.erase()
        tail = f" {secs:2d}s"
        bar_w = max(0, w - len(tail) - 2)
        fill = round(bar_w * left / period)
        put(scr, 0, 1, "█" * fill + "░" * (bar_w - fill), urgency)
        put(scr, 0, 1 + bar_w, tail, curses.A_BOLD)

        for row, e in enumerate(shown[top : top + list_h]):
            code = e.code(now)
            timed = e.kind in ("totp", "steam")
            e_secs = e.period - int(now) % e.period
            if timed and e.period != period:
                code += f" {e_secs:2d}s"
            attr = curses.A_REVERSE if top + row == sel else 0
            label_w = max(0, w - len(code) - 4)
            line = f" {e.label[:label_w]:<{label_w}}  {code} "
            put(scr, 2 + row, 0, line, attr)
            if timed:
                color = red if e_secs <= 5 else yellow if e_secs <= 10 else green
                put(scr, 2 + row, w - len(code) - 1, code, attr | color | curses.A_BOLD)

        if not shown:
            put(scr, 2, 1, "no matches", dim)
        count = f"{len(shown)}/{len(entries)} "
        if query:
            put(scr, h - 1, 0, f" / {query}█", curses.A_BOLD)
        else:
            put(scr, h - 1, 0, " type to filter · ↑↓ scroll · esc clear · q quit", dim)
        put(scr, h - 1, w - len(count), count, dim)
        scr.refresh()

        try:
            ch = scr.get_wch()
        except curses.error:  # timeout: redraw for the next tick
            continue
        if ch == "\x1b":
            query, sel, top = "", 0, 0
        elif ch == "q" and not query:
            return
        elif ch in (curses.KEY_BACKSPACE, "\x7f", "\b"):
            query, sel, top = query[:-1], 0, 0
        elif ch == curses.KEY_UP:
            sel -= 1
        elif ch == curses.KEY_DOWN:
            sel += 1
        elif ch == curses.KEY_PPAGE:
            sel -= list_h
        elif ch == curses.KEY_NPAGE:
            sel += list_h
        elif ch == curses.KEY_HOME:
            sel = 0
        elif ch == curses.KEY_END:
            sel = len(shown) - 1
        elif isinstance(ch, str) and ch.isprintable():
            query, sel, top = query + ch, 0, 0


def main() -> None:
    if len(sys.argv) > 1:
        path = Path(sys.argv[1])
    else:
        found = sorted(Path.cwd().glob("aegis-export*.json"), key=lambda p: p.stat().st_mtime)
        if not found:
            sys.exit(__doc__)
        path = found[-1]
    try:
        entries = load_entries(path, lambda: getpass.getpass(f"Password for {path.name}: "))
    except (LoadError, OSError, ValueError) as e:
        sys.exit(f"{path}: {e}")
    entries.sort(key=lambda e: e.search)
    curses.wrapper(run, entries, " ".join(sys.argv[2:]))


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        pass
