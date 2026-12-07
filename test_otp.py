"""Tests for otp.py. Run: python3 -m unittest -v test_otp

Sample exports are downloaded at run time (pinned commits) into a temp dir:
- Aegis importer fixtures: every file encodes the same 7 test accounts, listed in
  Aegis's app/src/test/java/com/beemdevelopment/aegis/vectors/VaultEntries.java.
  Encrypted ones use the password "test".
- extract_otp_secrets: Google Authenticator migration URIs and the equivalent
  otpauth:// list.

Optional check against your own Aegis exports (prompts for the password, prints
only pass/fail):
    OTP_TEST_PLAIN=plain.json OTP_TEST_ENCRYPTED=encrypted.json python3 -m unittest -v test_otp
"""

import base64
import getpass
import os
import tempfile
import unittest
import urllib.request
from pathlib import Path

from otp import Entry, LoadError, load_entries

AEGIS = "https://raw.githubusercontent.com/beemdevelopment/Aegis/d5b5246efee1fa2c0cf2466e3df87a4f8b33a2f8/app/src/test/resources/com/beemdevelopment/aegis/importers/"
EXTRACT = "https://raw.githubusercontent.com/scito/extract_otp_secrets/670668116e60a26038d845b5fe8285c717c9c75f/"
FIXTURES = {
    name: AEGIS + name
    for name in (
        "plain.txt",
        "ente_auth.txt",
        "aegis_plain.json",
        "aegis_encrypted.json",
        "2fas_authenticator.json",
        "2fas_authenticator_plain.2fas",
        "2fas_authenticator_encrypted.2fas",
        "2fas_authenticator_plain_v3.2fas",
        "2fas_authenticator_encrypted_v3.2fas",
        "2fas_authenticator_plain_v4.2fas",
        "2fas_authenticator_encrypted_v4.2fas",
    )
} | {
    "example_export.txt": EXTRACT + "example_export.txt",
    "url_list_output.txt": EXTRACT + "tests/data/url_list_output.txt",
    "test_plus_problem_export.txt": EXTRACT + "tests/data/test_plus_problem_export.txt",
}

# Aegis VaultEntries: secret -> (issuer, name, kind, algo, digits, period or HOTP counter)
VECTORS = {
    "4SJHB4GSD43FZBAI7C2HLRJGPQ": ("Deno", "Mason", "totp", "sha1", 6, 30),
    "5OM4WOOGPLQEF6UGN3CPEOOLWU": ("SPDX", "James", "totp", "sha256", 7, 20),
    "7ELGJSGXNCCTV3O6LKJWYFV2RA": ("Airbnb", "Elijah", "totp", "sha512", 8, 50),
    "YOOMIXWS5GN6RTBPUFFWKTW5M4": ("Issuu", "James", "hotp", "sha1", 6, 1),
    "KUVJJOM753IHTNDSZVCNKL7GII": ("Air Canada", "Benjamin", "hotp", "sha256", 7, 50),
    "5VAML3X35THCEBVRLV24CGBKOY": ("WWE", "Mason", "hotp", "sha512", 8, 10300),
    "JRZCL47CMXVOQMNPZR2F7J4RGI": ("Boeing", "Sophia", "steam", "sha1", 5, 30),
}
# Codes for VECTORS at T (HOTP: at the stored counter), computed with pyotp and
# ValvePython's steam.guard, independent implementations.
T = 1_700_000_000
REFERENCE_CODES = {
    "4SJHB4GSD43FZBAI7C2HLRJGPQ": "790195",
    "5OM4WOOGPLQEF6UGN3CPEOOLWU": "9993814",
    "7ELGJSGXNCCTV3O6LKJWYFV2RA": "65516786",
    "YOOMIXWS5GN6RTBPUFFWKTW5M4": "253717",
    "KUVJJOM753IHTNDSZVCNKL7GII": "4444976",
    "5VAML3X35THCEBVRLV24CGBKOY": "24622277",
    "JRZCL47CMXVOQMNPZR2F7J4RGI": "747JR",
}

fixture_dir: Path


def setUpModule() -> None:
    global fixture_dir, _tmp
    _tmp = tempfile.TemporaryDirectory(prefix="otp-fixtures-")
    fixture_dir = Path(_tmp.name)
    for name, url in FIXTURES.items():
        with urllib.request.urlopen(url, timeout=30) as resp:
            (fixture_dir / name).write_bytes(resp.read())


def tearDownModule() -> None:
    _tmp.cleanup()


def no_password() -> str:
    raise AssertionError("password requested for a plain export")


def load(name: str, password: str | None = None) -> list[Entry]:
    return load_entries(fixture_dir / name, (lambda: password) if password else no_password)


def secret(e: Entry) -> str:
    return base64.b32encode(e.key).decode().rstrip("=")


def facts(e: Entry) -> tuple:
    return (e.issuer, e.name, e.kind, e.algo, e.digits, e.counter if e.kind == "hotp" else e.period)


class CodeGeneration(unittest.TestCase):
    def test_rfc6238_totp(self):
        keys = {
            "sha1": b"12345678901234567890",
            "sha256": b"12345678901234567890123456789012",
            "sha512": b"1234567890" * 6 + b"1234",
        }
        table = {  # RFC 6238 appendix B
            59: ("94287082", "46119246", "90693936"),
            1111111109: ("07081804", "68084774", "25091201"),
            1111111111: ("14050471", "67062674", "99943326"),
            1234567890: ("89005924", "91819424", "93441116"),
            2000000000: ("69279037", "90698825", "38618901"),
            20000000000: ("65353130", "77737706", "47863826"),
        }
        for t, codes in table.items():
            for (algo, key), want in zip(keys.items(), codes):
                self.assertEqual(Entry("", "", "totp", key, algo, 8).otp(t), want, (algo, t))

    def test_rfc4226_hotp(self):
        want = "755224 287082 359152 969429 338314 254676 287922 162583 399871 520489".split()
        got = [Entry("", "", "hotp", b"12345678901234567890", counter=c).otp(0) for c in range(10)]
        self.assertEqual(got, want)

    def test_steam(self):
        e = Entry("", "", "steam", base64.b32decode("JRZCL47CMXVOQMNPZR2F7J4RGI======"))
        self.assertEqual(e.otp(1_234_567_890), "WR5P6")  # ValvePython steam.guard

    def test_reference_vectors(self):
        for e in load("plain.txt"):
            self.assertEqual(e.otp(T), REFERENCE_CODES[secret(e)], e.label)

    def test_display_grouping(self):
        e = Entry("", "", "totp", b"12345678901234567890", digits=8)
        self.assertEqual(e.code(59), "9428 7082")
        self.assertEqual(Entry("", "", "motp", b"x").code(0), "motp?")
        self.assertEqual(Entry("", "", "totp", None).code(0), "bad secret")


class AegisFixtureFormats(unittest.TestCase):
    def assertVectors(self, entries, count, adjust=lambda v: v):
        self.assertEqual(len(entries), count)
        for e in entries:
            self.assertEqual(facts(e), adjust(VECTORS[secret(e)]), e.label)

    def assertExact(self, entries, count=7):
        self.assertVectors(entries, count)
        self.assertEqual(len({secret(e) for e in entries}), count)
        for e in entries:
            self.assertEqual(e.otp(T), REFERENCE_CODES[secret(e)], e.label)

    def test_uri_list(self):
        self.assertExact(load("plain.txt"))

    def test_ente_auth(self):
        self.assertExact(load("ente_auth.txt"))

    def test_aegis_plain(self):
        self.assertExact(load("aegis_plain.json"))

    def test_aegis_encrypted(self):
        self.assertExact(load("aegis_encrypted.json", "test"))

    def test_2fas_schema1(self):
        # schema 1 has no type/algorithm/digits/period: everything is default TOTP
        self.assertVectors(load("2fas_authenticator.json"), 6, lambda v: (*v[:2], "totp", "sha1", 6, 30))

    def test_2fas_schema2(self):
        # schema 2 has no token type: everything is TOTP, HOTP entries get period 30
        def adjust(v):
            return (*v[:2], "totp", v[3], v[4], v[5] if v[2] == "totp" else 30)

        plain = load("2fas_authenticator_plain.2fas")
        self.assertVectors(plain, 4, adjust)
        self.assertEqual(load("2fas_authenticator_encrypted.2fas", "test"), plain)

    def test_2fas_schema3(self):
        plain = load("2fas_authenticator_plain_v3.2fas")
        self.assertExact(plain, 6)
        self.assertEqual(load("2fas_authenticator_encrypted_v3.2fas", "test"), plain)

    def test_2fas_schema4(self):
        plain = load("2fas_authenticator_plain_v4.2fas")
        self.assertExact(plain, 5)
        self.assertEqual(load("2fas_authenticator_encrypted_v4.2fas", "test"), plain)

    def test_wrong_password(self):
        for name in ("aegis_encrypted.json", "2fas_authenticator_encrypted_v4.2fas"):
            with self.assertRaisesRegex(LoadError, "wrong password"):
                load(name, "nope")


class GoogleMigration(unittest.TestCase):
    def test_matches_extract_otp_secrets_output(self):
        migrated = load("example_export.txt")
        expected = load("url_list_output.txt")
        self.assertEqual(len(migrated), 6)
        self.assertEqual(migrated, expected)
        self.assertEqual(migrated[4].kind, "hotp")
        self.assertEqual(migrated[4].counter, 4)

    def test_unescaped_plus_in_payload(self):
        entries = load("test_plus_problem_export.txt")
        self.assertEqual(
            [(e.issuer, e.name) for e in entries],
            [("SerenityLabs", f"test{i}@serenitylabs.co.uk") for i in range(1, 5)],
        )
        self.assertTrue(all(e.key and len(e.key) == 20 for e in entries))

    def test_malformed_payload(self):
        path = fixture_dir / "bad_migration.txt"
        path.write_text("otpauth-migration://offline?data=CjUKEPql\n")  # truncated message
        with self.assertRaisesRegex(LoadError, "malformed"):
            load_entries(path, no_password)


class Detection(unittest.TestCase):
    def test_unknown_line_rejected_without_echoing_it(self):
        path = fixture_dir / "junk.txt"
        path.write_text("# comment\n\nsecret-looking-junk\n")
        with self.assertRaises(LoadError) as cm:
            load_entries(path, no_password)
        self.assertIn("line 3", str(cm.exception))
        self.assertNotIn("junk", str(cm.exception))

    def test_unknown_json_rejected(self):
        path = fixture_dir / "other.json"
        path.write_text('{"items": []}')
        with self.assertRaisesRegex(LoadError, "unrecognized"):
            load_entries(path, no_password)


@unittest.skipUnless(
    os.environ.get("OTP_TEST_PLAIN") and os.environ.get("OTP_TEST_ENCRYPTED"),
    "set OTP_TEST_PLAIN and OTP_TEST_ENCRYPTED to compare your own Aegis exports",
)
class OwnAegisExports(unittest.TestCase):
    def test_encrypted_matches_plain(self):
        plain = load_entries(Path(os.environ["OTP_TEST_PLAIN"]), no_password)
        password = getpass.getpass("Password for OTP_TEST_ENCRYPTED: ")
        decrypted = load_entries(Path(os.environ["OTP_TEST_ENCRYPTED"]), lambda: password)
        # assertTrue, not assertEqual: a diff would print secrets
        self.assertTrue(len(plain) == len(decrypted), f"{len(decrypted)} decrypted vs {len(plain)} plain entries")
        self.assertTrue(sorted(plain, key=repr) == sorted(decrypted, key=repr), "decrypted entries differ from plain export")


if __name__ == "__main__":
    unittest.main()
