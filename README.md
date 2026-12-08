# otp.py

A terminal viewer for 2FA codes. It reads an export file from an authenticator
app and shows a list of your accounts with their current codes, updated live.

## Requirements

Python 3.10 or newer. Encrypted exports also need the `cryptography` package:

    pip install -r requirements.txt

## Usage

    ./otp.py EXPORT_FILE [SEARCH]

With no argument it uses the newest `aegis-export*.json` in the current
directory. Encrypted files ask for the password before starting.

SEARCH, if given, is used as the starting filter, the same as typing it after
the list appears. Several words are joined with spaces. For example,
`./otp.py export.json goog` starts with only the Google entries shown.

Keys:

- Type to filter the list (case-insensitive). The filter is shown at the bottom.
- Backspace removes a character, Esc clears the filter.
- Up/Down, PgUp/PgDn, Home/End move through the list.
- q quits when the filter is empty (otherwise it is added to the filter).
  Ctrl-C always quits.

The bar at the top counts down to the next code change. Entries with a period
other than the common one show their own seconds remaining.

## Supported formats

- Aegis JSON export, plain or encrypted
- 2FAS backup (`.2fas` or `.json`), plain or encrypted
- Text file of `otpauth://` URIs, one per line (Ente Auth exports this, and so
  do many other apps)
- Text file of Google Authenticator `otpauth-migration://` URIs, one per line.
  These come from the "Transfer accounts" QR codes; you need to scan the QR
  codes into text yourself first.

The format is detected from the file contents. Blank lines and lines starting
with `#` are ignored in text files.

Supported code types are TOTP, HOTP (shows the code for the stored counter) and
Steam.

## Tests

    python3 -m unittest -v test_otp

The tests download sample export files from the Aegis and extract_otp_secrets
repositories at run time, so they need network access. Nothing is kept
afterwards.

To check that an encrypted Aegis export decrypts to the same entries as a
plain one, set both paths. The test asks for the password and prints only
pass or fail:

    OTP_TEST_PLAIN=plain.json OTP_TEST_ENCRYPTED=encrypted.json \
        python3 -m unittest -v test_otp.OwnAegisExports

## Note

Plain export files contain your 2FA secrets unencrypted. Keep them somewhere
safe, or use an encrypted export.
