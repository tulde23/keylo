#!/usr/bin/env python3
"""Opens a Keylo backup (.keylo) without Keylo.

Keylo's backup format is public: https://keylo.dev/docs/reference/backup-format/
This script is written from that page and shares no code with Keylo, so a backup stays readable even
if Keylo is gone. It only reads the backup, and never uses the network.

    python -m pip install cryptography
    python keylo_recover.py my-backup.keylo                          list what's inside, no values
    python keylo_recover.py my-backup.keylo --show "work/github"     show one secret
    python keylo_recover.py my-backup.keylo --save "work/cert" c.p12 save one secret's value to a file
    python keylo_recover.py my-backup.keylo --json everything.json   save everything, as PLAIN TEXT

It asks for the backup's password. Needs Python 3.9 or later.
"""

import argparse
import base64
import getpass
import hashlib
import json
import os
import struct
import sys
import zlib

MAGIC = b"KEYLOBK1"
SALT, NONCE, TAG = 16, 12, 16
MAX_FILE = 1 << 30
MAX_CONTENT = 512 << 20
WRONG = "Wrong password, or the backup file is damaged."
# Keys Keylo keeps inside a typed secret's value that aren't fields.
HISTORY, FIELDS_HASH = "_history", "_fields_hash"


class BackupError(Exception):
    """The file can't be opened. The message is for the person."""


def derive_key(data, password):
    """The AES key and the header's length, from the header's version, cost and salt."""
    secret = password.encode("utf-8")
    version = data[8]
    if version == 2:
        header = 8 + 1 + 12 + SALT + NONCE
        if len(data) < header + TAG:
            raise BackupError(WRONG)
        memory_kib, passes, lanes = struct.unpack_from("<III", data, 9)
        # The costs Keylo itself accepts: nothing weaker, and nothing that ties up the computer.
        if not (19456 <= memory_kib <= 65536 and 2 <= passes <= 8 and 1 <= lanes <= 4):
            raise BackupError(WRONG)
        from cryptography.hazmat.primitives.kdf.argon2 import Argon2id

        salt = data[21 : 21 + SALT]
        kdf = Argon2id(salt=salt, length=32, iterations=passes, lanes=lanes, memory_cost=memory_kib)
        return kdf.derive(secret), header
    if version == 1:
        header = 8 + 1 + 4 + SALT + NONCE
        if len(data) < header + TAG:
            raise BackupError(WRONG)
        (rounds,) = struct.unpack_from("<I", data, 9)
        if not 600_000 <= rounds <= 1_000_000:
            raise BackupError(WRONG)
        return hashlib.pbkdf2_hmac("sha256", secret, data[13 : 13 + SALT], rounds, 32), header
    raise BackupError(f"This backup uses format {version}, which this script doesn't know. Get a newer copy.")


def open_backup(data, password):
    """The backup's contents, as the JSON object inside it."""
    if len(data) < 9 or data[:8] != MAGIC:
        raise BackupError("This isn't a Keylo backup.")
    from cryptography.exceptions import InvalidTag
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    key, header = derive_key(data, password)
    try:
        # The whole header is authenticated along with the content.
        packed = AESGCM(key).decrypt(data[header - NONCE : header], data[header:], data[:header])
    except InvalidTag:
        raise BackupError(WRONG) from None
    unpacker = zlib.decompressobj(16 + zlib.MAX_WBITS)  # gzip
    try:
        content = unpacker.decompress(packed, MAX_CONTENT)
        if not unpacker.eof:
            raise BackupError("The backup's content is cut short or too large.")
        return json.loads(content.decode("utf-8-sig"))
    except (zlib.error, ValueError):
        raise BackupError("The backup decrypted, but its content isn't readable.") from None


def value_of(secret):
    return base64.b64decode(secret["value"], validate=True)


def decode(secret):
    """(fields, earlier values, text, is binary) of one secret. A typed secret's value is a JSON
    object of its secret fields; any other value is text, or bytes such as a certificate."""
    fields = dict(secret.get("fields") or {})
    raw = value_of(secret)
    if secret.get("type"):
        try:
            inner = json.loads(raw)
        except ValueError:
            inner = None
        if isinstance(inner, dict):
            earlier = json.loads(inner.pop(HISTORY, "[]"))
            inner.pop(FIELDS_HASH, None)
            fields.update(inner)
            return fields, earlier, None, False
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        text = None
    if text is None or "\0" in text:
        return fields, [], None, True
    return fields, [], text, False


def clean(text):
    """Text safe to print: a hostile name or value can't send control codes to the terminal."""
    return "".join(c if c in "\n\t" or c.isprintable() else "\\x%02x" % ord(c) for c in str(text))


def one_line(text):
    return clean(text).replace("\n", " ").replace("\t", " ")


def find(contents, name):
    for s in contents["secrets"]:
        if s["name"].lower() == name.lower():
            return s
    raise BackupError(f"There's no secret named '{one_line(name)}' in this backup.")


def show_list(contents):
    secrets = contents["secrets"]
    print(f"{len(secrets)} secret{'' if len(secrets) == 1 else 's'}, backed up {one_line(contents.get('createdAt', ''))}\n")
    for s in sorted(secrets, key=lambda s: s["name"].lower()):
        extra = " · ".join(one_line(x) for x in (s.get("type"), s.get("username")) if x)
        print(f"  {one_line(s['name'])}" + (f"   ({extra})" if extra else ""))


def show_secret(secret):
    fields, earlier, text, binary = decode(secret)
    print(one_line(secret["name"]))
    if secret.get("type") == "link":
        print("  A link to another vault. The backup holds where it points, not the value.")
    if secret.get("username"):
        print(f"  username: {one_line(secret['username'])}")
    for key, value in fields.items():
        value = str(value)
        if value.startswith("data:image/"):
            value = f"(a photo, {len(value)} characters: use --json to save it)"
        print(f"  {one_line(key)}: " + clean(value).replace("\n", "\n    "))
    if text is not None:
        print("  value: " + clean(text).replace("\n", "\n    "))
    if binary:
        print(f"  value: {len(value_of(secret))} bytes: use --save to write it to a file")
    if secret.get("notes"):
        print("  notes: " + clean(secret["notes"]).replace("\n", "\n    "))
    for e in earlier:
        print(f"  earlier {one_line(e['field'])} (until {one_line(e['saved'])}): {one_line(e['value'])}")


def readable(contents):
    """The contents with each value decoded beside the base64 original."""
    for s in contents["secrets"]:
        fields, earlier, text, _ = decode(s)
        s["decoded"] = {"fields": fields, "earlier": earlier, "text": text}
    return contents


def write_new(path, data):
    """Writes a file only its owner can read, never over one that exists."""
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0)
    try:
        handle = os.open(path, flags, 0o600)
    except FileExistsError:
        raise BackupError(f"'{path}' already exists. Choose another name.") from None
    with os.fdopen(handle, "wb") as f:
        f.write(data)


def main(argv=None):
    for stream in (sys.stdout, sys.stderr):
        if hasattr(stream, "reconfigure"):
            stream.reconfigure(encoding="utf-8", errors="backslashreplace")
    parser = argparse.ArgumentParser(description="Opens a Keylo backup without Keylo.")
    parser.add_argument("backup", help="the .keylo file")
    what = parser.add_mutually_exclusive_group()
    what.add_argument("--show", metavar="NAME", help="show one secret, with its values")
    what.add_argument("--save", nargs=2, metavar=("NAME", "FILE"), help="save one secret's value to a file, exactly as stored")
    what.add_argument("--json", metavar="FILE", help="save everything to a PLAIN TEXT file")
    parser.add_argument("--password-stdin", action="store_true", help="read the password from standard input")
    args = parser.parse_args(argv)
    try:
        if os.path.getsize(args.backup) > MAX_FILE:
            raise BackupError("That file is too large to be a Keylo backup.")
        with open(args.backup, "rb") as f:
            data = f.read()
        if data[:8] != MAGIC:
            raise BackupError("This isn't a Keylo backup.")
        if args.password_stdin:
            password = sys.stdin.buffer.readline().decode("utf-8").rstrip("\r\n")
        else:
            password = getpass.getpass("Backup password: ")
        contents = open_backup(data, password)
        if args.show:
            show_secret(find(contents, args.show))
        elif args.save:
            write_new(args.save[1], value_of(find(contents, args.save[0])))
            print(f"Saved to {args.save[1]}. Delete it when you're done.")
        elif args.json:
            write_new(args.json, json.dumps(readable(contents), indent=2, ensure_ascii=False).encode("utf-8"))
            print(f"Saved to {args.json}. It's PLAIN TEXT: anyone who opens it can read every secret. Delete it when you're done.")
        else:
            show_list(contents)
    except (BackupError, OSError) as e:
        print(f"error: {e}", file=sys.stderr)
        return 1
    except ImportError:
        print("error: this needs the 'cryptography' package (44 or later): python -m pip install --upgrade cryptography", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
