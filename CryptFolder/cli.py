"""DataVault command-line interface."""

from __future__ import annotations

import argparse
import getpass
import os
import shutil
import sys
from pathlib import Path

from . import __version__, util, vault
from .exceptions import VaultError, VaultUsageError
from .kdf import load_keyfile, new_keyfile_bytes
from .shred import shred_file
from .vault import VaultParams

BANNER = f"DataVault v{__version__} — streaming authenticated encryption for files and folders"

_ALG_BY_NAME = {name: alg_id for alg_id, name in util.ALG_NAMES.items()}
_KDF_BY_NAME = {name: kdf_id for kdf_id, name in util.KDF_NAMES.items()}


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="datavault",
        description="Encrypt/decrypt files and folders with AES-256-GCM or ChaCha20-Poly1305.",
    )
    parser.add_argument("--version", action="version", version=BANNER)
    sub = parser.add_subparsers(dest="command", required=True, metavar="command")

    p_enc = sub.add_parser("encrypt", help="encrypt a file or directory")
    p_enc.add_argument("path", help="file or directory to encrypt")
    p_enc.add_argument("-o", "--output", help="output .dvault path (default: <name>.dvault)")
    p_enc.add_argument("--overwrite", action="store_true", help="replace existing output")
    p_enc.add_argument(
        "--password",
        help="password (WARNING: visible in shell history; prefer the interactive prompt)",
    )
    p_enc.add_argument("--keyfile", help="path to a 32-byte key file (see: keygen)")
    p_enc.add_argument("--cipher", choices=sorted(_ALG_BY_NAME), default="aes256gcm")
    p_enc.add_argument("--kdf", choices=sorted(_KDF_BY_NAME), default="scrypt")
    p_enc.add_argument("--scrypt-n", type=int, default=None, help="scrypt n (default 65536)")
    p_enc.add_argument("--scrypt-r", type=int, default=None, help="scrypt r (default 8)")
    p_enc.add_argument("--scrypt-p", type=int, default=None, help="scrypt p (default 1)")
    p_enc.add_argument(
        "--pbkdf2-iters", type=int, default=None, help="pbkdf2 iterations (default 600000)"
    )
    p_enc.add_argument("--chunk-size", default="4mib", help="e.g. 64kib, 4mib (max 64mib)")
    p_enc.add_argument(
        "--erase-source",
        action="store_true",
        help="securely shred the source after successful encryption",
    )

    p_dec = sub.add_parser("decrypt", help="decrypt a .dvault file")
    p_dec.add_argument("path", help="vault file to decrypt")
    p_dec.add_argument(
        "-o", "--output", help="output file (raw) or directory (archive); default beside input"
    )
    p_dec.add_argument("--overwrite", action="store_true", help="replace existing output")
    p_dec.add_argument("--password", help="password (WARNING: visible in shell history)")
    p_dec.add_argument("--keyfile", help="path to the 32-byte key file used at encryption")

    p_ver = sub.add_parser("verify", help="check integrity without decrypting (no key needed)")
    p_ver.add_argument("path", help="vault file to verify")

    p_info = sub.add_parser("info", help="show public header/trailer information")
    p_info.add_argument("path", help="vault file to inspect")

    p_key = sub.add_parser("keygen", help="generate a random 32-byte key file")
    p_key.add_argument("-o", "--output", required=True, help="where to write the key file")
    p_key.add_argument("--overwrite", action="store_true", help="replace an existing key file")

    p_shred = sub.add_parser("shred", help="securely overwrite and delete a file")
    p_shred.add_argument("path", help="file to shred")
    p_shred.add_argument("--passes", type=int, default=3, help="random overwrite passes")
    p_shred.add_argument("--yes", action="store_true", help="skip confirmation prompt")

    sub.add_parser("version", help="print the version banner")
    return parser


def _build_params(args: argparse.Namespace) -> VaultParams:
    try:
        chunk_size = util.parse_size(args.chunk_size)
    except ValueError as exc:
        raise VaultUsageError(str(exc)) from exc
    kdf_id = _KDF_BY_NAME[args.kdf]
    return VaultParams(
        alg_id=_ALG_BY_NAME[args.cipher],
        kdf_id=kdf_id,
        scrypt_n=args.scrypt_n if args.scrypt_n is not None else util.DEFAULT_SCRYPT_N,
        scrypt_r=args.scrypt_r if args.scrypt_r is not None else util.DEFAULT_SCRYPT_R,
        scrypt_p=args.scrypt_p if args.scrypt_p is not None else util.DEFAULT_SCRYPT_P,
        pbkdf2_iters=(
            args.pbkdf2_iters if args.pbkdf2_iters is not None else util.DEFAULT_PBKDF2_ITERS
        ),
        chunk_size=chunk_size,
    )


def _resolve_secret(args: argparse.Namespace, confirm: bool) -> tuple[bytes, bool]:
    """Return (secret, use_keyfile). Secret is either a key (keyfile) or a password."""
    keyfile = getattr(args, "keyfile", None)
    password = getattr(args, "password", None)
    if keyfile:
        if password is not None:
            raise VaultUsageError("--password and --keyfile are mutually exclusive")
        return load_keyfile(keyfile), True
    if password is None:
        password = getpass.getpass("Password: ")
        if confirm:
            again = getpass.getpass("Confirm password: ")
            if password != again:
                raise VaultUsageError("passwords do not match")
    if not password:
        raise VaultUsageError("password must not be empty")
    return password.encode("utf-8"), False


def _cmd_encrypt(args: argparse.Namespace) -> int:
    src = Path(args.path).expanduser()
    if not src.exists():
        raise VaultUsageError(f"no such file or directory: {src}")
    dst = Path(args.output).expanduser() if args.output else src.with_name(src.name + ".dvault")
    if dst.exists() and not args.overwrite:
        raise VaultUsageError(f"output exists: {dst} (use --overwrite)")
    params = _build_params(args)
    secret, use_keyfile = _resolve_secret(args, confirm=True)
    trailer = vault.encrypt_path(src, dst, secret, use_keyfile, params)
    out_size = dst.stat().st_size
    print(
        f"[+] encrypted {src} -> {dst} "
        f"({util.human_size(out_size)}, chunks={trailer['chunks']})"
    )
    if args.erase_source:
        if src.is_dir():
            shutil.rmtree(src)
            print(f"[+] source directory removed: {src}")
        else:
            shred_file(src, passes=3)
            print(f"[+] source shredded: {src}")
    return 0


def _cmd_decrypt(args: argparse.Namespace) -> int:
    src = Path(args.path).expanduser()
    output = Path(args.output).expanduser() if args.output else None
    secret, use_keyfile = _resolve_secret(args, confirm=False)
    result = vault.decrypt_path(src, secret, use_keyfile, output, args.overwrite)
    print(f"[+] decrypted {src} -> {result}")
    return 0


def _cmd_verify(args: argparse.Namespace) -> int:
    path = Path(args.path).expanduser()
    with open(path, "rb") as fh:
        trailer = vault.verify_file(fh)
    print(
        f"[+] OK {path}: {trailer['chunks']} chunks, "
        f"ciphertext sha256={trailer['cipher_sha256']}"
    )
    return 0


def _cmd_info(args: argparse.Namespace) -> int:
    path = Path(args.path).expanduser()
    with open(path, "rb") as fh:
        header, trailer = vault.inspect_file(fh)
    d = header.describe()
    print(f"file:          {path}")
    print(f"format:        DataVault {d['version']}")
    print(f"cipher:        {d['cipher']}")
    if header.kdf_id == util.KDF_SCRYPT:
        print(f"kdf:           scrypt (n={d['scrypt_n']}, r={d['scrypt_r']}, p={d['scrypt_p']})")
    else:
        print(f"kdf:           pbkdf2-hmac-sha256 (iterations={d['pbkdf2_iters']})")
    print(f"chunk size:    {util.human_size(d['chunk_size'])}")
    print(f"metadata:      {d['meta_len']} bytes (encrypted)")
    print(f"file uid:      {d['file_uid']}")
    print(f"nonce prefix:  {d['nonce_prefix']}")
    print(f"chunks:        {trailer.get('chunks', '?')}")
    print(f"cipher sha256: {trailer.get('cipher_sha256', '?')}")
    return 0


def _cmd_keygen(args: argparse.Namespace) -> int:
    out = Path(args.output).expanduser()
    if out.exists() and not args.overwrite:
        raise VaultUsageError(f"key file exists: {out} (use --overwrite)")
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_bytes(new_keyfile_bytes())
    os.chmod(out, 0o600)
    print(f"[+] key written to {out} (mode 600 — keep it secret and back it up)")
    return 0


def _cmd_shred(args: argparse.Namespace) -> int:
    path = Path(args.path).expanduser()
    if not args.yes:
        if not sys.stdin.isatty():
            raise VaultUsageError(
                "refusing to shred in non-interactive mode without --yes"
            )
        answer = input(f"Type SHRED to irreversibly delete {path}: ").strip()
        if answer != "SHRED":
            raise VaultUsageError("confirmation did not match; aborting")
    size = shred_file(path, passes=max(1, args.passes))
    print(f"[+] shredded {path} ({util.human_size(size)} overwritten, file removed)")
    return 0


def _cmd_version(_args: argparse.Namespace) -> int:
    print(BANNER)
    return 0


_HANDLERS = {
    "encrypt": _cmd_encrypt,
    "decrypt": _cmd_decrypt,
    "verify": _cmd_verify,
    "info": _cmd_info,
    "keygen": _cmd_keygen,
    "shred": _cmd_shred,
    "version": _cmd_version,
}


def main(argv: list[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)
    handler = _HANDLERS[args.command]
    try:
        return handler(args)
    except VaultError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return exc.exit_code
    except KeyboardInterrupt:
        print("\ninterrupted", file=sys.stderr)
        return 130


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
