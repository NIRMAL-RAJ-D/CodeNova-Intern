"""Educational cryptographic hashing and integrity command-line utility."""
import argparse
import hashlib
import hmac
import secrets
import sys
from pathlib import Path

CHUNK_SIZE = 64 * 1024
ALGORITHMS = {"sha256": hashlib.sha256, "sha512": hashlib.sha512}


def hash_text(text: str, algorithm: str) -> str:
    return ALGORITHMS[algorithm](text.encode("utf-8")).hexdigest()


def hash_file(path: str, algorithm: str) -> str:
    digest = ALGORITHMS[algorithm]()
    with open(path, "rb") as file:
        for chunk in iter(lambda: file.read(CHUNK_SIZE), b""):
            digest.update(chunk)
    return digest.hexdigest()


def derive_key(password: str, salt_hex: str, iterations: int, length: int) -> str:
    salt = bytes.fromhex(salt_hex)
    derived = hashlib.pbkdf2_hmac(
        "sha256", password.encode("utf-8"), salt, iterations, dklen=length
    )
    return derived.hex()


def make_hmac(message: str, secret: str) -> str:
    return hmac.new(
        secret.encode("utf-8"), message.encode("utf-8"), hashlib.sha256
    ).hexdigest()


def verify_hmac(message: str, secret: str, signature: str) -> bool:
    expected = make_hmac(message, secret)
    return hmac.compare_digest(expected, signature.strip().lower())


def verify_file(path: str, checksum: str, algorithm: str) -> bool:
    actual = hash_file(path, algorithm)
    return hmac.compare_digest(actual.lower(), checksum.strip().lower())


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Hash text/files, derive keys and verify message/file integrity."
    )
    sub = parser.add_subparsers(dest="command", required=True)

    hash_parser = sub.add_parser("hash", help="Hash text or a file.")
    source = hash_parser.add_mutually_exclusive_group(required=True)
    source.add_argument("--text", help="Text to hash.")
    source.add_argument("--file", help="Path to a file.")
    hash_parser.add_argument("--algorithm", choices=ALGORITHMS, default="sha256")

    salt_parser = sub.add_parser("salt", help="Generate a secure random salt.")
    salt_parser.add_argument("--bytes", type=int, default=16, dest="byte_count")

    derive_parser = sub.add_parser("derive", help="Derive a key using PBKDF2.")
    derive_parser.add_argument("--password", required=True)
    derive_parser.add_argument("--salt", required=True, help="Salt in hexadecimal.")
    derive_parser.add_argument("--iterations", type=int, default=100000)
    derive_parser.add_argument("--length", type=int, default=32, help="Output bytes.")

    hmac_parser = sub.add_parser("hmac", help="Generate an HMAC-SHA256.")
    hmac_parser.add_argument("--message", required=True)
    hmac_parser.add_argument("--secret", required=True)

    check_parser = sub.add_parser("hmac-verify", help="Verify an HMAC-SHA256.")
    check_parser.add_argument("--message", required=True)
    check_parser.add_argument("--secret", required=True)
    check_parser.add_argument("--signature", required=True)

    file_parser = sub.add_parser("verify-file", help="Compare a file with a checksum.")
    file_parser.add_argument("--file", required=True)
    file_parser.add_argument("--checksum", required=True)
    file_parser.add_argument("--algorithm", choices=ALGORITHMS, default="sha256")
    return parser


def main() -> int:
    args = build_parser().parse_args()
    try:
        if args.command == "hash":
            result = hash_text(args.text, args.algorithm) if args.text is not None else hash_file(args.file, args.algorithm)
            print(f"{args.algorithm.upper()}: {result}")
        elif args.command == "salt":
            if not 8 <= args.byte_count <= 64:
                raise ValueError("Salt size must be between 8 and 64 bytes.")
            print(f"Random salt ({args.byte_count} bytes): {secrets.token_hex(args.byte_count)}")
        elif args.command == "derive":
            if args.iterations < 10000:
                raise ValueError("Use at least 10,000 iterations for this demonstration.")
            if not 16 <= args.length <= 64:
                raise ValueError("Derived key length must be between 16 and 64 bytes.")
            print(f"PBKDF2-HMAC-SHA256 key: {derive_key(args.password, args.salt, args.iterations, args.length)}")
            print(f"Iterations: {args.iterations}")
        elif args.command == "hmac":
            print(f"HMAC-SHA256: {make_hmac(args.message, args.secret)}")
        elif args.command == "hmac-verify":
            valid = verify_hmac(args.message, args.secret, args.signature)
            print("HMAC: VALID" if valid else "HMAC: INVALID")
            return 0 if valid else 1
        elif args.command == "verify-file":
            valid = verify_file(args.file, args.checksum, args.algorithm)
            print("Checksum: MATCH" if valid else "Checksum: MISMATCH")
            return 0 if valid else 1
    except (OSError, ValueError) as error:
        print(f"Error: {error}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
