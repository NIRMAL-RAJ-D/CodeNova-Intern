# Task 1 — Cryptographic Hash & Key Derivation Utility

## What this project does

This is a small command-line utility for learning how applications check data integrity and derive password-based keys. It can hash text or files, create random salts, derive a key with PBKDF2, generate and verify HMACs, and compare a file with a known checksum.

The tool uses Python's built-in `hashlib`, `hmac` and `secrets` modules. No external package is needed.

## Features

- SHA-256 and SHA-512 hashes for text and files.
- Cryptographically secure random salt generation with `secrets`.
- PBKDF2-HMAC-SHA256 key derivation with configurable iterations and salt.
- HMAC-SHA256 generation and verification using a shared secret.
- File checksum verification using constant-time comparison.
- Helpful command-line usage and validation.

## Requirements

- Python 3.10+
- No third-party dependencies

## Run it

Open a terminal in the `CodeNova Intern` folder.

### 1. Hash text

```bash
python "Task 1/crypto_tool.py" hash --text "Hello CodeNova" --algorithm sha256
python "Task 1/crypto_tool.py" hash --text "Hello CodeNova" --algorithm sha512
```

### 2. Hash a file

```bash
python "Task 1/crypto_tool.py" hash --file "Task 1/sample.txt" --algorithm sha256
```

### 3. Generate a secure salt

```bash
python "Task 1/crypto_tool.py" salt --bytes 16
```

Run it twice: the values should be different because a new random salt is generated each time.

### 4. Derive a key using PBKDF2

```bash
python "Task 1/crypto_tool.py" derive --password "DemoPassword123!" --salt "00112233445566778899aabbccddeeff" --iterations 100000
```

The example salt is only for learning. In a real application, generate a fresh random salt and store it with the derived key settings. Do not store plaintext passwords.

### 5. Generate and verify an HMAC

```bash
python "Task 1/crypto_tool.py" hmac --message "Transfer amount: 100" --secret "demo-shared-secret"
python "Task 1/crypto_tool.py" hmac-verify --message "Transfer amount: 100" --secret "demo-shared-secret" --signature PASTE_SIGNATURE_HERE
```

Copy the signature printed by the first command into the second command. Change one character in the message to see verification fail.

### 6. Verify a file checksum

First calculate the file's SHA-256 value:

```bash
python "Task 1/crypto_tool.py" hash --file "Task 1/sample.txt"
```

Then pass the expected checksum:

```bash
python "Task 1/crypto_tool.py" verify-file --file "Task 1/sample.txt" --checksum PASTE_SHA256_HERE --algorithm sha256
```

## Concepts in simple words

- **Hashing:** A hash function turns input data into a fixed-length digest. The same input produces the same digest. A secure hash is designed to make it impractical to recover the original input or find two inputs with the same digest.
- **Collision resistance:** It should be computationally difficult to find two different inputs with an identical digest. This does not mean collisions are mathematically impossible.
- **Salt:** Random data added to password-based derivation so identical passwords do not automatically produce identical derived values. A salt is not a password and does not need to be secret.
- **PBKDF2:** Repeats a pseudorandom function many times to make password guessing more expensive. The iteration count is configurable here; production systems should choose it according to current platform guidance and performance.
- **HMAC:** A message authentication code made from a hash function and a shared secret. It helps detect changes and authenticate data when both parties protect the secret.
- **Checksum verification:** Recalculates a file digest and compares it with a trusted expected digest to detect accidental or malicious changes.

## Project files

- `crypto_tool.py` — command-line application.
- `sample.txt` — small file for hashing practice.
- `test_crypto_tool.py` — automated tests using known SHA-256/SHA-512 test vectors and functional checks.

## Run tests

```bash
python -m unittest -v "Task 1/test_crypto_tool.py"
```

If your Python version does not accept a test file path in that form, change into `Task 1` and run:

```bash
python -m unittest -v
```

## Expected result

A successful hash command prints the selected algorithm and digest. HMAC verification prints `VALID` or `INVALID`. File verification prints `MATCH` or `MISMATCH`.

## Limitations

This is an educational utility, not a complete password-storage system or key-management product. Do not hard-code real secrets in shell history or commit them to GitHub.
