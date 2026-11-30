# DataVault File Format Specification — Version 1.0

This document fully specifies the on-disk format of a `.dvault` file so that
independent implementations can read and write it.

本文档完整定义 `.dvault` 文件的磁盘格式，便于第三方独立实现读写。

All integers are little-endian unless marked **BE** (big-endian).

## 1. Top-level layout

```
+---------------------------+
| public header (72+ bytes) |
+---------------------------+
| encrypted metadata blob   |   (meta_len bytes, chunk counter 0)
+---------------------------+
| body frame 1              |   (chunk counter 1)
| body frame 2              |   (chunk counter 2)
| ...                       |
+---------------------------+
| trailer                   |
+---------------------------+
```

## 2. Public header

| offset | size | field |
|---|---|---|
| 0x00 | 4 | magic: ASCII `DVLT` (0x44 0x56 0x4C 0x54) |
| 0x04 | 1 | format version major (1) |
| 0x05 | 1 | format version minor (0) |
| 0x06 | 1 | cipher id: `1` = AES-256-GCM, `2` = ChaCha20-Poly1305 |
| 0x07 | 1 | KDF id: `1` = scrypt, `2` = PBKDF2-HMAC-SHA256 |
| 0x08 | 2 | salt length (8..64) |
| 0x0A | salt_len | KDF salt (16 bytes random in v1.0 writers) |
| +0x00 | 4 | scrypt n (u32) |
| +0x04 | 2 | scrypt r (u16) |
| +0x06 | 2 | scrypt p (u16) |
| +0x08 | 4 | PBKDF2 iteration count (u32, 0 when scrypt) |
| +0x0C | 4 | nonce prefix (random, per file) |
| +0x10 | 16 | file UID (random, per file) |
| +0x20 | 4 | chunk size in bytes (u32, 65536..67108864) |
| +0x24 | 8 | encrypted metadata length incl. 16-byte tag (u64) |

`+0x00` is relative to the first byte after the salt. Header size =
`10 + salt_len + 44` (72 bytes with the default 16-byte salt).

**header_digest** = SHA-256 over the exact serialized header bytes above.

## 3. KDF parameters

| KDF | derivation | enforced minimums |
|---|---|---|
| scrypt | RFC 7914, dkLen = 32 | n >= 16384, r >= 8, p >= 1, n <= 2^22 |
| PBKDF2 | HMAC-SHA256, dkLen = 32 | iterations >= 200000, <= 10000000 |

Readers MUST refuse headers below these minimums (fail closed).

## 4. Nonces

96-bit nonce per chunk = `nonce_prefix (4 bytes) || counter (8 bytes, BE)`.
Counter 0 is reserved for the metadata blob; body chunks count up from 1.
A writer MUST never repeat a (prefix, counter) pair.

## 5. AEAD encryption

Every plaintext is encrypted with the chosen AEAD under the derived key:

```
associated data = file_uid (16) || context (1) || counter (8, BE) || header_digest (32)
context: 0x01 = metadata blob, 0x02 = body chunk
ciphertext = AEAD.encrypt(nonce, plaintext, associated_data)   # includes 16-byte tag
```

The header digest in the AAD binds every ciphertext to ALL public parameters;
flipping any header byte makes authentication fail everywhere.

## 6. Encrypted metadata blob (counter 0)

UTF-8 JSON, sorted keys, compact separators:

```json
{"container": "raw", "filename": "secret data.bin", "size": 1048576}
{"container": "tar", "filename": "project"}
```

- `container: "raw"` — the body is the original file bytes (uncompressed).
- `container: "tar"` — the body is a gzip-compressed tar stream (PAX format,
  UTF-8 names). Readers MUST validate every member path against traversal
  (`..`, absolute paths) and MUST NOT recreate symlinks/hardlinks/devices.

## 7. Body frames

```
u32 LE cipher_length || ciphertext (cipher_length bytes)
65536+16 >= cipher_length >= 16
```

Body chunks are emitted with at most `chunk_size` plaintext bytes each; only
the final chunk may be short. An empty file has zero body frames.

## 8. Trailer

```
magic: 0x00 0x44 0x56 0x4C 0x54 0x41 0x49 0x4C 0x01  ("\x00DVLTAIL\x01", 9 bytes)
u32 LE json_length
UTF-8 JSON: {"chunks": <body chunk count>, "cipher_sha256": <hex>, "format": "DataVault-1"}
```

`cipher_sha256` = SHA-256 over the metadata ciphertext plus every body chunk's
ciphertext (tags included; the header and trailer itself are excluded).

**Trust note:** the trailer is a fast integrity channel, not a security
boundary. An attacker can rewrite it; actual authentication is provided solely
by the AEAD tags and AAD bindings. Readers MUST enforce chunk-count and digest
checks during decryption as well.
