# Changelog

All notable changes to DataVault are documented here.
The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and
the project adheres to Semantic Versioning.

## [1.0.0] — 2026-11-29

### Added / 新增
- Streaming authenticated encryption for files and folders (constant memory).
  文件与目录树的流式认证加密（恒定内存）。
- AES-256-GCM (default) and ChaCha20-Poly1305 ciphers with a nonce scheme that
  makes per-file reuse impossible (random 4-byte prefix + 64-bit counter).
  AES-256-GCM（默认）与 ChaCha20-Poly1305，随机前缀 + 计数器的 Nonce 方案从设计上杜绝复用。
- scrypt (n=65536, r=8, p=1) default KDF with hard minimums; PBKDF2-HMAC-SHA256
  fallback (600k iterations). scrypt 默认 KDF + 硬性下限，PBKDF2 备选。
- Encrypted metadata blob (filename/size/container) — directory listings never leak.
  加密元数据块，目录保险库不泄露文件清单。
- gzip-tar directory containers with traversal-safe extraction (no symlinks, no `..`).
  gzip-tar 目录容器，解包防路径穿越、不重建符号链接。
- `verify` command: keyless integrity check against the ciphertext SHA-256 trailer.
  `verify` 命令：无密钥校验密文 SHA-256。
- `info`, `keygen`, `shred`, `version` commands and clear exit codes (0 ok / 1
  auth+format errors / 2 usage).
  `info`、`keygen`、`shred`、`version` 子命令与清晰的退出码。
- 93 pytest tests (roundtrips, tampering, wrong keys, unsafe paths, CLI).
  93 个 pytest 用例。
- Bilingual documentation (EN + 中文), full file-format specification, security
  policy, Docker image, GitHub Actions CI (Python 3.10–3.13).
  中英双语文档、完整文件格式规范、安全策略、Docker 镜像与 CI。
