# Security Policy / 安全策略

## Reporting a vulnerability

Please use GitHub's **"Report a vulnerability"** (Security Advisories) instead of
opening a public issue. Expect an initial response within 7 days.
请使用 GitHub 的"Report a vulnerability"私密通道报告安全问题，不要公开发布 Issue。
我们会在 7 天内给出初步回复。

## Supported versions / 受支持版本

| Version | Supported |
|---|---|
| 1.0.x | yes |

## Threat model / 威胁模型

**Protects against / 防护范围**

- Offline guessing of weak passwords: scrypt (memory-hard) with enforced minimums.
  弱密码的离线猜测：scrypt 内存困难型 KDF + 硬性参数下限。
- Confidentiality and integrity of the encrypted payload: AEAD with per-chunk
  authentication, AAD bound to file identity/header/position.
  密文的机密性与完整性：逐块 AEAD 认证，AAD 绑定文件身份、公共头与位置。
- Tampering, chunk reordering, truncation, cross-file splicing, header-parameter
  substitution: all cause loud authentication failures.
  篡改、分块重排、截断、跨文件拼接、头部参数替换：全部显式失败。
- Metadata leakage in directory vaults: filenames/sizes are encrypted.
  目录保险库的元数据泄露：文件名与大小均被加密。

**Does NOT protect against / 不防护范围**

- Compromised endpoint (keylogger, memory scraping while the key is live), malware
  already on the machine. 端点已被入侵（键盘记录、内存抓取）或机器上已有恶意软件。
- Weak passwords chosen by the user — use long passphrases or keyfiles.
  用户自选的弱密码 — 请使用长口令或密钥文件。
- `shred` is best-effort: on SSDs with wear levelling, CoW filesystems (btrfs/ZFS)
  or journaled filesystems, overwritten blocks may persist elsewhere on the device.
  Use full-disk encryption for maximum assurance.
  `shred` 尽力而为：SSD 磨损均衡、写时复制与日志式文件系统可能让旧数据残留，
  最高保障请配合全盘加密。
- Traffic analysis or side channels; this tool encrypts data at rest only.
  流量分析与侧信道；本工具只保护静态数据。
- Post-quantum adversaries (planned: hybrid ML-KEM envelope in a future release).
  后量子攻击者（路线图已规划混合 ML-KEM 信封）。

## Scope note / 定位声明

DataVault is a data-at-rest encryption utility. It is not an executable
packer/crypter and is not designed to evade antivirus, EDR, or any security
control. Do not use it to conceal malicious code.
DataVault 是静态数据加密工具，不是可执行文件加壳/伪装器，不用于规避杀毒软件或任何安全
检测机制，请勿用于隐藏恶意代码。
