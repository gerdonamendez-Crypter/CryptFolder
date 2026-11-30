# CryptFolder（数据保险库）

**文件与文件夹的流式认证加密工具 / Streaming authenticated encryption for files and folders.**

CryptFolder 使用现代认证加密（AES-256-GCM / ChaCha20-Poly1305）和内存困难型密钥派生函数
scrypt 保护你的静态数据：备份、归档、文档、密钥、导出数据。它以恒定内存流式加密单个文件
或整个目录树，对每个字节进行防篡改认证，只有一个运行时依赖（`cryptography`）。

英文文档：[README.md](README.md) | 文件格式规范：[docs/FILE-FORMAT.md](docs/FILE-FORMAT.md)

---

## 它是什么

- **静态数据机密性**：密码或密钥文件 -> scrypt 派生 256 位密钥 -> AEAD 加密。
- **防篡改**：每个分块带认证标签；修改、重排、截断任何字节都会导致解密显式失败（退出码 1）。
- **隐私元数据**：原始文件名与大小放在加密元数据块内，目录加密不会泄露文件清单。
- **文件夹容器**：目录打包为 gzip tar 流边压缩边加密，全程零临时文件；解包拒绝
  `../` 路径穿越，绝不重建符号链接等特殊文件。
- **无密钥完整性检查**：`CryptFolder verify` 不需要密钥即可验证密文哈希与分块计数。

## 它不是什么

CryptFolder 与 age、GPG、VeraCrypt 同类，是**静态数据加密工具**。它不是可执行文件加壳器/
伪装器，不用于规避杀毒软件、EDR 或任何安全检测。请勿用它隐藏恶意代码。

---

## 安装

```bash
# 源码安装（Python 3.10+）
git clone https://github.com/YOUR-USERNAME/CryptFolder
cd CryptFolder
pip install .

# Docker
docker build -t CryptFolder .
docker run --rm -v "$PWD:/data" CryptFolder encrypt /data/secret.txt --password "..."
```

## 快速上手

```bash
# 交互式输入密码（不会留在 shell 历史里）
CryptFolder encrypt backup.tar            # 生成 backup.tar.dvault
CryptFolder verify   backup.tar.dvault    # 完整性校验（无需密码）
CryptFolder info     backup.tar.dvault    # 查看算法、KDF 参数、分块数
CryptFolder decrypt  backup.tar.dvault    # 还原 backup.tar

# 密钥文件工作流
CryptFolder keygen -o vault.key           # 32 字节随机密钥，权限 600
CryptFolder encrypt photos/ --keyfile vault.key
CryptFolder decrypt photos.dvault --keyfile vault.key -o restored-photos --overwrite

# 常用选项
CryptFolder encrypt secret.txt --cipher chacha20poly1305 --chunk-size 1mib
CryptFolder encrypt secret.txt --kdf pbkdf2 --pbkdf2-iters 1000000
CryptFolder encrypt secret.txt --erase-source      # 加密成功后粉碎明文
CryptFolder shred old-dump.sql --yes               # 多次覆写后删除
```

## 安全设计一览

| 关注点 | 方案 |
|---|---|
| 加密算法 | AES-256-GCM（默认）或 ChaCha20-Poly1305，96 位随机数 |
| 随机数复用 | 文件内不可能复用：4 字节文件级随机前缀 + 8 字节计数器；计数器 0 保留给加密元数据 |
| 密钥派生 | scrypt n=65536, r=8, p=1（64 MiB，可配置且有硬性下限）或 PBKDF2-HMAC-SHA256 60 万次迭代 |
| 元数据隐私 | 原始文件名/大小在加密元数据块内，目录保险库不泄露文件清单 |
| 分块绑定 | 每段密文的 AAD = 文件 UID + 头部摘要 + 上下文 + 计数器：阻断重排、拼接与头部替换攻击 |
| 完整性校验 | `verify` 在无密钥情况下重算密文 SHA-256 |
| 大文件 | 恒定内存流式处理，默认 4 MiB 分块（64 KiB – 64 MiB） |
| 粉碎删除 | 3 次随机覆写 + 1 次清零 + fsync + 删除（限制见 SECURITY.md） |

## 项目状态

- 93 个 pytest 用例：加解密回环、篡改/重排/截断、错误密码/密钥、危险 tar 路径、CLI 退出码。
- ruff 静态检查零告警；CI 在 Python 3.10–3.13 上运行 lint + 测试 + Docker 构建。
- 2027 路线图：后量子混合信封（ML-KEM-768 + X25519 密钥封装）、接收方公钥模式、
  Rust 核心加速超大文件。

## 许可证

MIT — 见 [LICENSE](LICENSE)。
