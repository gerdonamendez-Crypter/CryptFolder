#!/usr/bin/env bash
# DataVault end-to-end smoke test / demo
set -euo pipefail
cd "$(mktemp -d)"
DV="python -m datavault"
echo "=== DataVault end-to-end demo (cwd: $(pwd)) ==="

$DV version

# 1. File encryption roundtrip
echo "Top secret 2027 planning data — confidential." > notes.txt
$DV encrypt notes.txt --password "demo-password"
$DV info notes.txt.dvault
$DV verify notes.txt.dvault
rm notes.txt
$DV decrypt notes.txt.dvault --password "demo-password"
echo "decrypted content: $(cat notes.txt)"

# 2. Wrong password must fail with exit code 1
if $DV decrypt notes.txt.dvault --password "wrong-password" 2>/dev/null; then
    echo "UNEXPECTED: wrong password accepted"; exit 1
else
    echo "wrong password correctly rejected (exit $?)"
fi

# 3. Keyfile workflow
$DV keygen -o vault.key
$DV encrypt notes.txt --keyfile vault.key --overwrite
$DV verify notes.txt.dvault
$DV decrypt notes.txt.dvault --keyfile vault.key --overwrite

# 4. Directory (tar.gz container) workflow
mkdir -p project/src project/docs
echo "print('hello')" > project/src/app.py
echo "# 中文文档 / Chinese docs" > project/docs/readme.md
$DV encrypt project --password "demo-password"
rm -rf project
$DV decrypt project.dvault --password "demo-password"
cat project/docs/readme.md

# 5. Tamper detection
dd if=/dev/urandom of=big.bin bs=1k count=300 2>/dev/null
$DV encrypt big.bin --password "demo-password" --chunk-size 64kib
python -c "
import sys
p='big.bin.dvault'
d=bytearray(open(p,'rb').read()); d[len(d)//2]^=0xFF; open(p,'wb').write(bytes(d))"
if $DV verify big.bin.dvault 2>/dev/null; then
    echo "UNEXPECTED: tampering undetected"; exit 1
else
    echo "tampering correctly detected (exit $?)"
fi

# 6. Shred
$DV shred notes.txt --yes
[ ! -f notes.txt ] && echo "notes.txt securely removed"

echo "=== ALL DEMO CHECKS PASSED ==="
