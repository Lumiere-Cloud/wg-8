# WG-8（Welch-Gong）轻量级序列密码

## 算法概述

- **有限域**：GF(2^8)，不可约多项式 x^8 + x^4 + x^3 + x + 1 (0x11B)
- **LFSR**：20 级线性反馈移位寄存器，每级 8 比特
- **WGP-8**：Welch-Gong 置换，选取因子 d=19，WGP-8(x) = x^19
- **WGT-8**：Welch-Gong 变换，Tr(WGP-8(x))，输出 1 比特
- **密钥/IV**：80 比特密钥和 80 比特 IV
- **初始化**：40 个时钟周期，包含非线性反馈

## 模块结构

```
__init__.py          包导出
gf256.py             GF(2^8) 算术运算（加、乘、幂、迹）
wg_permutation.py    WGP-8 查找表、wgp8()、wgt8()
lfsr.py              20 级 LFSR，含 clock_init/clock_run
wg8_cipher.py        WG8Cipher：加密、解密、密钥流生成
test_wg8.py          单元测试与已知向量验证
```

## 使用方法

```python
from wg8_cipher import WG8Cipher

key = bytes([0x01, 0x23, 0x45, 0x67, 0x89, 0xAB, 0xCD, 0xEF, 0x01, 0x23])
iv  = bytes([0xFE, 0xDC, 0xBA, 0x98, 0x76, 0x54, 0x32, 0x10, 0xFE, 0xDC])

cipher = WG8Cipher(key, iv)
plaintext = b"Hello, WG-8!"
ciphertext = cipher.encrypt(plaintext)

cipher2 = WG8Cipher(key, iv)
decrypted = cipher2.decrypt(ciphertext)
assert decrypted == plaintext

keystream = cipher.generate_keystream(64)  # 64 比特 = 8 字节
```

## 运行测试

```bash
python test_wg8.py
```

## 注意事项

- 全零密钥/IV 会导致全零状态（LFSR 的固有数学性质），属于弱密钥情况，实际使用应避免。
- 密钥和 IV 必须恰好为 10 字节（80 比特）。

## 参考
- 算法原理讲解博客：[blog_algorithm.md](blog_algorithm.md)
- 开发博客：[devlog.md](devlog.md)
- Nawaz, Y. and Gong, G., "The WG Stream Cipher"
- Fan, X. and Gong, G., "WG-8: A Lightweight Stream Cipher for Resource-Constrained Smart Devices"
