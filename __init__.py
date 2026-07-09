"""WG-8（Welch-Gong）轻量级序列密码实现。

模块：
    gf256           - GF(2^8) 算术运算
    wg_permutation  - WGP-8 和 WGT-8 变换
    lfsr            - LFSR 状态管理
    wg8_cipher      - WG-8 主密码类
"""

from wg8_cipher import WG8Cipher

__all__ = ['WG8Cipher']
