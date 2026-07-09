"""WG-8 流密码的 GF(2^8) 算术运算。

有限域 GF(2^8) 使用不可约多项式：
    p(x) = x^8 + x^4 + x^3 + x + 1  (0x11B)
"""

IRR_POLY = 0x11B
IRR_POLY_LOW = 0x1B  # 0x11B 的低8位 (x^4 + x^3 + x + 1)
OMEGA = 0x02          # 本原元 ω


def gf256_add(a: int, b: int) -> int:
    """GF(2^8) 加法（XOR）。"""
    return a ^ b


def gf256_mul(a: int, b: int) -> int:
    """使用不可约多项式 0x11B 在 GF(2^8) 中做乘法。"""
    result = 0
    for _ in range(8):
        if b & 1:
            result ^= a
        carry = a & 0x80
        a = (a << 1) & 0xFF
        if carry:
            a ^= IRR_POLY_LOW
        b >>= 1
    return result


def gf256_pow(a: int, exp: int) -> int:
    """将 GF(2^8) 中的元素提升到非负整数次幂。"""
    if a == 0:
        return 0 if exp > 0 else 1
    result = 1
    base = a
    while exp > 0:
        if exp & 1:
            result = gf256_mul(result, base)
        base = gf256_mul(base, base)
        exp >>= 1
    return result


def gf256_trace(a: int) -> int:
    """计算 GF(2^8) 中元素到 GF(2) 的迹。

    Tr(x) = x + x^2 + x^4 + x^8 + x^16 + x^32 + x^64 + x^128
    返回 0 或 1（单个比特）。
    """
    result = a
    val = a
    for _ in range(7):
        val = gf256_mul(val, val)
        result ^= val
    return result & 1
