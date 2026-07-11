"""WG-8 的 WGP-8（Welch-Gong 置换）和 WGT-8（Welch-Gong 变换）。

WGP-8 使用抽取因子 d=19: WGP-8(x) = x^19 (GF(2^8)中)。
WGT-8(x) = Tr(WGP-8(x))，将 GF(2^8) 映射到 GF(2)（输出1比特）。
"""

from gf256 import gf256_pow, gf256_trace


def _compute_wgp8_lut():
    """预计算 256 字节 WGP-8 查找表。

    WGP-8(x) = x^19（抽取因子 d=19，gcd(19,255)=1，
    因此这是 GF(2^8) 的一个置换）。
    """
    return [gf256_pow(x, 19) for x in range(256)]


WGP8_LUT = _compute_wgp8_lut()

WGT8_LUT = [gf256_trace(v) for v in WGP8_LUT]


def wgp8(x: int) -> int:
    """对 GF(2^8) 中的元素应用 WGP-8（Welch-Gong 置换）。

    WGP-8(x) = x^19，使用抽取因子 d=19。

    参数:
        x: GF(2^8) 中的元素，整数 0..255。

    返回:
        WGP-8 输出，整数 0..255。
    """
    return WGP8_LUT[x]


def wgt8(x: int) -> int:
    """通过查表对 GF(2^8) 中的元素应用 WGT-8（Welch-Gong 变换）。

    WGT-8(x) = Tr(WGP-8(x)) = Tr(x^19)，将 GF(2^8) 映射到 GF(2)。

    使用预计算的 WGT8_LUT，将迹运算降为 O(1) 查表。

    参数:
        x: GF(2^8) 中的元素，整数 0..255。

    返回:
        单个比特（0 或 1）。
    """
    return WGT8_LUT[x]
