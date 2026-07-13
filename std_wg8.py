"""WG-8（Welch-Gong）轻量级序列密码 —— 单文件整合实现。

有限域 GF(2^8) 使用不可约多项式：p(x) = x^8 + x^4 + x^3 + x + 1 (0x11B)
LFSR: 20 级，每级 8 比特，Fibonacci 型
WGP-8: 抽取因子 d=19，WGP-8(x) = x^19
密钥/IV: 80 比特（10 字节）
初始化: 40 个时钟周期
输出: 每时钟周期 1 比特
"""

# =============================================================================
# GF(2^8) 算术运算
# =============================================================================

IRR_POLY = 0x11B
IRR_POLY_LOW = 0x1B
OMEGA = 0x02


def gf256_add(a: int, b: int) -> int:
    return a ^ b


def gf256_mul(a: int, b: int) -> int:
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
    result = a
    val = a
    for _ in range(7):
        val = gf256_mul(val, val)
        result ^= val
    return result & 1


# =============================================================================
# WGP-8 / WGT-8 查找表
# =============================================================================

WGP8_LUT = [gf256_pow(x, 19) for x in range(256)]
WGT8_LUT = [gf256_trace(v) for v in WGP8_LUT]


def wgp8(x: int) -> int:
    return WGP8_LUT[x]


def wgt8(x: int) -> int:
    return WGT8_LUT[x]


# =============================================================================
# LFSR（线性反馈移位寄存器）
# =============================================================================

NUM_STAGES = 20


class LFSR:
    def __init__(self):
        self.state = [0] * NUM_STAGES

    def load_key_iv(self, key: bytes, iv: bytes) -> None:
        if len(key) != 10:
            raise ValueError(f"密钥必须为10字节，实际为 {len(key)}")
        if len(iv) != 10:
            raise ValueError(f"IV 必须为10字节，实际为 {len(iv)}")
        for i in range(10):
            self.state[2 * i] = ((key[i] & 0x0F) << 4) | (iv[i] & 0x0F)
            self.state[2 * i + 1] = (key[i] & 0xF0) | ((iv[i] >> 4) & 0x0F)

    def _linear_feedback(self) -> int:
        s = self.state
        fb = gf256_mul(OMEGA, s[0])
        fb ^= s[1] ^ s[2] ^ s[3] ^ s[4] ^ s[7] ^ s[8] ^ s[9]
        return fb

    def clock_init(self) -> None:
        fb = self._linear_feedback() ^ wgp8(self.state[19])
        self.state.pop(0)
        self.state.append(fb)

    def clock_run(self) -> None:
        fb = self._linear_feedback()
        self.state.pop(0)
        self.state.append(fb)

    def get_state(self) -> list[int]:
        return list(self.state)


# =============================================================================
# WG-8 密码类
# =============================================================================

NUM_INIT_CLOCKS = 40


class WG8Cipher:
    def __init__(self, key: bytes, iv: bytes):
        self.lfsr = LFSR()
        self.lfsr.load_key_iv(key, iv)
        self._initialize()

    def _initialize(self) -> None:
        for _ in range(NUM_INIT_CLOCKS):
            self.lfsr.clock_init()

    def _generate_bit(self) -> int:
        self.lfsr.clock_run()
        return wgt8(self.lfsr.state[19])

    def generate_keystream(self, num_bits: int) -> bytes:
        num_bytes = (num_bits + 7) // 8
        result = bytearray(num_bytes)
        for i in range(num_bits):
            bit = self._generate_bit()
            byte_idx = i // 8
            bit_idx = 7 - (i % 8)
            result[byte_idx] |= bit << bit_idx
        return bytes(result)

    def encrypt(self, plaintext: bytes) -> bytes:
        keystream = self.generate_keystream(len(plaintext) * 8)
        return bytes(p ^ k for p, k in zip(plaintext, keystream))

    def decrypt(self, ciphertext: bytes) -> bytes:
        return self.encrypt(ciphertext)

    def reset(self, key: bytes, iv: bytes) -> None:
        self.__init__(key, iv)


# =============================================================================
# WG-8 插件接口
# =============================================================================

class WG8Plugin:
    def get_info(self):
        return {
            "name": "WG-8",
            "type": "stream",
            "block_size": 0,
            "key_size": 80,
            "iv_size": 80,
            "description": "WG-8（Welch-Gong）轻量级序列密码，适用于资源受限的物联网设备",
        }

    def encrypt(self, plaintext: bytes, key: bytes) -> bytes:
        raise NotImplementedError("WG-8为序列密码，请使用generate_keystream")

    def generate_keystream(self, key: bytes, iv: bytes, length: int) -> bytes:
        cipher = WG8Cipher(key, iv)
        return cipher.generate_keystream(length * 8)
