"""WG-8 变体实现 —— 可配置 WGP 抽取因子 d。

提供 create_variant(d) 工厂函数，生成具有不同 WGP-8(x)=x^d 的 WG-8 密码类。
"""
import sys, os
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from gf256 import gf256_mul, gf256_pow, gf256_trace, OMEGA

NUM_STAGES = 20
NUM_INIT_CLOCKS = 40

_LUT_CACHE = {}

def _get_luts(d: int):
    """缓存各 d 对应的 WGP/WGT 查找表。"""
    if d not in _LUT_CACHE:
        wgp = [gf256_pow(x, d) for x in range(256)]
        wgt = [gf256_trace(v) for v in wgp]
        _LUT_CACHE[d] = (wgp, wgt)
    return _LUT_CACHE[d]


class LFSR:
    def __init__(self):
        self.state = [0] * NUM_STAGES

    def load_key_iv(self, key: bytes, iv: bytes):
        if len(key) != 10:
            raise ValueError(f"密钥必须为10字节，实际为 {len(key)}")
        if len(iv) != 10:
            raise ValueError(f"IV 必须为10字节，实际为 {len(iv)}")
        for i in range(10):
            self.state[2*i] = ((key[i] & 0x0F) << 4) | (iv[i] & 0x0F)
            self.state[2*i+1] = (key[i] & 0xF0) | ((iv[i] >> 4) & 0x0F)

    def _linear_feedback(self):
        s = self.state
        fb = gf256_mul(OMEGA, s[0])
        fb ^= s[1] ^ s[2] ^ s[3] ^ s[4] ^ s[7] ^ s[8] ^ s[9]
        return fb

    def clock_init(self, wgp_lut):
        fb = self._linear_feedback() ^ wgp_lut[self.state[19]]
        self.state.pop(0); self.state.append(fb)

    def clock_run(self):
        fb = self._linear_feedback()
        self.state.pop(0); self.state.append(fb)

    def get_state(self):
        return list(self.state)


def create_variant(d: int):
    wgp_lut, wgt_lut = _get_luts(d)
    unique = len(set(wgp_lut))
    is_perm = (unique == 256)

    class WG8Variant:
        D = d
        NAME = f"WG-8(d={d})"
        IS_PERMUTATION = is_perm
        WGP_LUT = wgp_lut
        WGT_LUT = wgt_lut

        def __init__(self, key: bytes, iv: bytes):
            self.lfsr = LFSR()
            self.lfsr.load_key_iv(key, iv)
            for _ in range(NUM_INIT_CLOCKS):
                self.lfsr.clock_init(self.WGP_LUT)

        def _generate_bit(self):
            self.lfsr.clock_run()
            return self.WGT_LUT[self.lfsr.state[19]]

        def generate_keystream(self, num_bits: int):
            num_bytes = (num_bits + 7) // 8
            result = bytearray(num_bytes)
            for i in range(num_bits):
                bit = self._generate_bit()
                result[i // 8] |= bit << (7 - i % 8)
            return bytes(result)

        def encrypt(self, plaintext: bytes):
            ks = self.generate_keystream(len(plaintext) * 8)
            return bytes(p ^ k for p, k in zip(plaintext, ks))

        def decrypt(self, ciphertext: bytes):
            return self.encrypt(ciphertext)

    return WG8Variant
