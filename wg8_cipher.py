"""
- 80 比特密钥和 80 比特 IV
- 20 级 LFSR（GF(2^8)）
- WGP-8（Welch-Gong 置换）——选取因子 d=19
- 输出：每时钟周期 1 比特密钥流
"""

from lfsr import LFSR, NUM_STAGES
from wg_permutation import wgt8

NUM_INIT_CLOCKS = 40


class WG8Cipher:
    """WG-8 流密码。"""

    def __init__(self, key: bytes, iv: bytes):
        """使用 80 比特密钥和 80 比特 IV 初始化 WG-8 密码。

        参数:
            key: 10 字节（80 比特）。
            iv:  10 字节（80 比特）。

        异常:
            ValueError: 如果 key 或 IV 不是恰好 10 字节。
        """
        self.lfsr = LFSR()
        self.lfsr.load_key_iv(key, iv)
        self._initialize()

    def _initialize(self) -> None:
        """运行 40 时钟初始化阶段。

        初始化期间，LFSR 反馈包含非线性 WGP-8(S[19]) 项，
        用于将密钥和 IV 混合到状态中。
        """
        for _ in range(NUM_INIT_CLOCKS):
            self.lfsr.clock_init()

    def _generate_bit(self) -> int:
        """生成单个密钥流比特。

        先时钟驱动 LFSR（线性反馈），然后提取 WGT-8(S[19])。

        返回:
            0 或 1。
        """
        self.lfsr.clock_run()
        return wgt8(self.lfsr.state[19])

    def generate_keystream(self, num_bits: int) -> bytes:
        """生成指定数量的密钥流比特。

        参数:
            num_bits: 要生成的密钥流比特数。

        返回:
            密钥流打包成字节（每个字节内 MSB 优先）。
            如果 num_bits 不是 8 的倍数，最后一个字节在 LSB 侧补零。
        """
        num_bytes = (num_bits + 7) // 8
        result = bytearray(num_bytes)
        for i in range(num_bits):
            bit = self._generate_bit()
            byte_idx = i // 8
            bit_idx = 7 - (i % 8)
            result[byte_idx] |= bit << bit_idx
        return bytes(result)

    def encrypt(self, plaintext: bytes) -> bytes:
        """使用 WG-8 密钥流加密明文。

        将明文与生成的密钥流异或。

        参数:
            plaintext: 要加密的数据。

        返回:
            密文（与明文长度相同）。
        """
        keystream = self.generate_keystream(len(plaintext) * 8)
        return bytes(p ^ k for p, k in zip(plaintext, keystream))

    def decrypt(self, ciphertext: bytes) -> bytes:
        """使用 WG-8 密钥流解密密文。

        WG-8 的解密与加密相同（基于 XOR）。

        参数:
            ciphertext: 要解密的数据。

        返回:
            明文（与密文长度相同）。
        """
        return self.encrypt(ciphertext)

    def reset(self, key: bytes, iv: bytes) -> None:
        """使用新的密钥和 IV 重新初始化密码。

        参数:
            key: 10 字节（80 比特）。
            iv:  10 字节（80 比特）。
        """
        self.__init__(key, iv)
