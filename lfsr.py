"""WG-8 流密码的 LFSR（线性反馈移位寄存器）。

20 级 LFSR，工作在 GF(2^8) 上，每级存储一个字节。
反馈多项式：l(x) = x^20 + x^9 + x^8 + x^7 + x^4 + x^3 + x^2 + x + ω
"""

from gf256 import gf256_mul, OMEGA
from wg_permutation import wgp8


NUM_STAGES = 20


class LFSR:
    """WG-8 密码的 20 级 FSR（工作于 GF(2^8)）。"""

    def __init__(self):
        self.state = [0] * NUM_STAGES

    def load_key_iv(self, key: bytes, iv: bytes) -> None:
        """将 80 比特密钥和 80 比特 IV 加载到 LFSR。

        对于 i = 0..9:
            S[2*i]   = 低半字节(key[i]) << 4 | 低半字节(iv[i])
            S[2*i+1] = 高半字节(key[i])       | 高半字节(iv[i]) >> 4

        参数:
            key: 10 字节（80 比特）。
            iv:  10 字节（80 比特）。

        异常:
            ValueError: 如果 key 或 IV 不是恰好 10 字节。
        """
        if len(key) != 10:
            raise ValueError(f"密钥必须为10字节，实际为 {len(key)}")
        if len(iv) != 10:
            raise ValueError(f"IV 必须为10字节，实际为 {len(iv)}")

        for i in range(10):
            self.state[2 * i] = ((key[i] & 0x0F) << 4) | (iv[i] & 0x0F)
            self.state[2 * i + 1] = (key[i] & 0xF0) | ((iv[i] >> 4) & 0x0F)

    def _linear_feedback(self) -> int:
        """计算线性反馈值。

        feedback = ω·S[0] + S[1] + S[2] + S[3] + S[4] + S[7] + S[8] + S[9]

        （所有运算在 GF(2^8) 中，'+' 是 XOR，'·' 是与 ω 的 GF 乘法）
        """
        s = self.state
        fb = gf256_mul(OMEGA, s[0])
        fb ^= s[1] ^ s[2] ^ s[3] ^ s[4] ^ s[7] ^ s[8] ^ s[9]
        return fb

    def clock_init(self) -> None:
        """初始化阶段时 LFSR 时钟。

        反馈包含非线性 WGP-8(S[19]) 项：
            new_value = linear_feedback XOR WGP-8(S[19])
        """
        fb = self._linear_feedback() ^ wgp8(self.state[19])
        self.state.pop(0)
        self.state.append(fb)

    def clock_run(self) -> None:
        """运行阶段时 LFSR 时钟。

        仅使用线性反馈（无 WGP-8 项）。
        """
        fb = self._linear_feedback()
        self.state.pop(0)
        self.state.append(fb)

    def get_state(self) -> list[int]:
        """返回当前 LFSR 状态的副本。"""
        return list(self.state)
