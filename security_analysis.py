"""WG-8 安全性分析工具集。

包含：
  1. Berlekamp-Massey 算法 — 二进制序列线性复杂度与极小多项式
  2. 差分分析 — 密钥/IV 单比特翻转在初始化阶段的扩散
  3. 相关免疫分析 — 输出比特与内部状态的线性相关性
  4. 密钥/IV 敏感性统计 — 密文差异率
"""

import sys
import os
import math
import secrets

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
from std_wg8 import WG8Cipher, LFSR, wgt8, NUM_STAGES, NUM_INIT_CLOCKS


# =============================================================================
# 1. Berlekamp-Massey 算法
# =============================================================================

def berlekamp_massey(bits: list[int]) -> tuple[list[int], int]:
    """对二进制序列执行 BM 算法，返回 (连接多项式系数, 线性复杂度)。

    参数:
        bits: 输入二进制序列 (0/1 列表)。

    返回:
        (C, L): C 为连接多项式系数列表（C[0]=1 省略），L 为线性复杂度。
    """
    n = len(bits)
    C = [0] * n
    B = [0] * n
    C[0] = B[0] = 1
    L = 0
    m = -1
    b = 1

    for i in range(n):
        d = bits[i]
        for j in range(1, L + 1):
            d ^= C[j] & bits[i - j]
        if d == 0:
            continue
        T = C[:]
        for j in range(i - m, n):
            C[j] ^= B[j - (i - m)]
        if 2 * L <= i:
            L = i + 1 - L
            B = T[:]
            m = i
            b = d

    return C[:L + 1], L


def compute_linear_complexity_profile(keystream_bits: list[int], window: int = 200):
    """计算线性复杂度轮廓（滑动窗口 BM）。"""
    profile = []
    for i in range(window, len(keystream_bits) + 1, window):
        _, L = berlekamp_massey(keystream_bits[:i])
        profile.append((i, L))
    return profile


# =============================================================================
# 2. 差分分析
# =============================================================================

def _get_lfsr_state_after_init(key: bytes, iv: bytes) -> list[int]:
    """返回初始化后的 LFSR 状态副本（20 字节）。"""
    lfsr = LFSR()
    lfsr.load_key_iv(key, iv)
    for _ in range(NUM_INIT_CLOCKS):
        lfsr.clock_init()
    return lfsr.get_state()


def _flip_bit(data: bytes, bit_pos: int) -> bytes:
    """将 data 中第 bit_pos 位翻转（全局比特索引，MSB 优先）。"""
    arr = bytearray(data)
    byte_idx = bit_pos // 8
    bit_idx = 7 - (bit_pos % 8)
    arr[byte_idx] ^= 1 << bit_idx
    return bytes(arr)


def differential_analysis(key: bytes, iv: bytes) -> dict:
    """对密钥和 IV 的每个比特位进行差分分析。

    返回:
        {
            "key_diffs": [{ "bit": i, "diff_bytes": n, "diff_rate": f }],
            "iv_diffs":  [{ "bit": i, "diff_bytes": n, "diff_rate": f }],
        }
    """
    base_state = _get_lfsr_state_after_init(key, iv)
    result = {"key_diffs": [], "iv_diffs": []}

    for bit_pos in range(80):
        diff_key = _flip_bit(key, bit_pos)
        diff_state = _get_lfsr_state_after_init(diff_key, iv)
        diff_count = sum(1 for a, b in zip(base_state, diff_state) if a != b)
        result["key_diffs"].append({
            "bit": bit_pos,
            "diff_bytes": diff_count,
            "diff_rate": diff_count / NUM_STAGES,
        })

    for bit_pos in range(80):
        diff_iv = _flip_bit(iv, bit_pos)
        diff_state = _get_lfsr_state_after_init(key, diff_iv)
        diff_count = sum(1 for a, b in zip(base_state, diff_state) if a != b)
        result["iv_diffs"].append({
            "bit": bit_pos,
            "diff_bytes": diff_count,
            "diff_rate": diff_count / NUM_STAGES,
        })

    return result


def differential_trace(key: bytes, iv: bytes, bit_pos: int, is_key: bool = True) -> list[dict]:
    """追踪单比特差分在初始化过程中的扩散。"""
    diff_input = _flip_bit(key if is_key else iv, bit_pos)

    lfsr_base = LFSR()
    lfsr_base.load_key_iv(key, iv)
    lfsr_diff = LFSR()
    lfsr_diff.load_key_iv(diff_input, iv if is_key else _flip_bit(iv, bit_pos))

    trace = []
    for clock in range(NUM_INIT_CLOCKS):
        lfsr_base.clock_init()
        lfsr_diff.clock_init()
        diff_count = sum(1 for a, b in zip(lfsr_base.state, lfsr_diff.state) if a != b)
        trace.append({"clock": clock + 1, "diff_bytes": diff_count, "diff_rate": diff_count / NUM_STAGES})

    return trace


# =============================================================================
# 3. 相关免疫分析
# =============================================================================

def collect_state_output_pairs(key: bytes, iv: bytes, num_bits: int = 10000) -> tuple[list[int], list[int]]:
    """收集输出比特与对应的 LFSR 内部状态比特。

    返回:
        (output_bits, state_bits_matrix):
        output_bits[i] 是第 i 个时钟的输出比特，
        state_bits_matrix[i] 是 20×8=160 比特的内部状态。
    """
    lfsr = LFSR()
    lfsr.load_key_iv(key, iv)
    for _ in range(NUM_INIT_CLOCKS):
        lfsr.clock_init()

    outputs = []
    states = []

    for _ in range(num_bits):
        lfsr.clock_run()
        bit = wgt8(lfsr.state[NUM_STAGES - 1])
        outputs.append(bit)

        # 将 20 字节状态展平为 160 比特
        state_bits = []
        for byte_val in lfsr.state:
            for b in range(8):
                state_bits.append((byte_val >> (7 - b)) & 1)
        states.append(state_bits)

    return outputs, states


def correlation_immunity(outputs: list[int], states: list[list[int]]) -> list[dict]:
    """计算每个内部状态比特与输出比特的相关系数。

    相关系数 = (count_11 * count_00 - count_10 * count_01) / sqrt(prod)
    范围 [-1, 1]，接近 0 表示无关。
    """
    n = len(outputs)
    num_state_bits = len(states[0])
    results = []

    for pos in range(num_state_bits):
        n00 = n01 = n10 = n11 = 0
        for i in range(n):
            s = states[i][pos]
            o = outputs[i]
            if s == 0 and o == 0:
                n00 += 1
            elif s == 0 and o == 1:
                n01 += 1
            elif s == 1 and o == 0:
                n10 += 1
            else:
                n11 += 1

        denom = math.sqrt((n11 + n10) * (n01 + n00) * (n11 + n01) * (n10 + n00))
        if denom == 0:
            corr = 0.0
        else:
            corr = (n11 * n00 - n10 * n01) / denom

        stage = pos // 8
        bit_in_byte = pos % 8
        results.append({
            "state_bit": pos,
            "stage": stage,
            "bit_in_byte": bit_in_byte,
            "correlation": corr,
            "abs_correlation": abs(corr),
        })

    return results


# =============================================================================
# 4. 密钥/IV 敏感性测试
# =============================================================================

def key_iv_sensitivity(key: bytes, iv: bytes, num_samples: int = 80, num_bytes: int = 32) -> dict:
    """测试密钥和 IV 单比特翻转后的密文差异率。"""
    cipher = WG8Cipher(key, iv)
    base_keystream = cipher.generate_keystream(num_bytes * 8)

    key_flip_rates = []
    iv_flip_rates = []

    for bit_pos in range(num_samples):
        diff_key = _flip_bit(key, bit_pos)
        diff_cipher = WG8Cipher(diff_key, iv)
        diff_ks = diff_cipher.generate_keystream(num_bytes * 8)

        total_bits = num_bytes * 8
        diff_bits = sum(
            1 for i in range(total_bits)
            if ((base_keystream[i // 8] >> (7 - i % 8)) & 1)
               != ((diff_ks[i // 8] >> (7 - i % 8)) & 1)
        )
        key_flip_rates.append(diff_bits / total_bits)

    for bit_pos in range(num_samples):
        diff_iv = _flip_bit(iv, bit_pos)
        diff_cipher = WG8Cipher(key, diff_iv)
        diff_ks = diff_cipher.generate_keystream(num_bytes * 8)

        total_bits = num_bytes * 8
        diff_bits = sum(
            1 for i in range(total_bits)
            if ((base_keystream[i // 8] >> (7 - i % 8)) & 1)
               != ((diff_ks[i // 8] >> (7 - i % 8)) & 1)
        )
        iv_flip_rates.append(diff_bits / total_bits)

    return {
        "key_flip_rates": key_flip_rates,
        "iv_flip_rates": iv_flip_rates,
        "key_mean": sum(key_flip_rates) / len(key_flip_rates),
        "key_min": min(key_flip_rates),
        "key_max": max(key_flip_rates),
        "iv_mean": sum(iv_flip_rates) / len(iv_flip_rates),
        "iv_min": min(iv_flip_rates),
        "iv_max": max(iv_flip_rates),
    }


# =============================================================================
# 5. 线性复杂度分析（针对多组密钥）
# =============================================================================

def linear_complexity_batch(num_keys: int = 5, bits_per_key: int = 1000) -> list[dict]:
    """对多组随机密钥/IV 计算线性复杂度。"""
    results = []
    for _ in range(num_keys):
        key = secrets.token_bytes(10)
        iv = secrets.token_bytes(10)
        cipher = WG8Cipher(key, iv)
        ks = cipher.generate_keystream(bits_per_key)

        bits = []
        for byte_val in ks:
            for b in range(8):
                bits.append((byte_val >> (7 - b)) & 1)

        bits = bits[:bits_per_key]
        poly, L = berlekamp_massey(bits)

        # 计算轮廓
        profile = compute_linear_complexity_profile(bits, window=100)

        results.append({
            "key_hex": key.hex(),
            "iv_hex": iv.hex(),
            "sequence_length": len(bits),
            "linear_complexity": L,
            "complexity_ratio": L / len(bits),
            "poly_degree": len(poly) - 1 if poly else 0,
            "profile": profile,
        })

    return results


# =============================================================================
# 命令行入口
# =============================================================================

def print_separator(title: str):
    print(f"\n{'='*60}")
    print(f"  {title}")
    print(f"{'='*60}")


if __name__ == "__main__":
    seed_key = bytes([0x01, 0x23, 0x45, 0x67, 0x89, 0xAB, 0xCD, 0xEF, 0x01, 0x23])
    seed_iv  = bytes([0xFE, 0xDC, 0xBA, 0x98, 0x76, 0x54, 0x32, 0x10, 0xFE, 0xDC])

    # ── 线性复杂度 ──
    print_separator("1. 线性复杂度分析 (Berlekamp-Massey)")
    lc_results = linear_complexity_batch(num_keys=5, bits_per_key=1000)
    for r in lc_results:
        print(f"  序列长度: {r['sequence_length']}, "
              f"线性复杂度: {r['linear_complexity']}, "
              f"比值: {r['complexity_ratio']:.4f}, "
              f"多项式次数: {r['poly_degree']}")
    avg_lc = sum(r['linear_complexity'] for r in lc_results) / len(lc_results)
    print(f"  平均线性复杂度: {avg_lc:.1f} / {lc_results[0]['sequence_length']} = {avg_lc/lc_results[0]['sequence_length']:.4f}")

    # ── 差分分析 ──
    print_separator("2. 差分分析（初始化后状态差异）")
    diff = differential_analysis(seed_key, seed_iv)
    key_diffs = [d["diff_bytes"] for d in diff["key_diffs"]]
    iv_diffs  = [d["diff_bytes"] for d in diff["iv_diffs"]]
    print(f"  密钥翻转: 平均差异 = {sum(key_diffs)/len(key_diffs):.2f}/{NUM_STAGES}"
          f" ({sum(key_diffs)/len(key_diffs)/NUM_STAGES*100:.1f}%)")
    print(f"  IV翻转:   平均差异 = {sum(iv_diffs)/len(iv_diffs):.2f}/{NUM_STAGES}"
          f" ({sum(iv_diffs)/len(iv_diffs)/NUM_STAGES*100:.1f}%)")

    # 单比特差分追踪
    print_separator("3. 差分传播追踪")
    trace = differential_trace(seed_key, seed_iv, bit_pos=0, is_key=True)
    for t in trace[:5]:
        print(f"  时钟 {t['clock']:2d}: 差异 {t['diff_bytes']}/{NUM_STAGES} ({t['diff_rate']*100:.0f}%)")
    print(f"  ...")
    for t in trace[-3:]:
        print(f"  时钟 {t['clock']:2d}: 差异 {t['diff_bytes']}/{NUM_STAGES} ({t['diff_rate']*100:.0f}%)")

    max_diff = max(t["diff_bytes"] for t in trace)
    first_full = next((t["clock"] for t in trace if t["diff_bytes"] == NUM_STAGES), None)
    print(f"  最大差异字节数: {max_diff}/{NUM_STAGES}")
    if first_full:
        print(f"  首次完全扩散时钟: {first_full}")
    else:
        print(f"  未达到完全扩散（{NUM_INIT_CLOCKS} 时钟内最大 {max_diff}/{NUM_STAGES}）")

    # ── 相关免疫分析 ──
    print_separator("4. 相关免疫分析")
    outputs, states = collect_state_output_pairs(seed_key, seed_iv, num_bits=5000)
    corr = correlation_immunity(outputs, states)
    max_corr = max(corr, key=lambda x: x["abs_correlation"])
    min_corr = min(corr, key=lambda x: x["abs_correlation"])
    print(f"  最大相关系数: bit={max_corr['state_bit']} (stage={max_corr['stage']}, "
          f"byte_bit={max_corr['bit_in_byte']}), r={max_corr['correlation']:.6f}")
    print(f"  最小相关系数: bit={min_corr['state_bit']}, r={min_corr['correlation']:.6f}")

    # 统计
    strong_corr = [c for c in corr if c["abs_correlation"] > 0.05]
    print(f"  |r| > 0.05 的比特数: {len(strong_corr)} / {len(corr)}")
    print(f"  |r| > 0.10 的比特数: {len([c for c in corr if c['abs_correlation'] > 0.10])} / {len(corr)}")
    print(f"  相关系数均方根: {math.sqrt(sum(c['correlation']**2 for c in corr)/len(corr)):.6f}")

    # ── 密钥/IV 敏感性 ──
    print_separator("5. 密钥/IV 敏感性（32 字节密钥流差异率）")
    sens = key_iv_sensitivity(seed_key, seed_iv)
    print(f"  密钥翻转差异率: 均值={sens['key_mean']*100:.2f}%, "
          f"最小={sens['key_min']*100:.2f}%, 最大={sens['key_max']*100:.2f}%")
    print(f"  IV翻转差异率:   均值={sens['iv_mean']*100:.2f}%, "
          f"最小={sens['iv_min']*100:.2f}%, 最大={sens['iv_max']*100:.2f}%")

    # ── 周期估计 ──
    print_separator("6. 周期估计")
    print(f"  LFSR 状态比特数: {NUM_STAGES * 8} = {NUM_STAGES * 8}")
    print(f"  理论最大周期: 2^{NUM_STAGES * 8} - 1 = 2^{NUM_STAGES * 8} - 1")
    print(f"  实际周期取决于反馈多项式 l(x) 是否为 GF(2^8) 上的本原多项式")
    print(f"  若为本原多项式，周期 = 2^{NUM_STAGES * 8} - 1，约 10^{int(math.log10(2**(NUM_STAGES*8)))} 量级")
