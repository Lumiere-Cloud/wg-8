"""WG-8 变体安全性/性能对比分析工具。

比较以下 WGP 抽取因子 d 的 WG-8 变体：
  d=19  (原版，置换)    WGP(x) = x^19
  d=7   (置换)           WGP(x) = x^7
  d=253 (置换)           WGP(x) = x^253 = x^{-2}
  d=3   (非置换对照)     WGP(x) = x^3

分析指标：
  1. WGP S-box 差分均匀度 (Differential Uniformity)  ——  抗差分攻击能力
  2. WGT 布尔函数非线性度 (Nonlinearity)               ——  抗线性攻击能力
  3. 密钥流生成吞吐量 (Throughput)                      ——  运行速度
"""

import sys, os, math, time, secrets, json
from collections import Counter

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from gf256 import gf256_mul, gf256_pow, gf256_trace
from variants.wg8_variant import create_variant

VARIANTS = [
    (19,  "d=19 (original, permutation)"),
    (7,   "d=7 (permutation)"),
    (253, "d=253 (permutation, x^{-2})"),
    (3,   "d=3 (NON-permutation, control)"),
]


# =============================================================================
# 1. 置换性质
# =============================================================================

def check_permutation(wgp_lut):
    unique = set(wgp_lut)
    is_perm = len(unique) == 256
    return {"is_permutation": is_perm, "unique_values": len(unique)}


# =============================================================================
# 2. WGP S-box 差分均匀度
# =============================================================================

def compute_ddt(wgp_lut):
    """计算差分分布表 (DDT) 与差分均匀度 delta。
    DDT[a][b] = |{x: WGP(x+a) + WGP(x) = b}|
    """
    n = 256
    ddt = [[0] * n for _ in range(n)]
    for x in range(n):
        for a in range(1, n):
            out_diff = wgp_lut[x] ^ wgp_lut[x ^ a]
            ddt[a][out_diff] += 1
    delta = max(ddt[a][b] for a in range(1, n) for b in range(1, n))
    return delta


def ddt_summary(delta):
    if delta <= 4:
        rating = "Excellent"
    elif delta <= 8:
        rating = "Good"
    elif delta <= 16:
        rating = "Fair"
    else:
        rating = "Weak"
    return {"delta": delta, "rating": rating}


# =============================================================================
# 3. WGT 布尔函数非线性度 (Walsh-Hadamard 变换)
# =============================================================================

def compute_nonlinearity(wgt_lut):
    """计算 WGT(x)=Tr(x^d) 布尔函数的 Walsh-Hadamard 谱与非线性度。
    N = 128 - (1/2) * max|W(omega)|
    """
    n = 256
    walsh = []
    for omega in range(n):
        val = 0
        for x in range(n):
            tr = gf256_trace(gf256_mul(omega, x))
            val += 1 if (wgt_lut[x] ^ tr) == 0 else -1
        walsh.append(val)
    max_abs = max(abs(w) for w in walsh)
    nonlinearity = 128 - max_abs // 2
    return nonlinearity


def nl_summary(nl):
    if nl >= 112:
        rating = "Excellent"
    elif nl >= 100:
        rating = "Good"
    elif nl >= 90:
        rating = "Fair"
    else:
        rating = "Weak"
    return {"nonlinearity": nl, "rating": rating}


# =============================================================================
# 4. 吞吐量基准测试
# =============================================================================

def benchmark(variant_cls, num_bytes=100000, iterations=2):
    times = []
    for _ in range(iterations):
        key = secrets.token_bytes(10)
        iv = secrets.token_bytes(10)
        cipher = variant_cls(key, iv)
        t0 = time.perf_counter()
        cipher.generate_keystream(num_bytes * 8)
        t1 = time.perf_counter()
        times.append(t1 - t0)
    avg_time = sum(times) / len(times)
    throughput = (num_bytes * 8) / avg_time / 1e6  # Mbps
    return {"throughput_mbps": round(throughput, 2), "avg_time_s": round(avg_time, 3)}


# =============================================================================
# 5. 主分析
# =============================================================================

def main():
    results = {}
    sep = "-" * 70

    print(sep)
    print("  WG-8 Variant Security & Performance Analysis")
    print(sep)

    for d, label in VARIANTS:
        print(f"\n>>> Variant: {label}")
        cls = create_variant(d)
        wgp, wgt = cls.WGP_LUT, cls.WGT_LUT

        # (a) 置换性
        perm = check_permutation(wgp)
        p_str = "YES (bijection)" if perm["is_permutation"] else \
                f"NO (only {perm['unique_values']}/256 unique outputs)"

        # (b) 差分均匀度
        delta = compute_ddt(wgp)
        ds = ddt_summary(delta)

        # (c) 非线性度
        nl = compute_nonlinearity(wgt)
        ns = nl_summary(nl)

        # (d) 吞吐量
        bm = benchmark(cls, num_bytes=100000, iterations=2)

        print(f"    Permutation : {p_str}")
        print(f"    Delta       : {delta}  ({ds['rating']})")
        print(f"    Nonlinearity: {nl} / 120  ({ns['rating']})")
        print(f"    Throughput  : {bm['throughput_mbps']} Mbps")

        results[d] = {
            "label": label.rstrip(")").split("(")[0].strip(),
            "d": d,
            "is_permutation": perm["is_permutation"],
            "delta": delta,
            "delta_rating": ds["rating"],
            "nonlinearity": nl,
            "nl_rating": ns["rating"],
            "throughput_mbps": bm["throughput_mbps"],
        }

    # ---- 汇总表 ----
    print(f"\n{sep}")
    print("  SUMMARY TABLE")
    print(sep)
    h = f"{'d':>5} | {'Perm':>5} | {'Delta':>6} | {'Delta Rating':>13} | {'N':>4} | {'NL Rating':>10} | {'Throughput':>10}"
    print(h)
    print("-" * len(h))
    for d, _ in VARIANTS:
        r = results[d]
        pm = "YES" if r["is_permutation"] else "NO"
        print(f"{r['d']:>5} | {pm:>5} | {r['delta']:>6} | {r['delta_rating']:>13} | {r['nonlinearity']:>4} | {r['nl_rating']:>10} | {r['throughput_mbps']:>9.2f} Mbps")

    # ---- 导出 JSON ----
    export = {str(r["d"]): {
        "d": r["d"],
        "label": r["label"],
        "is_permutation": r["is_permutation"],
        "differential_uniformity": r["delta"],
        "nonlinearity": r["nonlinearity"],
        "throughput_mbps": r["throughput_mbps"],
    } for r in results.values()}

    out_path = os.path.join(os.path.dirname(__file__), "comparison_results.json")
    with open(out_path, "w") as f:
        json.dump(export, f, indent=2, ensure_ascii=False)
    print(f"\nResults exported to: {out_path}")
    print(sep)

    return results


if __name__ == "__main__":
    main()
