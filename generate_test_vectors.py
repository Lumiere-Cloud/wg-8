"""WG-8 测试向量生成器。

将输入空间（key + IV）划分为若干等价类，在每个类中抽样，
使用 std_wg8 生成密钥流，输出为 JSON 文件。
"""

import json
import os
import secrets

from std_wg8 import WG8Cipher


# ---------------------------------------------------------------------------
# 等价类定义
# ---------------------------------------------------------------------------

def _hex(b: bytes) -> str:
    return b.hex()


def _bytes_from_hex(s: str) -> bytes:
    return bytes.fromhex(s)


def _bytes_from_pattern(byte_val: int, length: int = 10) -> bytes:
    return bytes([byte_val] * length)


def _counting_bytes(start: int = 0, length: int = 10) -> bytes:
    return bytes((start + i) & 0xFF for i in range(length))


def _single_bit_byte(bit_pos: int) -> bytes:
    """构造一个 10 字节序列中仅第 bit_pos 位为 1 的密钥/IV。"""
    arr = bytearray(10)
    byte_idx = bit_pos // 8
    bit_idx = 7 - (bit_pos % 8)  # MSB first
    arr[byte_idx] = 1 << bit_idx
    return bytes(arr)


def _generate_keystream(key: bytes, iv: bytes, num_bytes: int = 32) -> str:
    cipher = WG8Cipher(key, iv)
    return cipher.generate_keystream(num_bytes * 8).hex()


def _make_vector(key: bytes, iv: bytes, length: int = 32) -> dict:
    return {
        "key": _hex(key),
        "iv": _hex(iv),
        "length": length,
        "keystream": _generate_keystream(key, iv, length),
    }


# ---------------------------------------------------------------------------
# 等价类集合
# ---------------------------------------------------------------------------

def class_zero_inputs(length: int = 32):
    """类 1：零值边界 —— key 和/或 IV 为全零或全一。"""
    zeros = bytes(10)
    ones = _bytes_from_pattern(0xFF)
    vectors = [
        _make_vector(zeros, zeros, length),
        _make_vector(zeros, ones, length),
        _make_vector(ones, zeros, length),
        _make_vector(ones, ones, length),
    ]
    return vectors, "ZERO_INPUTS: 密钥/IV 零值与全一边界"


def class_single_bit_key(length: int = 32):
    """类 2：密钥单比特活性 —— 仅在 key 的一个比特位置为 1。"""
    iv_zero = bytes(10)
    # 选取 7 个代表性 bit 位置：首、尾、字节边界、中间位置
    positions = [0, 7, 8, 31, 32, 39, 40, 63, 72, 79]
    vectors = []
    for pos in positions:
        key = _single_bit_byte(pos)
        vectors.append(_make_vector(key, iv_zero, length))
    return vectors, "SINGLE_BIT_KEY: 密钥单比特活性测试"


def class_single_bit_iv(length: int = 32):
    """类 3：IV 单比特活性 —— 仅在 IV 的一个比特位置为 1。"""
    key_zero = bytes(10)
    positions = [0, 7, 8, 31, 32, 39, 40, 63, 72, 79]
    vectors = []
    for pos in positions:
        iv = _single_bit_byte(pos)
        vectors.append(_make_vector(key_zero, iv, length))
    return vectors, "SINGLE_BIT_IV: IV 单比特活性测试"


def class_alternating_patterns(length: int = 32):
    """类 4：交替模式 —— 常见的测试模式（0xAA, 0x55, 0xC3, 0x3C 等）。"""
    patterns_key = [0xAA, 0x55, 0xC3, 0x3C, 0x0F, 0xF0, 0x69, 0x96]
    patterns_iv = [0x55, 0xAA, 0x3C, 0xC3, 0xF0, 0x0F, 0x96, 0x69]
    vectors = []
    for pk, pv in zip(patterns_key, patterns_iv):
        key = _bytes_from_pattern(pk)
        iv = _bytes_from_pattern(pv)
        vectors.append(_make_vector(key, iv, length))
    return vectors, "ALTERNATING_PATTERNS: 交替比特模式"


def class_counting_sequence(length: int = 32):
    """类 5：递增计数序列。"""
    vectors = [
        _make_vector(_counting_bytes(0), _counting_bytes(16), length),
        _make_vector(_counting_bytes(32), _counting_bytes(48), length),
        _make_vector(_counting_bytes(128), _counting_bytes(192), length),
    ]
    return vectors, "COUNTING_SEQUENCE: 递增计数序列"


def class_exhaustive_nibble(length: int = 32):
    """类 6：半字节全覆盖 —— 遍历 key 的首字节所有 256 种取值（IV 固定）。"""
    iv_fixed = _bytes_from_pattern(0x5A)
    vectors = []
    for b in range(256):
        key = bytes([b]) + bytes(9)
        vectors.append(_make_vector(key, iv_fixed, length))
    return vectors, "EXHAUSTIVE_NIBBLE: 首字节全覆盖（256 个）"


def class_random_samples(count: int = 10, length: int = 32):
    """类 7：伪随机抽样。"""
    vectors = []
    for _ in range(count):
        key = secrets.token_bytes(10)
        iv = secrets.token_bytes(10)
        vectors.append(_make_vector(key, iv, length))
    return vectors, f"RANDOM_SAMPLES: {count} 组随机抽样"


# ---------------------------------------------------------------------------
# 主生成逻辑
# ---------------------------------------------------------------------------

def generate(output_path: str = "test_vectors.json", length: int = 32):
    """生成测试向量并写入 JSON 文件。

    参数:
        output_path: 输出 JSON 文件路径。
        length: 每个向量生成的密钥流字节数。
    """
    classes = [
        class_zero_inputs(length),
        class_single_bit_key(length),
        class_single_bit_iv(length),
        class_alternating_patterns(length),
        class_counting_sequence(length),
        class_random_samples(10, length),
    ]

    all_vectors = []
    for vectors, label in classes:
        all_vectors.extend(vectors)
        print(f"  {label}: {len(vectors)} 个向量")

    with open(output_path, "w") as f:
        json.dump(all_vectors, f, indent=2, ensure_ascii=False)

    print(f"\n总计 {len(all_vectors)} 个测试向量已写入 {output_path}")


def generate_with_exhaustive(output_path: str = "test_vectors_full.json", length: int = 32):
    """包含穷举类的大规模向量生成（用于全面验证）。"""
    classes = [
        class_zero_inputs(length),
        class_single_bit_key(length),
        class_single_bit_iv(length),
        class_alternating_patterns(length),
        class_counting_sequence(length),
        class_exhaustive_nibble(length),       # 256 个
        class_random_samples(10, length),
    ]

    all_vectors = []
    for vectors, label in classes:
        all_vectors.extend(vectors)
        print(f"  {label}: {len(vectors)} 个向量")

    with open(output_path, "w") as f:
        json.dump(all_vectors, f, indent=2, ensure_ascii=False)

    print(f"\n总计 {len(all_vectors)} 个测试向量已写入 {output_path}")


# ---------------------------------------------------------------------------
# 验证工具
# ---------------------------------------------------------------------------

def verify_vector(vec: dict) -> bool:
    """验证单个测试向量的正确性。"""
    key = bytes.fromhex(vec["key"])
    iv = bytes.fromhex(vec["iv"])
    length = vec["length"]
    expected_ks = bytes.fromhex(vec["keystream"])
    actual_ks = WG8Cipher(key, iv).generate_keystream(length * 8)
    return actual_ks == expected_ks


def verify_all(json_path: str) -> int:
    """验证 JSON 文件中所有测试向量。"""
    with open(json_path) as f:
        vectors = json.load(f)
    failed = 0
    for i, vec in enumerate(vectors):
        if not verify_vector(vec):
            print(f"  FAIL 向量 {i}: key={vec['key']}, iv={vec['iv']}")
            failed += 1
    total = len(vectors)
    print(f"验证完成: {total - failed}/{total} 通过"
          + (f", {failed} 失败" if failed else ""))
    return failed


# ---------------------------------------------------------------------------
# 命令行入口
# ---------------------------------------------------------------------------

if __name__ == "__main__":
    import sys

    if len(sys.argv) > 1 and sys.argv[1] == "--verify":
        path = sys.argv[2] if len(sys.argv) > 2 else "test_vectors.json"
        sys.exit(verify_all(path))
    elif len(sys.argv) > 1 and sys.argv[1] == "--full":
        path = sys.argv[2] if len(sys.argv) > 2 else "test_vectors_full.json"
        generate_with_exhaustive(path)
    else:
        path = sys.argv[1] if len(sys.argv) > 1 else "test_vectors.json"
        generate(path)
