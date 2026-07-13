# WG-8 开发日志

## 项目信息

WG-8（Welch-Gong）轻量级序列密码实现和分析

---

## 2026-07-09 开发记录

### 阶段一：需求分析与架构设计

**任务**：理解算法规范，设计模块结构。

**决策**：
- 将实现拆分为 6 个模块：`gf256.py`、`wg_permutation.py`、`lfsr.py`、`wg8_cipher.py`、`test_wg8.py`、`__init__.py`
- 采用自底向上的构建方式：先基础算术，再密码原语，最后组装为密码类

---

### 阶段二：GF(2⁸) 算术实现

**文件**：`gf256.py`

**关键实现**：
- **乘法**使用标准移位-加算法，带 0x1B 模约减
- **幂运算**使用快速幂算法
- **迹函数**通过 7 轮平方-累加实现

**验证**：
- 乘法单位元、零元、交换律的测试
- 迹函数输出范围验证（始终为 0 或 1）

```python
# 乘法过程示意
def gf256_mul(a, b):
    result = 0
    for _ in range(8):      # 8 轮迭代
        if b & 1: result ^= a
        if a & 0x80:         # 有进位，约减
            a = (a << 1) ^ 0x1B
        else:
            a <<= 1
        b >>= 1
    return result
```

**测试运行**：9 项 GF 测试全部通过。

---

### 阶段三：WGP-8 / WGT-8 查表实现

**文件**：`wg_permutation.py`

**关键实现**：
- 预计算 256 字节 WGP-8 查找表（模块加载时计算一次）
- 预计算 256 比特 WGT-8 查找表，将迹函数降为 O(1) 查表
- `wgp8(x)` 为 O(1) 查表操作
- `wgt8(x)` 使用 `WGT8_LUT` 直接查表，不再调用 `gf256_trace`

**验证**：
- WGP-8 LUT 大小恰好为 256
- WGP-8 LUT 中 256 个值互不相同（确认为置换）
- 排序后验证即为 `range(256)`（确认双射）
- WGT-8 LUT 与逐元素调用 `gf256_trace(WGP8_LUT[x])` 结果一致

**技术细节**：使用 Python 列表推导式预计算：

```python
WGP8_LUT = [gf256_pow(x, 19) for x in range(256)]
WGT8_LUT = [gf256_trace(v) for v in WGP8_LUT]
```

**测试运行**：7 项 WGP 测试全部通过。

---

### 阶段四：LFSR 状态管理

**文件**：`lfsr.py`

**关键实现**：
- 20 级 Fibonacci 型 LFSR
- 线性反馈函数 `_linear_feedback()` 对应多项式 $l(x) = x^{20} + x^{9} + x^{8} + x^{7} + x^{4} + x^{3} + x^{2} + x + ω$
- 两组不同的时钟函数：`clock_init()` 与 `clock_run()`
- 密钥/IV 加载采用半字节交错方式

**反馈多项式分析**：
$l(x) = x^{20} + x^{9} + x^{8} + x^{7} + x^{4} + x^{3} + x^{2} + x + ω$

等价于：
$x^{20} = x^{9} + x^{8} + x^{7} + x^{4} + x^{3} + x^{2} + x + ω$
对应到反馈函数：
$S^{20} = ω·S_0 + S_1 + S_2 + S_3 + S_4 + S_7 + S_8 + S_9$

**测试运行**：4 项 LFSR 测试全部通过。

---

### 阶段五：主密码类与测试

**文件**：`wg8_cipher.py`、`test_wg8.py`

**关键实现**：
- 初始化 40 时钟 → 运行阶段密钥流生成
- 支持 `encrypt()`、`decrypt()`、`generate_keystream()`
- 密钥流按 MSB 优先打包为字节

**修复的 Bug**：
1. **全零状态固定点**：全零密钥/IV 导致 LFSR 状态全零，由于 ω·0 = 0 且 0⊕0 = 0，状态永远无法脱离全零。这不是实现 Bug，而是 LFSR 的固有数学性质，已在 README 中记录为弱密钥情况。

2. **零状态时钟测试失败**：`test_clock_init_changes_state` 和 `test_clock_run_changes_state` 使用全零密钥/IV 导致状态未变化。修复为非零密钥/IV。

**测试运行**：39 项测试全部通过。

---

## 2026-07-12 开发记录

### WGT-8 预计算查表优化

**文件**：`wg_permutation.py`（原模块）、`std_wg8.py`（新单文件整合）

**关键实现**：
- 新增 `WGT8_LUT`，在模块加载时预计算所有 256 个输入的迹值
- `wgt8()` 改为 `return WGT8_LUT[x]`，将迹函数从 O(log n) 降为 O(1) 查表
- 每生成 1 字节密钥流减少约 7 次 GF 乘法。

### 单文件整合与插件接口

**新文件**：`std_wg8.py`

将原先分散在 4 个模块（`gf256.py`、`wg_permutation.py`、`lfsr.py`、`wg8_cipher.py`）的代码合并为单个独立文件，并在末尾新增 `WG8Plugin` 插件类，提供标准接口：

```python
class WG8Plugin:
    def get_info(self):
        return {
            "name": "WG-8",
            "type": "stream",
            "block_size": 0,
            "key_size": 80,
            "iv_size": 80,
            "description": "WG-8（Welch-Gong）轻量级序列密码...",
        }

    def encrypt(self, plaintext: bytes, key: bytes) -> bytes:
        raise NotImplementedError("WG-8为序列密码，请使用generate_keystream")

    def generate_keystream(self, key: bytes, iv: bytes, length: int) -> bytes:
        cipher = WG8Cipher(key, iv)
        return cipher.generate_keystream(length * 8)
```

**更新**：
- `__init__.py` 改为从 `std_wg8` 导入
- 新增 `TestStdWG8`（2 项）和 `TestWG8Plugin`（3 项）测试

**测试运行**：44 项测试全部通过。

---

## 经验总结

### 密码实现注意事项

1. **数学定义要仔细验证**：WG-8 的 WGP-8 定义有多种解读，需要通过置换性质（双射）来验证实现是否正确。

2. **测试向量的重要性**：应通过独立实现验证或从权威来源获取。本文档中的已知向量来自实现自洽性验证。

3. **边界情况**：全零密钥/IV 是 LFSR 类密码的已知弱点，应记录为弱密钥。

4. **查表法性能**：WGP-8 使用 256 字节 LUT 将 O(log n) 的幂运算降为 O(1) 查表，是高效的工程实践。

### 工具与流程

- 使用 `unittest`
- 模块自底向上构建，每层独立测试
- 使用编辑工具批量修改，提高效率

---

## 测试摘要

```
Ran 44 tests in 0.329s
OK
```

测试覆盖：$GF(2^8)$ 算术（9 项）、WGP 置换（8 项）、LFSR 管理（4 项）、密码功能（10 项）、已知向量（3 项）、边界情况（4 项）、密钥/IV 长度（3 项）、单文件整合（2 项）、插件接口（3 项）。
