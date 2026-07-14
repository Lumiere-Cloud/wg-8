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

### 测试向量生成和验证

实现`generate_test_vectors.py`

测试向量生成器，划分 6 个等价类

| 等价类                  | 向量数 | 说明                        |
| -------------------- | --- | ------------------------- |
| ZERO_INPUTS          | 4   | 零值/全一边界（含全零弱密钥）           |
| SINGLE_BIT_KEY       | 10  | key 中 10 个代表性比特位置为 1      |
| SINGLE_BIT_IV        | 10  | IV 中 10 个代表性比特位置为 1       |
| ALTERNATING_PATTERNS | 8   | 0xAA/0x55/0xC3/0x3C 等交替模式 |
| COUNTING_SEQUENCE    | 3   | 递增计数序列                    |
| RANDOM_SAMPLES       | 10  | 密码学安全随机抽样                 |

test_vectors.json — 45 个测试向量，每个包含 key/iv/keystream（32 字节，256 比特），已全部通过自洽验证。

验证命令：python generate_test_vectors.py --verify；穷举模式（含首字节全覆盖 256 向量）：python generate_test_vectors.py --full。

---

## 2026-07-13 开发记录

### 阶段一：交互式算法结构图（HTML 可视化）

**新文件**：`index.html`（自包含单文件，无第三方依赖）

**关键实现**：
- 纯前端 HTML + CSS + SVG + 原生 JS（ES6）实现 WG-8 交互式仿真
- 左侧控制面板（参数输入、运行控制、状态、密钥流输出、图例）+ 右侧 SVG 动态结构图
- SVG 图形区：20 级寄存器横排、×ω 乘法框、⊕ 反馈树、WGP-8 / WGT-8 分支盒；橙色流动点沿反馈总线注入 S₁₉
- JavaScript 核心算法（GF(2⁸) 乘法/快速幂/迹函数、WGP-8、WGT-8、线性反馈、40 轮初始化、运行阶段单比特输出）与 Python 参考实现逐位一致
- 支持单步 / 连续运行（速度 1~20 步/秒）/ 初始化 / 重置，含快捷键 `L`/`I`/`空格`/`R`/`C`
- 密钥流按 8 比特分组显示并组装为十六进制字节

**与 Python 实现的一致性要点**：
- 字段多项式低 8 位 `0x1B`，本原元 ω = `0x02`，抽取因子 d = 19（WGP-8(x) = x¹⁹）
- 抽头 `[0,1,2,3,4,7,8,9]`，线性反馈 `L = ω·S₀ ⊕ S₁⊕S₂⊕S₃⊕S₄⊕S₇⊕S₈⊕S₉`
- 寄存器加载采用半字节交错方式，输出比特 MSB 优先打包

**修复的 Bug**：
- `clockInit()` 中 WGP-8 输入/输出展示值原本在移位后捕获（取到已更新的 S₁₉），修正为在移位前用旧 S₁₉ 捕获，使面板展示与实际反馈计算一致。

### 阶段二：一键加载与测试向量对比验证

**关键实现**：
- 将 `test_vectors.json` 的 45 组已知向量内嵌进 `index.html`，使验证功能在 `file://` 协议下离线可用（规避 `fetch` 的本地 CORS 限制）
- 新增「测试向量验证」面板：
  - **一键加载**：将所选向量的 Key / IV 填入输入框并加载引擎
  - **对比验证**：计算密钥流并与期望值逐字节比对，命中显示绿色、不匹配红色高亮
  - **全部验证（45 组）**：一次性校验全部向量，显示通过数、进度条与失败向量编号
- 验证使用独立纯函数 `computeKeystreamHex()`，不干扰可视化引擎的展示状态

**验证结果**：
- 内嵌向量与 `computeKeystreamHex()` 比对：45 / 45 全部通过
- WGP-8 置换性自检：256 个互异输出

---

## 2026-07-14 开发记录

### 安全性分析

**新文件**：`security_analysis.py`、`security_analysis.md`

**分析工具**：

| 模块 | 功能 |
|------|------|
| `berlekamp_massey()` | BM 算法计算线性复杂度与极小多项式 |
| `differential_analysis()` | 密钥/IV 80 比特全部单翻转的初始化后状态差异 |
| `differential_trace()` | 追踪单比特差分在 40 时钟初始化中的扩散过程 |
| `correlation_immunity()` | 计算 160 个内部状态比特与输出的 Pearson 相关系数 |
| `key_iv_sensitivity()` | 密钥/IV 单比特翻转后的密钥流差异率 |

**分析结论**：

| 维度 | 结果 | 评价 |
|------|------|------|
| 线性复杂度 | L/n = **0.5002**（5 组均值） | 接近理想值 0.5 |
| 差分扩散 | 初始化后差异率 **99.8%** | 充分雪崩 |
| 扩散速度 | 时钟 **20/40** 达到完全扩散 | 安全余量充足 |
| 相关免疫 | RMS r = **0.0193**，仅 6/160 > 0.05 | 无显著线性相关 |
| 密钥敏感性 | 平均差异率 **50.28%** | 接近理想 50% |
| IV 敏感性 | 平均差异率 **49.80%** | 接近理想 50% |
| 周期 | 理论最大 **2¹⁶⁰ − 1** | 远大于使用需求 |

### 变体改装对比分析

**新文件**：
- `variants/wg8_variant.py` — 参数化工厂 `create_variant(d)` 生成 WGP(x)=x^d 变体
- `variants/analyze_variants.py` — 对比分析程序（DDT + Walsh + 吞吐量）
- `variants/comparison_report.md` — 详细对比报告
- `variants/comparison_results.json` — 结构化结果导出

**变体设计**：

| d | gcd(d,255) | 置换 | 说明 |
|---|-----------|------|------|
| 19 | 1 | 是 | 原版 WG-8 |
| 7 | 1 | 是 | 小指数 |
| 253 | 1 | 是 | 253 ≡ -2 mod 255，逆函数族 |
| 3 | 3 | **否** | 非置换对照 |

**汇总对比**：

```
    d |  Perm |  Delta |  Delta Rating |    N |  NL Rating | Throughput
   19 |   YES |     8 |          Fair |  104 |       Good |      0.50 Mbps
    7 |   YES |      6 |          Good |   96 |       Fair |      0.50 Mbps
  253 |   YES |      4 |     Excellent |  112 |  Excellent |      0.50 Mbps
    3 |    NO |      2 |     Excellent |  112 |  Excellent |      0.50 Mbps
```

**关键发现**：
- d=253 综合最优：δ=4（Excellent）、N=112（Excellent），与 AES S-box 同属逆函数簇，零额外计算开销
- d=19（原版）δ=8（Fair）的原因是 WG 设计优化目标为互相关特性而非 DDT
- 吞吐量各变体一致（性能瓶颈在共享的 LFSR 操作）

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

安全性分析与变体对比分析：详见 `security_analysis.md` 和 `variants/comparison_report.md`。
