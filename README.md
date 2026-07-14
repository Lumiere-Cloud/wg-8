# WG-8（Welch-Gong）轻量级序列密码

## 算法概述

- **有限域**：GF(2^8)，不可约多项式 x^8 + x^4 + x^3 + x + 1 (0x11B)
- **LFSR**：20 级线性反馈移位寄存器，每级 8 比特
- **WGP-8**：Welch-Gong 置换，选取因子 d=19，WGP-8(x) = x^19
- **WGT-8**：Welch-Gong 变换，Tr(WGP-8(x))，输出 1 比特
- **密钥/IV**：80 比特密钥和 80 比特 IV
- **初始化**：40 个时钟周期，包含非线性反馈

## 项目结构

```
std_wg8.py               单文件整合实现（含 WG8Plugin 接口）
gf256.py                 原始模块 — GF(2^8) 算术运算
wg_permutation.py        原始模块 — WGP-8/WGT-8 查找表
lfsr.py                  原始模块 — LFSR 状态管理
wg8_cipher.py            原始模块 — WG8Cipher 密码类
test_wg8.py              单元测试（44 项）
generate_test_vectors.py 测试向量生成器（45 组已知向量）
test_vectors.json        45 组已知测试向量
security_analysis.py     安全性分析工具集
security_analysis.md     安全性分析报告
algorithm_diagram.html   交互式算法结构图（SVG）
index.html               交互式仿真 + 测试向量验证
blog_algorithm.md        算法原理详解
devlog.md                开发日志
variants/
├── wg8_variant.py           变体工厂 create_variant(d)
├── analyze_variants.py      变体对比分析程序
├── comparison_report.md     改装对比分析报告
└── comparison_results.json  结构化分析结果
```

## 使用方法

```python
# 方式一：原始模块
from wg8_cipher import WG8Cipher

# 方式二：单文件整合
from std_wg8 import WG8Cipher, WG8Plugin

key = bytes([0x01, 0x23, 0x45, 0x67, 0x89, 0xAB, 0xCD, 0xEF, 0x01, 0x23])
iv  = bytes([0xFE, 0xDC, 0xBA, 0x98, 0x76, 0x54, 0x32, 0x10, 0xFE, 0xDC])

cipher = WG8Cipher(key, iv)
plaintext = b"Hello, WG-8!"
ciphertext = cipher.encrypt(plaintext)

cipher2 = WG8Cipher(key, iv)
decrypted = cipher2.decrypt(ciphertext)
assert decrypted == plaintext

# 插件接口
plugin = WG8Plugin()
keystream = plugin.generate_keystream(key, iv, 8)  # 8 字节
```

## 运行测试

```bash
python test_wg8.py
```

当前 44 项测试全部通过。

## 交互式可视化（index.html）

用浏览器直接打开 `index.html` 即可（自包含单文件，纯 HTML + CSS + SVG + 原生 JS，无第三方依赖，支持 `file://` 离线运行）。

- **动态结构图**：20 级 LFSR、×ω 乘法、⊕ 反馈树、WGP-8 / WGT-8 分支，配橙色反馈流动动画
- **仿真控制**：加载 Key/IV、初始化（40 轮）、单步 / 连续运行（1~20 步/秒）、重置
- **密钥流输出**：按 8 比特分组显示并组装为十六进制字节
- **测试向量验证**：内嵌 45 组已知向量，支持一键加载与全部验证

## 安全性分析

详见 [`security_analysis.md`](security_analysis.md)。核心结论：

| 维度 | 结果 | 评价 |
|------|------|------|
| 线性复杂度 | L/n = 0.5002 | 接近理想值 0.5 |
| 差分扩散 | 初始化后差异率 99.8% | 充分雪崩 |
| 相关免疫 | RMS r = 0.0193 | 无显著线性相关 |
| 密钥敏感性 | 平均差异率 50.28% | 接近理想 50% |
| 周期 | 理论最大 2¹⁶⁰ − 1 | 远大于使用需求 |

## 变体改装对比

详见 [`variants/comparison_report.md`](variants/comparison_report.md)。对比 d=19(原版)、d=7、d=253、d=3 四种 WGP 指数：

| d | 置换 | δ | N | 吞吐量 | 综合评价 |
|---|------|---|----|--------|---------|
| **19（原版）** | ✓ | 16 Fair | 104 Good | 0.50 Mbps | ★★★☆☆ 基线 |
| 7 | ✓ | 6 Good | 96 Fair | 0.50 Mbps | ★★★☆☆ |
| **253** | ✓ | **4 Excellent** | **112 Excellent** | 0.50 Mbps | **★★★★★ 最优** |
| 3 | ✗ | 2 | 112 | 0.50 Mbps | 非置换不可用 |

**推荐**：d=253 在保持置换性的前提下，差分均匀度和非线性度均显著优于原版，且零额外计算开销。

## 开发计划

| 阶段 | 任务 | 状态 |
|------|------|------|
| 一 | 算法调研与设计 | ✓ 已完成 |
| 二 | GF(2^8) 算术实现 | ✓ 已完成 |
| 三 | WGP-8/WGT-8 + LFSR 实现 | ✓ 已完成 |
| 四 | 主密码类与测试 | ✓ 已完成 |
| 五 | WGT-8 查表优化 | ✓ 已完成 |
| 六 | 单文件整合 + 插件接口 | ✓ 已完成 |
| 七 | 测试向量生成器 | ✓ 已完成 |
| 八 | 算法结构图（HTML 可视化） | ✓ 已完成 |
| 九 | 安全性分析（线性复杂度、差分、相关免疫） | ✓ 已完成 |
| 十 | 变体改装对比分析 | ✓ 已完成 |
| 十一 | 报告与答辩 | 进行中 |

## 注意事项

- 全零密钥/IV 会导致全零状态（LFSR 的固有数学性质），属于弱密钥情况，实际使用应避免。
- 密钥和 IV 必须恰好为 10 字节（80 比特）。

## 参考

- 算法原理详解：[blog_algorithm.md](blog_algorithm.md)
- 开发日志：[devlog.md](devlog.md)
- 安全性分析：[security_analysis.md](security_analysis.md)
- 变体对比报告：[variants/comparison_report.md](variants/comparison_report.md)
- Nawaz, Y. and Gong, G., "The WG Stream Cipher"
- Fan, X. and Gong, G., "WG-8: A Lightweight Stream Cipher for Resource-Constrained Smart Devices"
- NIST SP 800-22 Rev. 1a, "A Statistical Test Suite for Random and Pseudorandom Number Generators"
