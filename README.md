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
std_wg8.py            单文件整合实现（含 WG8Plugin 接口）
gf256.py              原始模块 — GF(2^8) 算术运算
wg_permutation.py     原始模块 — WGP-8/WGT-8 查找表
lfsr.py               原始模块 — LFSR 状态管理
wg8_cipher.py         原始模块 — WG8Cipher 密码类
test_wg8.py           单元测试（44 项）
test_vectors.json     45 组已知测试向量
index.html            交互式算法结构图（HTML 可视化 + 测试向量验证）
blog_algorithm.md     算法原理详解
devlog.md             开发日志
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
- **仿真控制**：加载 Key/IV、初始化（40 轮）、单步 / 连续运行（1~20 步/秒）、重置；快捷键 `L`/`I`/`空格`/`R`/`C`
- **密钥流输出**：按 8 比特分组显示并组装为十六进制字节
- **测试向量验证**：内嵌 `test_vectors.json` 的 45 组已知向量，支持「一键加载」「对比验证」（逐字节高亮差异）与「全部验证（45 组）」

JavaScript 核心算法与 Python 参考实现逐位一致，全部 45 组向量验证通过。

## 注意事项

- 全零密钥/IV 会导致全零状态（LFSR 的固有数学性质），属于弱密钥情况，实际使用应避免。
- 密钥和 IV 必须恰好为 10 字节（80 比特）。

---

## 开发计划与安全性分析方案

根据课程设计的学习进程，规划以下阶段的任务。

### 阶段一：算法结构图（HTML 可视化）

**目标**：用 HTML + CSS + SVG 实现交互式算法结构图，直观展示 WG-8 全流程。

已完成

### 阶段二：安全性分析方案

#### 2.1 统计随机性测试

#### 2.2 密钥/IV 相关性分析

已通过[密码算法测评系统](https://gitee.com/cloud-lumiere/cryptography-evaluation)完成测评，涵盖结构性测试和随机性测试。

#### 2.3 代数与结构分析

- **线性复杂度**：计算密钥流序列的线性复杂度（BM 算法），应接近周期长度一半
- **周期估计**：LFSR 最大周期 20×8 = 160 比特状态 → 周期 ≤ 2^160 - 1（实际取决于反馈多项式是否本原）
- **差分分析**：追踪密钥/IV 差分在初始化阶段的传播
- **相关免疫分析**：检查输出比特与内部状态的相关性

### 阶段三：算法改装 / 扩展

选定以下方案进行改装：

| 方案 | 描述 | 分析重点 |
|------|------|----------|
| **WG-16 扩展** | 扩展到 GF(2^16)，不可约多项式 0x1100B，LFSR 级数调整为 16 | 安全性增益 vs 性能开销 |
| **参数调整** | 改变抽取因子 d（如 d=7, 23, 43, 87），验证置换性 gcd(d,255)=1 | 不同 d 的密码学性质对比 |
| **输出率增强** | 将 WGT-8 替换为多比特输出，每时钟输出 8 比特 | 速度提升 vs 安全性损失 |
| **初始化简化** | 减少初始化时钟数（如 20 或 30），评估安全影响 | 性能 vs 安全性权衡 |

**选择标准**：改装幅度适中、可编程实现、有明确的安全性分析维度、便于在报告中与原算法对比分析。

### 阶段四：改装算法实现与安全性分析

- 在 `std_wg8.py` 基础上派生出改装版本（如 `std_wg16.py`）
- 对改装算法重复阶段二的全部安全性测试
- 与原算法进行对比分析（安全性、性能、资源占用）

### 阶段五：报告与答辩

**报告结构**：

| 章节 | 内容 | 对应考核项 |
|------|------|-----------|
| 1. 算法概述 | 背景、参数表、应用场景 | 结构完整性 |
| 2. 算法原理 | GF(2^8)、WGP-8、LFSR、初始化、密钥流 —— 配合结构图 | 描述清晰度 |
| 3. 模块实现 | 各模块功能、接口设计、代码组织 | 基础模块详略 |
| 4. 安全性分析 | 随机性测试结果、密钥敏感性、线性复杂度等 | 理解深度 |
| 5. 算法改装 | 改装方案、实现、与原算法对比 | 结构完整性 |
| 6. 总结 | 结论、不足与改进方向 | 结构完整性 |

---

## 参考

- 算法原理详解：[blog_algorithm.md](blog_algorithm.md)
- 开发日志：[devlog.md](devlog.md)
- Nawaz, Y. and Gong, G., "The WG Stream Cipher"
- Fan, X. and Gong, G., "WG-8: A Lightweight Stream Cipher for Resource-Constrained Smart Devices"
- NIST SP 800-22 Rev. 1a, "A Statistical Test Suite for Random and Pseudorandom Number Generators"
