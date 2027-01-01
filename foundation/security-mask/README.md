# security-mask

[English](./README_EN.md) | 简体中文

调用方传入正则列表，对流式文本做部分星号替换。命中段 11 个字符及以上时保留前 3 个字符和后 4 个字符；5–10 个字符时缩小首尾展示长度，至少藏住 4 个字符；4 个字符及以下时整段替换为星号。中间固定为四个全角星号 `＊＊＊＊`，全角星号不会被网页 Markdown 当成加粗。

通过 `regex` 部分匹配暂存可能继续匹配的尾部，普通候选等待上限为 64 个字符，具有已知令牌前缀的候选为 4096 个字符，超长候选或超时规则可能漏匹配。非空规则同时启用密码上下文识别。无引号值允许空格、英文逗号，中文行文标点、换行、后接空白的 `. ! ? ;` 或 ` and email `、` and phone `、` and token `、` and password ` 等字段提示会结束隐藏。含这些边界的值请用引号包裹。

```python
from security_mask import StreamSensitiveMask, mask_complete

patterns = [r"sk-[A-Za-z0-9]{16,}"]

masked = mask_complete("token=sk-abcdefghijklmnop", patterns)
# "token=sk-＊＊＊＊mnop"；未命中的文本原样返回

masker = StreamSensitiveMask(patterns)
out = masker.push("token=sk-abc") + masker.push("defghijklmnop") + masker.finish()
# "token=sk-＊＊＊＊mnop"
```

每次发送 `push` 的返回值，消息结束时务必再发送一次 `finish()` 的返回值，即使原文没有换行。

## 编码变体脱敏

明文规则只能打码明文形态的敏感值；密钥换一层编码（base64/hex 等）就能绕过。`collect_matches` 与 `build_secret_patterns` 补上这一环：用调用方自己的规则从文本里收集命中的值，为每个值生成明文与 base64、base64url、hex、base32 的字面正则，拼回 pattern 列表后编码形态同样被打码。

```python
from security_mask import build_secret_patterns, collect_matches, mask_complete

base_rules = [r"sk-[A-Za-z0-9]{16,}"]
observed = collect_matches(text, base_rules)             # 观察只用基础规则
patterns = base_rules + build_secret_patterns(observed)  # 展开后整体重建
masked = mask_complete(text, patterns)                   # 明文与编码形态都打码
```

不要把展开结果 `+=` 回参与收集的同一个列表：观察阶段只用基础规则——变体列表滚雪球，还会把编码值再当密钥二次展开。

- 密钥发现的唯一事实来源仍是调用方规则；库不判断什么是敏感数据。观察值也可以从配置、密钥库预先灌入（`build_secret_patterns` 接受任意字符串列表）。
- 观察规则应当只匹配值本身：无捕获组时 `collect_matches` 取整段匹配，规则若含 `key=` 等上下文前缀会把上下文一并当作密钥展开成错误变体——此类规则请用捕获组（取第一个捕获组的内容与起点）或 lookbehind 重写，例如 `r"token[:=]\s*([A-Za-z0-9-]{8,})"`。捕获组必须用于取值：alternation 等**无需引用**的分组用途请写成非捕获 `(?:...)`，否则第一个捕获组的内容（如 `(sk|rk)-...` 的前缀 `sk`）会被误当作观察值，短于长度窗口时静默无变体。**被反向引用的组不能改非捕获**（`([A-Z]{4})\1` 去掉捕获后编号 1 不存在、编译失败）——此类规则请把完整观察值放入第一个捕获组并同步调整内部引用编号（如 `(([A-Z]{4})\2)`），或改用独立的取值规则。
- 重叠规则会得到重叠的观察值（各按各自规则展开变体），`collect_matches` 不做最长命中收敛——调用方规则互相重叠时请自行收敛，避免变体预算被冗余子值消耗。
- 长度窗口 [8, 256]（按字符数计），窗口外的值不生成变体；变体总条数封顶 1024，超出按输入序截断并记录告警。
- base64/base64url 精确匹配（大小写敏感），hex/base32 不区分大小写；无填充 base64/base64url（JWT 等 API 输出形态）同样生成。
- 只覆盖连续形态：MIME 折行不在覆盖范围。
- 编码形态与明文共用引擎的挂起与部分匹配机制：候选等待上限 64 个字符（已知令牌前缀 4096），超长候选或超时规则可能漏匹配（见上文引擎说明）。hex 形态约为明文两倍、base64 约 4/3 倍——明文超过约 32 字符后变体也超过该上限，流式分块恰好落在变体中间会漏匹配，批式 `mask_complete` 整段一次匹配不受此限；含中文行文标点或引号边界的值按引擎的边界规则处理。
- 资源预算：打码耗时随规则条数线性增长，`mask_complete` 每次调用都会重编译全部 pattern（千级规则约数百毫秒），`StreamSensitiveMask` 实例复用编译结果——大规模观察表建议用流式实例，或把观察表收敛在百级以内（按最久未命中淘汰，调用方策略）。

`agent_gateway/channel_manager/web/sensitive_mask.py` 懒加载这个包，对网页通道的出站文本做脱敏；未安装时只记录告警并原样输出。agent-shield 与 JiuwenBox 不依赖它。

也可以作为 `jiuwenswarm` 的依赖从仓库子目录安装：

```text
security-mask @ git+https://gitcode.com/openJiuwen/agent-security.git@develop#subdirectory=foundation/security-mask
```

运行依赖为 `regex`。测试见 `tests/test_stream_mask.py` 和 `tests/test_stream_boundaries.py`。
