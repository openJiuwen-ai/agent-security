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

`agent_gateway/channel_manager/web/sensitive_mask.py` 懒加载这个包，对网页通道的出站文本做脱敏；未安装时只记录告警并原样输出。agent-shield 与 JiuwenBox 不依赖它。

也可以作为 `jiuwenswarm` 的依赖从仓库子目录安装：

```text
security-mask @ git+https://gitcode.com/openJiuwen/agent-security.git@develop#subdirectory=foundation/security-mask
```

运行依赖为 `regex`。测试见 `tests/test_stream_mask.py` 和 `tests/test_stream_boundaries.py`。
