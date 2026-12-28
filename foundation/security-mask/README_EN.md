# security-mask

English | [简体中文](./README.md)

The caller passes a list of regexes, and the utility replaces matched spans in a stream of text with stars. A match of 11 or more characters keeps its first 3 and last 4 characters; a match of 5–10 characters shrinks the head and tail so at least 4 characters stay hidden; a match of 4 characters or fewer is replaced entirely. The middle is always four full-width stars (`＊＊＊＊`), which keeps web Markdown from treating the mask as bold.

Partial matches use `regex`. Ordinary candidates wait up to 64 characters (4096 for known token prefixes); longer candidates or timed-out rules may be missed. Non-empty rule lists also enable password masking. Unquoted values can include spaces and ASCII commas; Chinese punctuation, line breaks, `. ! ? ;` followed by whitespace, or field cues such as ` and email `, ` and phone `, ` and token ` and ` and password ` end masking. Quote values containing these boundaries.

```python
from security_mask import StreamSensitiveMask, mask_complete

patterns = [r"sk-[A-Za-z0-9]{16,}"]

masked = mask_complete("token=sk-abcdefghijklmnop", patterns)
# "token=sk-＊＊＊＊mnop"; unmatched text is returned unchanged

masker = StreamSensitiveMask(patterns)
out = masker.push("token=sk-abc") + masker.push("defghijklmnop") + masker.finish()
# "token=sk-＊＊＊＊mnop"
```

Forward every `push` result and always forward `finish()` at the end of a message, even without a trailing newline.

`agent_gateway/channel_manager/web/sensitive_mask.py` lazily loads this package for outbound web-channel text; when it is missing, the channel logs a warning and passes text through. agent-shield and JiuwenBox do not depend on it.

It can be installed as a `jiuwenswarm` dependency from the repository subdirectory:

```text
security-mask @ git+https://gitcode.com/openJiuwen/agent-security.git@develop#subdirectory=foundation/security-mask
```

Runtime dependency: `regex`. See `tests/test_stream_mask.py` and `tests/test_stream_boundaries.py`.
