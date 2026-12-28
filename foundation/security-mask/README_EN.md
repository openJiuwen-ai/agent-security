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

## Encoded-variant masking

Plaintext rules only mask plaintext; a secret re-encoded as base64 or hex slips through. `collect_matches` and `build_secret_patterns` close that gap: they collect values hit by the caller's own rules from text and, for each value, emit literal regexes for the plaintext plus its base64, base64url, hex and base32 forms. Appending those to the pattern list makes the encoded forms masked as well.

```python
from security_mask import build_secret_patterns, collect_matches, mask_complete

base_rules = [r"sk-[A-Za-z0-9]{16,}"]
observed = collect_matches(text, base_rules)             # observe with base rules only
patterns = base_rules + build_secret_patterns(observed)  # rebuild the list wholesale
masked = mask_complete(text, patterns)                   # mask plaintext and encoded forms
```

Do not `+=` the expansion back into the same list used for collection: the observation phase must use the base rules only — otherwise the variant list snowballs, and encoded values get collected as "secrets" and expanded a second time.

- The only source of truth for what counts as a secret is still the caller's rules; the utility never decides what is sensitive. Observed values may also be pre-loaded from config or a vault (`build_secret_patterns` accepts any list of strings).
- Observation rules should match the value itself: without a capture group `collect_matches` takes the whole match, so a rule carrying context like `key=` would expand "context + value" into wrong variants — rewrite such rules with a capture group (the first group's content and start position are used) or a lookbehind, e.g. `r"token[:=]\s*([A-Za-z0-9-]{8,})"`. Capture groups must be for value extraction: use non-capturing `(?:...)` for **reference-free** structural grouping, otherwise the first group's content (e.g. the prefix `sk` of `(sk|rk)-...`) is mistaken for the observed value and silently yields no variants when below the length window. **A group relied on by a backreference cannot become non-capturing** (dropping the capture in `([A-Z]{4})\1` removes group 1 and fails to compile) — for such rules put the full observed value into the first capture group and renumber the internal reference (e.g. `(([A-Z]{4})\2)`), or use a separate value-extraction rule.
- Overlapping rules yield overlapping observed values (each expanded per its own rule); `collect_matches` does not converge on the longest match — collapse overlapping rules yourself to keep the variant budget from being eaten by redundant sub-hits.
- Length window [8, 256] (in characters); values outside it produce no variants. The total variant count is capped at 1024 — beyond that, generation stops in input order with a warning.
- base64/base64url match exactly (case-sensitive); hex/base32 are case-insensitive. Unpadded base64/base64url forms (JWT-style API output) are generated as well.
- Only contiguous forms are covered: MIME-wrapped lines are out of scope.
- Encoded forms share the engine's pending/partial-match machinery: candidates wait up to 64 characters (4096 for known token prefixes), longer candidates or timed-out rules may be missed (see the engine notes above). The hex form is about twice the plaintext length and base64 about 4/3 — beyond roughly 32 plaintext characters the variants exceed that limit too, so a streaming chunk boundary falling inside such a variant misses it; batch `mask_complete` matches the whole text in one pass and is unaffected. Values containing Chinese punctuation or quote boundaries follow the engine's boundary rules.
- Resource budget: masking cost grows linearly with the rule count, and `mask_complete` recompiles every pattern on each call (thousands of rules ≈ hundreds of milliseconds), while a `StreamSensitiveMask` instance reuses compiled patterns — for large observation tables prefer a streaming instance, or keep the table to the low hundreds (evict least-recently-hit; caller policy).

`agent_gateway/channel_manager/web/sensitive_mask.py` lazily loads this package for outbound web-channel text; when it is missing, the channel logs a warning and passes text through. agent-shield and JiuwenBox do not depend on it.

It can be installed as a `jiuwenswarm` dependency from the repository subdirectory:

```text
security-mask @ git+https://gitcode.com/openJiuwen/agent-security.git@develop#subdirectory=foundation/security-mask
```

Runtime dependency: `regex`. See `tests/test_stream_mask.py` and `tests/test_stream_boundaries.py`.
