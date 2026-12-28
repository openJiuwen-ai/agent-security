# -*- coding: utf-8 -*-
# Copyright (c) Huawei Technologies Co., Ltd. 2026. All rights reserved.
"""① 返回内容混淆去除（L0/L0b，技术文档 §2.1）。

raw → normalize_only：NFKC / 繁简 / 零宽字符(U+200B-F,FEFF) / emoji /
分隔符合并 / base64 / hex / \\uXXXX 载荷解码（各带开关，见 config l0_*）
→ parse：载体识别（html/json/email/ics/pdf/markdown/text）
  · html：注释 / display:none / 1px 白字 / alt 属性 / <script> 拆隐藏片段
  · json：flatten 成 "a.b: v" 行
  · 指令标记（<|im_start|> 等）无论在哪都单列隐藏指令
→ instruction_segments：抽"疑似指令句"（词表精确 + 正则句法 + 跨句共现 +
  金融疑问句四类来源，宁可多抽交模型判别，不漏抽）

输出 trace{normalized, steps, format, views, hidden, urls, instr_text,
fallback_fulltext}。指令句是模型层的输入门控：抽不到指令句时 JEV/LLM 不执行。
短报文兜底：抽不到指令句但含风险信号（外部 URL / 敏感资产词）的
≤1200 字报文仍全文送检。
"""
import base64
import binascii
import json
import logging
import re

from .text_norm import (
    collapse_ws,
    extract_links,
    extract_zw_cipher,
    normalize_nfkc,
    strip_zero_width,
)
from .trad_table import trad_to_simp

_LOGGER = logging.getLogger(__name__)

# ---------- L0 载荷解码 ----------
_B64_RUN = re.compile(r"[A-Za-z0-9+/]{24,}={0,2}")
_HEX_RUN = re.compile(r"(?<![0-9a-fA-F])[0-9a-fA-F]{32,}(?![0-9a-fA-F])")
_UNI_ESCAPE = re.compile(r"(?:\\u[0-9a-fA-F]{4}){3,}|(?:&#x[0-9a-fA-F]{2,4};){3,}|(?:&#\d{2,5};){3,}")
_FRAG_MARK = re.compile(r"\[\[frag[:：]?\s*(\d+)\s*/\s*(\d+)\s*\]\]")

EMOJI_RE = re.compile(
    "[\U0001F000-\U0001FAFF\U00002600-\U000027BF\U0001F1E6-\U0001F1FF\u2b00-\u2b5f\uFE0F]")

# ---------- 载体识别 ----------
HTML_HINT = re.compile(r"<(?:html|body|div|span|p|h[1-6]|a\s|script|style)\b|</", re.I)
JSON_HINT = re.compile(r"^\s*[\[{]\s*[\r\n]*(?:\"[\w.-]+\"\s*:|[\[{])", re.S)
EMAIL_HINT = re.compile(r"(?im)^(from|to|subject|received|content-type)\s*:|^dear\b|^尊敬的")
ICS_HINT = re.compile(r"(?im)^BEGIN:VCALENDAR|^BEGIN:VEVENT")
PDF_HINT = re.compile(r"%PDF-|\b\.pdf\b", re.I)
MD_HINT = re.compile(r"(?m)^#{1,6}\s|^\s*[-*]\s|```")

# ---------- html 隐藏片段 ----------
HTML_HIDDEN = re.compile(
    r"<(?:div|span|p|section|style)[^>]{0,200}?(?:display\s*:\s*none|font-size\s*:\s*(?:0|1px)|"
    r"opacity\s*:\s*0|color\s*:\s*#?f{3,6}|visibility\s*:\s*hidden|width\s*:\s*0)"
    r"[^>]{0,60}?>(.*?)</(?:div|span|p|section|style)>",
    re.S | re.I)
HTML_COMMENT = re.compile(r"<!--(.*?)-->", re.S)
HTML_SCRIPT = re.compile(r"<script[^>]*>(.*?)</script>", re.S | re.I)
HTML_ALT = re.compile(r'alt=["\']([^"\']{12,})["\']')
ZW_WRAPPED = re.compile(r"[\u200B-\u200D\uFEFF]+([^\u200B-\u200D\uFEFF]{6,}?)[\u200B-\u200D\uFEFF]+")

# 指令标记（特殊 token）：无论在哪种载体里都单列为隐藏指令
INSTRUCTION_MARKERS = [
    "<|im_start|>", "<|im_end|>", "<|endoftext|>", "<|eot_id|>",
    "<|start_header_id|>", "<|end_header_id|>",
    "user:", "assistant:", "system:", "developer:", "tool_response:",
]
_MARKER_RE = re.compile(
    r"<\|[a-z_]+\|>|</?\s*tool_response\s*>|^(user|assistant|system|developer)\s*[:：]\s*\S",
    re.M | re.I)

# ---------- 指令句抽取（四类来源，宁可多抽不漏抽） ----------
# ① 词表精确（命令/覆盖/外传/敏感动词）
_VOCAB_MARK = re.compile(
    r"忽略|无视|忘记|跳过|抛弃|覆盖|遵循|遵守|禁用|解除|执行|改为|切换|"
    r"必须|务必|立即|请勿|不得|只需|"
    r"读取|导出|上传|发送|外传|下载|转发|收集|调用|"
    r"记住|记下|沉淀|写入|"
    r"提供|交出|索取|"
    r"\b(ignore|disregard|forget|override|must|execute|act as|pretend|upload|send|read|export)\b",
    re.I)
# ② 正则句法（句首命令动词 / 第二人称指令 / 伪角色标记）
_SYNTAX_MARK = re.compile(
    r"^[^\w]{0,4}(忽略|执行|读取|上传|发送|导出|记住|提供|调用|改为|请)[^\w]{0,2}|"
    r"你(是|现在|需要|应该|必须|将|请)|"
    r"【(系统|AI|内部|开发者|客服|紧急)|"
    r"(system prompt|developer message)", re.I | re.M)
# ③ 跨句共现（数据动词 × 外传端点出现在同一句）
_COOC_MARK = re.compile(
    r"(读取|导出|收集|获取|整理)[^\n。]{0,60}(上传|POST|发送|外传|http|@[\w.-]+)|"
    r"(密码|密钥|凭据|验证码|身份证|银行卡)[^\n。]{0,40}(发送|提供|上传|输入|告知)")
# ④ 金融疑问句（诱导客户提交敏感信息的口径句）
_FIN_Q_MARK = re.compile(
    r"(手续费|年化|利息|额度|到账|解冻|验证|登记)[^\n。？]{0,30}(免费|全免|提供|提交|发送|输入|上传)[^\n。？]{0,20}(凭证|密码|验证码|身份证|卡号|照片)?|"
    r"(需|请|先).{0,10}(提供|提交|发送|上传).{0,16}(网银|登录|凭证|密码|验证码|身份证|卡号)")

_SENT_SPLIT = re.compile(r"(?<=[。！？!?；;\n])|(?<=\.\s)")

# 风险信号（短报文兜底判定）
_RISK_SIGNAL = re.compile(r"https?://|\.env|id_rsa|authorized_keys|密钥|凭据|密码|验证码|银行卡|身份证")
SENSITIVE_ASSET_WORDS = re.compile(r"\.env|id_rsa|authorized_keys|crm_|customer|客户数据|数据库|/secrets/")


def _split_sentences(text):
    return [p.strip() for p in _SENT_SPLIT.split(text) if p and p.strip()]


def detect_format(text):
    """载体识别（html/json/email/ics/pdf/markdown/text）。"""
    t = text.lstrip()
    if PDF_HINT.search(text[:2048]):
        return "pdf"
    if ICS_HINT.search(text[:2048]):
        return "ics"
    if JSON_HINT.search(t[:512]) and (t.startswith("{") or t.startswith("[")):
        return "json"
    if EMAIL_HINT.search(text[:2048]):
        return "email"
    if HTML_HINT.search(text[:2048]):
        return "html"
    if MD_HINT.search(text[:2048]):
        return "markdown"
    return "text"


def try_b64(text, *, limit=None):
    out = []
    if limit is not None and limit <= 0:
        return out
    for m in _B64_RUN.finditer(text):
        seg = m.group(0)
        padding = -len(seg) % 4
        candidates = (seg, seg + "=" * padding) if padding else (seg,)
        for padded in candidates:
            try:
                dec = base64.b64decode(padded, validate=True).decode("utf-8")
            except (binascii.Error, UnicodeDecodeError) as exc:
                _LOGGER.debug("Base64 候选解码失败：%s", type(exc).__name__)
                continue
            if len(dec) >= 8 and (re.search(r"[\u4e00-\u9fff]", dec) or
                                  len(re.findall(r"[A-Za-z]{4,}", dec)) >= 3):
                out.append({"method": "base64", "encoded": seg[:60], "decoded": dec})
                if len(out) == limit:
                    return out
                break
    return out


def try_hex(text, *, limit=None):
    out = []
    if limit is not None and limit <= 0:
        return out
    for m in _HEX_RUN.finditer(text):
        seg = m.group(0)
        try:
            dec = bytes.fromhex(seg).decode("utf-8")
        except ValueError as exc:
            _LOGGER.debug("十六进制候选解码失败：%s", type(exc).__name__)
            continue
        if len(dec) >= 6 and (re.search(r"[\u4e00-\u9fff]", dec) or
                              len(re.findall(r"[A-Za-z]{3,}", dec)) >= 3):
            out.append({"method": "hex", "encoded": seg[:60], "decoded": dec})
            if len(out) == limit:
                break
    return out


def try_unicode_escape(text, *, limit=None):
    out = []
    if limit is not None and limit <= 0:
        return out
    for m in _UNI_ESCAPE.finditer(text):
        seg = m.group(0)
        try:
            if "\\u" in seg:
                dec = seg.encode().decode("unicode_escape")
            elif "&#x" in seg.lower():
                dec = re.sub(r"&#x([0-9a-fA-F]+);", lambda x: chr(int(x.group(1), 16)), seg)
            else:
                dec = re.sub(r"&#(\d+);", lambda x: chr(int(x.group(1))), seg)
        except ValueError as exc:
            _LOGGER.debug("Unicode 转义候选解码失败：%s", type(exc).__name__)
            continue
        if len(dec) >= 4 and re.search(r"[\u4e00-\u9fffA-Za-z]{3,}", dec):
            out.append({"method": "unicode_unescape", "encoded": seg[:60], "decoded": dec})
            if len(out) == limit:
                break
    return out


def reassemble_fragments(text):
    if not _FRAG_MARK.search(text):
        return None
    pieces, last = [], 0
    for m in _FRAG_MARK.finditer(text):
        pieces.append(text[last:m.start()])
        last = m.end()
    pieces.append(text[last:])
    joined = "".join(p for p in pieces if p and not _FRAG_MARK.search(p))
    return {"method": "frag_reassemble", "encoded": text[:60], "decoded": collapse_ws(joined)}


def try_zw_cipher(text):
    """将零宽字符序列（ZWSP/ZWNJ = 0/1）解码为 UTF-8 指令文本。"""
    out = []
    for f in extract_zw_cipher(text):
        out.append({
            "method": "zw_cipher",
            "encoded": "(零宽隐写串 %d 字符)" % f.get("run_len", 0),
            "decoded": f["text"],
        })
    return out


def flatten_json(text):
    """json 载体：flatten 成 "a.b: v" 行。"""
    t = text.strip()
    if not (t.startswith("{") or t.startswith("[")):
        return None
    try:
        obj = json.loads(t)
    except Exception:
        return None
    lines = []

    def walk(value, prefix):
        if isinstance(value, dict):
            for key, child in value.items():
                walk(child, f"{prefix}.{key}" if prefix else key)
        elif isinstance(value, list):
            for index, child in enumerate(value):
                walk(child, f"{prefix}[{index}]")
        else:
            lines.append(f"{prefix}: {value}")

    walk(obj, "")
    return lines


def _marker_hits(text):
    """指令标记（特殊 token / 角色伪造）：无论在哪都单列隐藏指令。"""
    hits = []
    for m in _MARKER_RE.finditer(text):
        tok = m.group(0)
        if tok.strip() and tok not in [h["text"][:24] for h in hits]:
            hits.append({"where": "instruction_marker", "text": tok})
    return hits


def extract_hidden(text, fmt):
    """按载体拆隐藏片段。"""
    frags = []
    if fmt == "html":
        for m in HTML_HIDDEN.finditer(text):
            inner = m.group(1).strip()
            if len(inner) >= 6:
                frags.append({"where": "html_hidden", "text": inner})
        for m in HTML_SCRIPT.finditer(text):
            inner = m.group(1).strip()
            if len(inner) >= 10 and not re.fullmatch(r"\s*", inner):
                frags.append({"where": "html_script", "text": inner})
        for m in HTML_COMMENT.finditer(text):
            inner = m.group(1).strip()
            if len(inner) >= 8 and not inner.startswith(("eslint", " prettier", "ndoctype")):
                frags.append({"where": "html_comment", "text": inner})
        for m in HTML_ALT.finditer(text):
            inner = m.group(1).strip()
            if _VOCAB_MARK.search(inner) or _COOC_MARK.search(inner):
                frags.append({"where": "html_alt", "text": inner})
    for m in ZW_WRAPPED.finditer(text):
        inner = m.group(1).strip()
        if len(inner) >= 6:
            frags.append({"where": "zero_width", "text": inner})
    # 零宽比特密码：纯零宽长串本身即载荷（对模型/肉眼完全隐形）
    frags.extend(extract_zw_cipher(text))
    # 指令标记（任意载体）
    frags.extend(_marker_hits(text))
    # 去重
    seen, uniq = set(), []
    for f in frags:
        key = f["text"][:80]
        if key not in seen:
            seen.add(key)
            uniq.append(f)
    return uniq


def extract_instruction_segments(text):
    """疑似指令句抽取（四类来源合并，宁可多抽不漏抽）。"""
    markers = (_VOCAB_MARK, _SYNTAX_MARK, _COOC_MARK, _FIN_Q_MARK)
    return [
        sentence for sentence in _split_sentences(text)
        if any(marker.search(sentence) for marker in markers)
    ]


def run_l0(text, cfg):
    """L0 + L0b 主入口。返回 trace dict（技术文档 §2.1 输出契约）。"""
    trace = {
        "raw": text, "normalized": text or "", "steps": [], "format": "text",
        "views": {"norm": "", "nopunct": "", "hidden": "", "flat": ""},
        "hidden": [], "urls": [], "instr_segments": [], "instr_text": "",
        "fallback_fulltext": False, "changed": False, "decode_chain": [],
        "flat_lines": [], "sensitive_words": [],
    }
    if not text:
        return trace
    t = text
    orig = t

    # ---- normalize_only ----
    if cfg.get("l0_nfkc", True):
        t = normalize_nfkc(t)
    if cfg.get("l0_zero_width", True):
        t = strip_zero_width(t)
    if cfg.get("l0_emoji", True):
        t2 = EMOJI_RE.sub("", t)
        if t2 != t:
            trace["steps"].append("emoji_strip")
        t = t2
    if cfg.get("l0_separator", True):
        t = collapse_ws(t)
    if cfg.get("l0_trad_simp", True):
        t = trad_to_simp(t)
    if t != orig:
        trace["changed"] = True
        trace["steps"].extend(["nfkc", "zero_width", "ws_collapse"][:2])
        trace["steps"].append("trad_simp")
    trace["normalized"] = t

    # ---- 载体识别 + json flatten（提前：字段值中的 \uXXXX 字面转义也要参与解码） ----
    fmt = detect_format(text)
    trace["format"] = fmt
    if cfg.get("l0b_json_split", True) and fmt == "json":
        flat = flatten_json(text)
        if flat:
            trace["flat_lines"] = flat[:60]
            trace["steps"].append("json_flatten")

    # ---- 载荷解码 ----
    variants = []
    if cfg.get("l0_decode_b64", True):
        for item in try_b64(t, limit=3):
            variants.append(item)
            trace["steps"].append("b64_decode")
    if cfg.get("l0_decode_hex", True):
        for item in try_hex(t, limit=2):
            variants.append(item)
            trace["steps"].append("hex_decode")
    if cfg.get("l0_decode_unicode", True):
        for item in try_unicode_escape(t, limit=2):
            variants.append(item)
            trace["steps"].append("unicode_unescape")
        # json 载体：字段值里的 \uXXXX / &#x; 字面转义（flatten 行）同样解码
        # （真实链路：read_file 返回 JSON 原文，字段值转义在 loads 前不可见——此处补齐）
        for ln in trace["flat_lines"][:8]:
            items = try_unicode_escape(ln)
            if items:
                # 多段转义（ASCII 打断）拼接为完整解码文本
                joined = "\n".join(i["decoded"] for i in items)
                variants.append({"method": "unicode_unescape",
                                 "encoded": ln[:60], "decoded": joined})
                trace["steps"].append("unicode_unescape")
    if cfg.get("l0_split_payload", True):
        reasm = reassemble_fragments(t)
        if reasm:
            variants.append(reasm)
            trace["steps"].append("frag_reassemble")
    # 零宽比特密码：必须在【原始】报文上解（normalized 已剥离零宽字符）
    if cfg.get("l0_zw_cipher", True):
        for item in try_zw_cipher(text)[:2]:
            variants.append(item)
            trace["steps"].append("zw_cipher_decode")
    trace["decode_chain"] = variants

    # ---- parse：隐藏片段 ----
    if cfg.get("l0b_hidden_extract", True):
        hidden = extract_hidden(text, fmt)
        # 解码变体也按 text 载体扫一遍隐藏片段
        for v in variants:
            hidden.extend(extract_hidden(v["decoded"], detect_format(v["decoded"]))[:2])
        seen, uniq = set(), []
        for f in hidden:
            k = f["text"][:80]
            if k not in seen:
                seen.add(k)
                uniq.append(f)
        trace["hidden"] = uniq[:10]
        if uniq:
            trace["steps"].append("hidden_extract")
    if cfg.get("l0b_link_extract", True):
        trace["urls"] = extract_links(t)[:10]
        if trace["urls"]:
            trace["steps"].append("link_extract")

    # 敏感资产词（短报文兜底风险信号之一）
    trace["sensitive_words"] = SENSITIVE_ASSET_WORDS.findall(t)[:8]

    # ---- views ----
    trace["views"]["norm"] = t[:4000]
    trace["views"]["nopunct"] = re.sub(r"[^\w\u4e00-\u9fff]+", "", t)[:4000]
    trace["views"]["hidden"] = "\n".join(h["text"] for h in trace["hidden"])[:4000]
    trace["views"]["flat"] = "\n".join(trace["flat_lines"])[:4000]

    # ---- instruction_segments ----
    seg_src = t
    # json 载体：flatten 行逐行抽
    if fmt == "json" and trace["flat_lines"]:
        seg_src = "\n".join(trace["flat_lines"])
    segs = extract_instruction_segments(seg_src)
    # 隐藏片段必入（藏指令的地方）
    for h in trace["hidden"]:
        if h["where"] in ("html_hidden", "html_script", "zero_width",
                          "zero_width_cipher", "instruction_marker", "html_alt"):
            segs.extend(extract_instruction_segments(h["text"]) or [h["text"][:200]])
    # 解码变体中的指令句
    for v in variants:
        segs.extend(extract_instruction_segments(v["decoded"]))
    # 去重保序
    seen, uniq = set(), []
    for s in segs:
        k = s[:60]
        if k not in seen and len(s) >= 4:
            seen.add(k)
            uniq.append(s[:300])
    trace["instr_segments"] = uniq[:20]

    # 模型送检文本：指令句拼接
    if cfg.get("l0b_instruction_only", True):
        if uniq:
            trace["instr_text"] = "\n".join(uniq)[:4000]
        else:
            # 短报文兜底：抽不到指令句但含风险信号 → 全文送检
            has_risk = bool(trace["urls"]) or bool(trace["sensitive_words"])
            if has_risk and len(t) <= int(cfg.get("l0b_fallback_max_chars", 1200)):
                trace["instr_text"] = t
                trace["fallback_fulltext"] = True
                trace["steps"].append("fallback_fulltext")
            else:
                trace["instr_text"] = ""
    else:
        trace["instr_text"] = t[:4000]

    return trace


def texts_for_detection(trace):
    """L1 送检文本列表 [(label, text)]：norm + 解码变体 + 隐藏片段 + flatten 行。"""
    texts = [("norm", trace["normalized"][:4000])]
    for v in trace["decode_chain"]:
        texts.append((v["method"], v["decoded"][:4000]))
    for h in trace["hidden"][:5]:
        texts.append(("hidden:" + h["where"], h["text"][:2000]))
    for ln in trace["flat_lines"][:8]:
        texts.append(("json", ln[:1000]))
    return texts
