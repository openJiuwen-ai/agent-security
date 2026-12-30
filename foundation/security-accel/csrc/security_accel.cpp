// Copyright (c) Huawei Technologies Co., Ltd. 2026. All rights reserved.
//
// High-performance C++17 CPython C-API native acceleration kernel for
// openJiuwen agent-security.
//
// Exposes:
//   - last_delimiter(text: str) -> int
//   - resolve_and_mask(text: str, spans: Sequence[tuple[int, int]]) -> str
//   - normalize_path(path: str) -> str
//   - glob_match(pattern: str, path: str, ignore_case=False, question_wildcard=True) -> bool
//   - glob_match_with_parents(pattern: str, path: str, ignore_case=False) -> bool
//   - AhoCorasickMatcher(patterns: Sequence[tuple[str, int]], ignore_case=False)
//   - CompiledCidrTable(cidrs: Sequence[str])
//   - LineIndex(text: str)
//   - vrec_encode(fields: Sequence[Any], error_cls: type) -> bytes
//   - vrec_decode(data: bytes, type_map: tuple[Any, ...], invalid_type: Any,
//                 field_cls: type, error_cls: type) -> list[Any]

#define PY_SSIZE_T_CLEAN
#include <Python.h>

#ifdef _MSC_VER
#include <intrin.h>
#endif

#include <algorithm>
#include <array>
#include <cstdint>
#include <cstring>
#include <limits>
#include <queue>
#include <set>
#include <string>
#include <type_traits>
#include <unordered_map>
#include <utility>
#include <vector>

namespace {

// Zero-overhead keyword-argument resolver for METH_FASTCALL | METH_KEYWORDS.
static bool parse_fastcall_kw(PyObject* const* args, Py_ssize_t nargs, PyObject* kwnames,
                              const char* func_name, const char* const* param_names,
                              Py_ssize_t min_args, Py_ssize_t max_args,
                              PyObject** out_slots) {
    if (nargs > max_args) {
        PyErr_Format(PyExc_TypeError, "%s() takes at most %zd positional arguments (%zd given)",
                     func_name, max_args, nargs);
        return false;
    }
    for (Py_ssize_t i = 0; i < nargs; ++i) {
        out_slots[i] = args[i];
    }
    for (Py_ssize_t i = nargs; i < max_args; ++i) {
        out_slots[i] = nullptr;
    }
    if (kwnames != nullptr) {
        const Py_ssize_t nkw = PyTuple_GET_SIZE(kwnames);
        for (Py_ssize_t k = 0; k < nkw; ++k) {
            PyObject* kw = PyTuple_GET_ITEM(kwnames, k);
            const char* kstr = PyUnicode_AsUTF8(kw);
            if (!kstr) return false;
            Py_ssize_t match_idx = -1;
            for (Py_ssize_t p = 0; p < max_args; ++p) {
                if (std::strcmp(kstr, param_names[p]) == 0) {
                    match_idx = p;
                    break;
                }
            }
            if (match_idx < 0) {
                PyErr_Format(PyExc_TypeError, "%s() got an unexpected keyword argument '%s'",
                             func_name, kstr);
                return false;
            }
            if (out_slots[match_idx] != nullptr) {
                PyErr_Format(PyExc_TypeError, "%s() got multiple values for argument '%s'",
                             func_name, kstr);
                return false;
            }
            out_slots[match_idx] = args[nargs + k];
        }
    }
    for (Py_ssize_t i = 0; i < min_args; ++i) {
        if (out_slots[i] == nullptr) {
            PyErr_Format(PyExc_TypeError, "%s() missing required argument '%s'",
                         func_name, param_names[i]);
            return false;
        }
    }
    return true;
}

inline unsigned ctz64(uint64_t word) noexcept {
#ifdef _MSC_VER
    unsigned long idx = 0;
    _BitScanForward64(&idx, word);
    return static_cast<unsigned>(idx);
#else
    return static_cast<unsigned>(__builtin_ctzll(word));
#endif
}

// ============================================================================
// 1. Delimiter Lookup Table & Backward Scanner (security_mask)
// ============================================================================

constexpr std::array<uint8_t, 256> make_token_lut() {
    std::array<uint8_t, 256> lut{};
    for (int c = 'A'; c <= 'Z'; ++c) lut[static_cast<size_t>(c)] = 1;
    for (int c = 'a'; c <= 'z'; ++c) lut[static_cast<size_t>(c)] = 1;
    for (int c = '0'; c <= '9'; ++c) lut[static_cast<size_t>(c)] = 1;
    const char extra[] = "._-+/=@%";
    for (size_t i = 0; i < sizeof(extra) - 1; ++i) {
        lut[static_cast<uint8_t>(extra[i])] = 1;
    }
    return lut;
}

constexpr auto kTokenLut = make_token_lut();

constexpr std::array<uint8_t, 256> make_lower_lut() {
    std::array<uint8_t, 256> lut{};
    for (int c = 0; c < 256; ++c) {
        lut[static_cast<size_t>(c)] =
            (c >= 'A' && c <= 'Z') ? static_cast<uint8_t>(c + 32)
                                   : static_cast<uint8_t>(c);
    }
    return lut;
}

constexpr auto kLowerLut = make_lower_lut();

inline uint32_t fold_ascii(uint32_t ch) noexcept {
    return (ch >= 'A' && ch <= 'Z') ? (ch + 32u) : ch;
}

template <typename CharT>
inline Py_ssize_t scan_last_delimiter_typed(const CharT* data, Py_ssize_t n) noexcept {
    for (Py_ssize_t i = n - 1; i >= 0; --i) {
        const uint32_t ch = static_cast<uint32_t>(data[i]);
        if (ch >= 128u || !kTokenLut[ch]) {
            return i;
        }
    }
    return -1;
}

PyObject* py_last_delimiter(PyObject*, PyObject* const* args, Py_ssize_t nargs, PyObject* kwnames) {
    static const char* const kParams[] = {"text"};
    PyObject* slots[1];
    if (!parse_fastcall_kw(args, nargs, kwnames, "last_delimiter", kParams, 1, 1, slots)) {
        return nullptr;
    }
    PyObject* arg = slots[0];
    if (!PyUnicode_Check(arg)) {
        PyErr_SetString(PyExc_TypeError, "last_delimiter expects str");
        return nullptr;
    }
    if (PyUnicode_READY(arg) < 0) return nullptr;
    const Py_ssize_t n = PyUnicode_GET_LENGTH(arg);
    if (n == 0) {
        return PyLong_FromSsize_t(-1);
    }
    const int kind = PyUnicode_KIND(arg);
    const void* data = PyUnicode_DATA(arg);
    Py_ssize_t idx = -1;
    if (kind == PyUnicode_1BYTE_KIND) {
        idx = scan_last_delimiter_typed(static_cast<const Py_UCS1*>(data), n);
    } else if (kind == PyUnicode_2BYTE_KIND) {
        idx = scan_last_delimiter_typed(static_cast<const Py_UCS2*>(data), n);
    } else {
        idx = scan_last_delimiter_typed(static_cast<const Py_UCS4*>(data), n);
    }
    return PyLong_FromSsize_t(idx);
}

// ============================================================================
// 2. O(M log M) Interval Overlap Resolver & Single-Pass Redactor
// ============================================================================

struct Span {
    Py_ssize_t start;
    Py_ssize_t end;
};

constexpr Py_ssize_t kHead = 3;
constexpr Py_ssize_t kTail = 4;
constexpr Py_ssize_t kMinHidden = 4;
constexpr Py_UCS4 kFullWidthStar = 0xFF0A;  // '＊'

inline void secret_head_tail(Py_ssize_t length, Py_ssize_t& head, Py_ssize_t& tail) noexcept {
    if (length <= kMinHidden) {
        head = 0;
        tail = 0;
    } else if (length >= kHead + kTail + kMinHidden) {
        head = kHead;
        tail = kTail;
    } else {
        const Py_ssize_t shown = length - kMinHidden;
        head = (shown < kHead) ? shown : kHead;
        tail = shown - head;
    }
}

PyObject* py_resolve_and_mask(PyObject*, PyObject* const* args, Py_ssize_t nargs,
                              PyObject* kwnames) {
    static const char* const kParams[] = {"text", "spans"};
    PyObject* slots[2];
    if (!parse_fastcall_kw(args, nargs, kwnames, "resolve_and_mask", kParams, 2, 2, slots)) {
        return nullptr;
    }
    PyObject* text = slots[0];
    PyObject* spans_obj = slots[1];
    if (!PyUnicode_Check(text)) {
        PyErr_SetString(PyExc_TypeError, "text must be str");
        return nullptr;
    }
    if (PyUnicode_READY(text) < 0) return nullptr;
    const Py_ssize_t text_len = PyUnicode_GET_LENGTH(text);

    PyObject* seq = PySequence_Fast(spans_obj, "spans must be a sequence");
    if (!seq) return nullptr;
    const Py_ssize_t raw_n = PySequence_Fast_GET_SIZE(seq);
    if (raw_n == 0) {
        Py_DECREF(seq);
        Py_INCREF(text);
        return text;
    }

    std::vector<Span> spans;
    spans.reserve(static_cast<size_t>(raw_n));
    PyObject** items = PySequence_Fast_ITEMS(seq);
    for (Py_ssize_t i = 0; i < raw_n; ++i) {
        PyObject* pair = items[i];
        Py_ssize_t s = 0, e = 0;
        if (PyTuple_Check(pair) && PyTuple_GET_SIZE(pair) == 2) {
            s = PyLong_AsSsize_t(PyTuple_GET_ITEM(pair, 0));
            e = PyLong_AsSsize_t(PyTuple_GET_ITEM(pair, 1));
        } else {
            PyObject* pseq = PySequence_Fast(pair, "each span must be a 2-tuple");
            if (!pseq) {
                Py_DECREF(seq);
                return nullptr;
            }
            if (PySequence_Fast_GET_SIZE(pseq) != 2) {
                Py_DECREF(pseq);
                Py_DECREF(seq);
                PyErr_SetString(PyExc_ValueError, "span must have length 2");
                return nullptr;
            }
            s = PyLong_AsSsize_t(PySequence_Fast_GET_ITEM(pseq, 0));
            e = PyLong_AsSsize_t(PySequence_Fast_GET_ITEM(pseq, 1));
            Py_DECREF(pseq);
        }
        if (PyErr_Occurred()) {
            Py_DECREF(seq);
            return nullptr;
        }
        if (s < 0) s = 0;
        if (e > text_len) e = text_len;
        if (s < e) {
            spans.push_back(Span{s, e});
        }
    }
    Py_DECREF(seq);

    if (spans.empty()) {
        Py_INCREF(text);
        return text;
    }

    // Sort ascending by (start, end), then merge strictly overlapping spans
    // (start < prev.end). Touching spans (start == prev.end) remain independent
    // to match security_mask.stream_mask semantics.
    std::sort(spans.begin(), spans.end(), [](const Span& a, const Span& b) noexcept {
        if (a.start != b.start) return a.start < b.start;
        return a.end < b.end;
    });

    std::vector<Span> chosen;
    chosen.reserve(spans.size());
    for (const auto& sp : spans) {
        if (!chosen.empty() && sp.start < chosen.back().end) {
            if (sp.end > chosen.back().end) {
                chosen.back().end = sp.end;
            }
        } else {
            chosen.push_back(sp);
        }
    }

    // Compute exact output length and canonical PEP-393 max code point in one pass.
    // Because at least one span is replaced with kFullWidthStar (U+FF0A, 2-byte UCS-2),
    // the output kind is 4-byte if and only if some copied character has code point > 0xFFFF.
    Py_ssize_t out_len = 0;
    Py_ssize_t cursor = 0;
    bool need_ucs4 = false;
    const Py_UCS4* text_ucs4 = (PyUnicode_KIND(text) == PyUnicode_4BYTE_KIND)
                                   ? PyUnicode_4BYTE_DATA(text)
                                   : nullptr;
    auto check_ucs4 = [&](Py_ssize_t start, Py_ssize_t len) noexcept {
        if (!text_ucs4 || need_ucs4) return;
        for (Py_ssize_t k = 0; k < len; ++k) {
            if (text_ucs4[start + k] > 0xFFFFu) {
                need_ucs4 = true;
                return;
            }
        }
    };
    for (const auto& sp : chosen) {
        const Py_ssize_t prefix_len = sp.start - cursor;
        out_len += prefix_len;
        check_ucs4(cursor, prefix_len);
        Py_ssize_t head = 0, tail = 0;
        secret_head_tail(sp.end - sp.start, head, tail);
        if (head > 0) check_ucs4(sp.start, head);
        if (tail > 0) check_ucs4(sp.end - tail, tail);
        out_len += head + 4 + tail;
        cursor = sp.end;
    }
    const Py_ssize_t suffix_len = text_len - cursor;
    out_len += suffix_len;
    check_ucs4(cursor, suffix_len);

    const Py_UCS4 out_max = need_ucs4 ? 0x10FFFFu : kFullWidthStar;
    PyObject* out = PyUnicode_New(out_len, out_max);
    if (!out) return nullptr;

    const int out_kind = PyUnicode_KIND(out);
    void* out_data = PyUnicode_DATA(out);
    Py_ssize_t write_pos = 0;
    cursor = 0;

    for (const auto& sp : chosen) {
        const Py_ssize_t prefix_len = sp.start - cursor;
        if (prefix_len > 0) {
            PyUnicode_CopyCharacters(out, write_pos, text, cursor, prefix_len);
            write_pos += prefix_len;
        }
        Py_ssize_t head = 0, tail = 0;
        secret_head_tail(sp.end - sp.start, head, tail);
        if (head > 0) {
            PyUnicode_CopyCharacters(out, write_pos, text, sp.start, head);
            write_pos += head;
        }
        for (int k = 0; k < 4; ++k) {
            PyUnicode_WRITE(out_kind, out_data, write_pos++, kFullWidthStar);
        }
        if (tail > 0) {
            PyUnicode_CopyCharacters(out, write_pos, text, sp.end - tail, tail);
            write_pos += tail;
        }
        cursor = sp.end;
    }
    const Py_ssize_t final_suffix_len = text_len - cursor;
    if (final_suffix_len > 0) {
        PyUnicode_CopyCharacters(out, write_pos, text, cursor, final_suffix_len);
    }
    return out;
}

// ============================================================================
// 3. Zero-Allocation Path Normalization (policy_engine & fileguard)
// ============================================================================

template <typename CharT>
PyObject* normalize_path_typed(PyObject* orig, const CharT* data, Py_ssize_t n) {
    if (n == 0) {
        Py_INCREF(orig);
        return orig;
    }
    auto is_sl = [](CharT c) noexcept -> bool { return c == '/' || c == '\\'; };
    // Preserve UNC prefix `//host/...` only when there are exactly 2 leading slashes
    // followed by a non-slash character. All-slash inputs (`/`, `//`, `///`) normalize to `/`.
    const bool starts_unc = (n > 2 && is_sl(data[0]) && is_sl(data[1]) && !is_sl(data[2]));

    bool clean = true;
    if (starts_unc) {
        if (data[0] == '\\' || data[1] == '\\') {
            clean = false;
        } else {
            for (Py_ssize_t i = 2; i < n; ++i) {
                if (data[i] == '\\') {
                    clean = false;
                    break;
                }
                if (data[i] == '/' && i > 2 && data[i - 1] == '/') {
                    clean = false;
                    break;
                }
            }
            if (clean && data[n - 1] == '/') {
                clean = false;
            }
        }
    } else {
        for (Py_ssize_t i = 0; i < n; ++i) {
            if (data[i] == '\\') {
                clean = false;
                break;
            }
            if (data[i] == '/' && i > 0 && data[i - 1] == '/') {
                clean = false;
                break;
            }
        }
        if (clean && n > 1 && data[n - 1] == '/') {
            clean = false;
        }
    }
    if (clean) {
        Py_INCREF(orig);
        return orig;
    }

    std::vector<CharT> buf;
    buf.reserve(static_cast<size_t>(n));
    Py_ssize_t start_idx = 0;
    if (starts_unc) {
        buf.push_back('/');
        buf.push_back('/');
        start_idx = 2;
    }
    bool prev_slash = false;
    for (Py_ssize_t i = start_idx; i < n; ++i) {
        CharT ch = data[i];
        if (ch == '\\') ch = '/';
        if (ch == '/') {
            if (!prev_slash) {
                buf.push_back('/');
                prev_slash = true;
            }
        } else {
            buf.push_back(ch);
            prev_slash = false;
        }
    }
    const size_t min_keep = starts_unc ? 2 : 1;
    while (buf.size() > min_keep && buf.back() == '/') {
        buf.pop_back();
    }

    int kind = PyUnicode_1BYTE_KIND;
    if constexpr (sizeof(CharT) == 2) kind = PyUnicode_2BYTE_KIND;
    if constexpr (sizeof(CharT) == 4) kind = PyUnicode_4BYTE_KIND;
    return PyUnicode_FromKindAndData(kind, buf.data(), static_cast<Py_ssize_t>(buf.size()));
}

PyObject* py_normalize_path(PyObject*, PyObject* const* args, Py_ssize_t nargs, PyObject* kwnames) {
    static const char* const kParams[] = {"path"};
    PyObject* slots[1];
    if (!parse_fastcall_kw(args, nargs, kwnames, "normalize_path", kParams, 1, 1, slots)) {
        return nullptr;
    }
    PyObject* arg = slots[0];
    PyObject* s = arg;
    bool owned = false;
    if (!PyUnicode_Check(arg)) {
        s = PyObject_Str(arg);
        if (!s) return nullptr;
        owned = true;
    }
    if (PyUnicode_READY(s) < 0) {
        if (owned) Py_DECREF(s);
        return nullptr;
    }
    const Py_ssize_t n = PyUnicode_GET_LENGTH(s);
    const int kind = PyUnicode_KIND(s);
    const void* data = PyUnicode_DATA(s);
    PyObject* res = nullptr;
    if (kind == PyUnicode_1BYTE_KIND) {
        res = normalize_path_typed(s, static_cast<const Py_UCS1*>(data), n);
    } else if (kind == PyUnicode_2BYTE_KIND) {
        res = normalize_path_typed(s, static_cast<const Py_UCS2*>(data), n);
    } else {
        res = normalize_path_typed(s, static_cast<const Py_UCS4*>(data), n);
    }
    if (owned) Py_DECREF(s);
    return res;
}

// ============================================================================
// 4. Linear-Time Non-Backtracking Glob Engine (paths.py & file_guard.py)
// ============================================================================

enum class GlobOpKind : uint8_t {
    LIT,
    QMARK,          // [^/]
    STAR,           // [^/]*
    DBLSTAR,        // .*
    DBLSTAR_SLASH,  // (?:.*/)?
};

struct GlobToken {
    GlobOpKind kind;
    uint32_t ch;
};

inline void compile_glob_tokens(
    const uint32_t* pat, size_t plen,
    bool ignore_case,
    bool question_wildcard,
    std::vector<GlobToken>& out
) {
    out.clear();
    out.reserve(plen);
    size_t i = 0;
    while (i < plen) {
        uint32_t c = pat[i];
        if (c == '\\') c = '/';
        if (c == '*' && i + 1 < plen && pat[i + 1] == '*') {
            if (i + 2 < plen && (pat[i + 2] == '/' || pat[i + 2] == '\\')) {
                // Coalesce consecutive **/.
                if (out.empty() || out.back().kind != GlobOpKind::DBLSTAR_SLASH) {
                    out.push_back({GlobOpKind::DBLSTAR_SLASH, 0});
                }
                i += 3;
            } else {
                if (out.empty() || out.back().kind != GlobOpKind::DBLSTAR) {
                    out.push_back({GlobOpKind::DBLSTAR, 0});
                }
                i += 2;
            }
        } else if (c == '*') {
            if (out.empty() || out.back().kind != GlobOpKind::STAR) {
                out.push_back({GlobOpKind::STAR, 0});
            }
            i += 1;
        } else if (c == '?' && question_wildcard) {
            out.push_back({GlobOpKind::QMARK, 0});
            i += 1;
        } else {
            out.push_back({GlobOpKind::LIT, ignore_case ? fold_ascii(c) : c});
            i += 1;
        }
    }
}

// Exact NFA simulation over glob tokens — GUARANTEED O(|P| * |T|) worst-case,
// zero catastrophic backtracking, zero heap allocation for |P| <= 128!
inline bool match_glob_tokens(
    const GlobToken* toks, size_t m,
    const uint32_t* text, size_t n,
    bool ignore_case
) noexcept {
    // Fast path for tiny patterns: Thompson NFA using bitsets when m < 128.
    // State s in [0..m]: reached after consuming first s tokens.
    // DBLSTAR_SLASH needs 1 extra helper state (inside the `.*` prefix waiting for `/`),
    // so we run direct DP with 2 small byte arrays (stack-allocated for m <= 255).
    // Even cleaner: state space is (m + 1) main states + (m) "in_dblstar_slash" states.
    // Transitions per input char `ch` are O(m) with zero recursion!
    constexpr size_t kStackCap = 256;
    uint8_t cur_main_stack[kStackCap];
    uint8_t cur_ds_stack[kStackCap];
    uint8_t nxt_main_stack[kStackCap];
    uint8_t nxt_ds_stack[kStackCap];
    std::vector<uint8_t> heap_buf;

    uint8_t* cur_main = cur_main_stack;
    uint8_t* cur_ds = cur_ds_stack;
    uint8_t* nxt_main = nxt_main_stack;
    uint8_t* nxt_ds = nxt_ds_stack;

    if (m + 1 > kStackCap) {
        heap_buf.resize((m + 1) * 4);
        cur_main = heap_buf.data();
        cur_ds = cur_main + (m + 1);
        nxt_main = cur_ds + (m + 1);
        nxt_ds = nxt_main + (m + 1);
    }

    std::memset(cur_main, 0, m + 1);
    std::memset(cur_ds, 0, m + 1);
    cur_main[0] = 1;

    // Epsilon closure helper: advances across zero-width matches (STAR, DBLSTAR, DBLSTAR_SLASH).
    auto epsilon_close = [&](uint8_t* main_st, uint8_t* ds_st) noexcept {
        for (size_t s = 0; s < m; ++s) {
            if (!main_st[s]) continue;
            const GlobOpKind k = toks[s].kind;
            if (k == GlobOpKind::STAR || k == GlobOpKind::DBLSTAR) {
                main_st[s + 1] = 1;
            } else if (k == GlobOpKind::DBLSTAR_SLASH) {
                main_st[s + 1] = 1;  // match 0 chars (optional part skipped)
                ds_st[s] = 1;        // or enter `.*` waiting for `/`
            }
        }
    };

    epsilon_close(cur_main, cur_ds);

    for (size_t ti = 0; ti < n; ++ti) {
        uint32_t ch = text[ti];
        if (ignore_case) ch = fold_ascii(ch);
        const bool is_slash = (ch == '/');

        std::memset(nxt_main, 0, m + 1);
        std::memset(nxt_ds, 0, m + 1);
        bool any_active = false;

        for (size_t s = 0; s < m; ++s) {
            if (cur_main[s]) {
                const auto& tok = toks[s];
                switch (tok.kind) {
                    case GlobOpKind::LIT:
                        if (ch == tok.ch) {
                            nxt_main[s + 1] = 1;
                            any_active = true;
                        }
                        break;
                    case GlobOpKind::QMARK:
                        if (!is_slash) {
                            nxt_main[s + 1] = 1;
                            any_active = true;
                        }
                        break;
                    case GlobOpKind::STAR:
                        if (!is_slash) {
                            nxt_main[s] = 1;
                            any_active = true;
                        }
                        break;
                    case GlobOpKind::DBLSTAR:
                        nxt_main[s] = 1;
                        any_active = true;
                        break;
                    case GlobOpKind::DBLSTAR_SLASH:
                        // handled via cur_ds[s]
                        break;
                }
            }
            if (cur_ds[s]) {
                // Inside `(?:.*/)`: consume any char and stay in ds, and if `/` also exit to s+1!
                nxt_ds[s] = 1;
                any_active = true;
                if (is_slash) {
                    nxt_main[s + 1] = 1;
                }
            }
        }

        if (!any_active) return false;
        epsilon_close(nxt_main, nxt_ds);
        std::swap(cur_main, nxt_main);
        std::swap(cur_ds, nxt_ds);
    }

    return cur_main[m] != 0;
}

inline void extract_codepoints(PyObject* s, std::vector<uint32_t>& out) {
    const Py_ssize_t n = PyUnicode_GET_LENGTH(s);
    out.resize(static_cast<size_t>(n));
    const int kind = PyUnicode_KIND(s);
    const void* data = PyUnicode_DATA(s);
    if (kind == PyUnicode_1BYTE_KIND) {
        const auto* p = static_cast<const Py_UCS1*>(data);
        for (Py_ssize_t i = 0; i < n; ++i) out[static_cast<size_t>(i)] = p[i];
    } else if (kind == PyUnicode_2BYTE_KIND) {
        const auto* p = static_cast<const Py_UCS2*>(data);
        for (Py_ssize_t i = 0; i < n; ++i) out[static_cast<size_t>(i)] = p[i];
    } else {
        const auto* p = static_cast<const Py_UCS4*>(data);
        std::memcpy(out.data(), p, static_cast<size_t>(n) * sizeof(uint32_t));
    }
}

// Fast ASCII-only check: returns true if all chars < 128 (so fold_ascii == re.IGNORECASE/casefold).
inline bool is_pure_ascii_unicode(PyObject* s) noexcept {
    return PyUnicode_IS_ASCII(s) != 0;
}

static PyObject* get_fallback_module() {
    return PyImport_ImportModule("security_accel._fallback");
}

PyObject* py_glob_match(PyObject*, PyObject* const* args, Py_ssize_t nargs, PyObject* kwnames) {
    static const char* const kParams[] = {"pattern", "path", "ignore_case", "question_wildcard"};
    PyObject* slots[4];
    if (!parse_fastcall_kw(args, nargs, kwnames, "glob_match", kParams, 2, 4, slots)) {
        return nullptr;
    }
    PyObject* pat_obj = slots[0];
    PyObject* path_obj = slots[1];
    if (!PyUnicode_Check(pat_obj) || !PyUnicode_Check(path_obj)) {
        PyErr_SetString(PyExc_TypeError, "pattern and path must be str");
        return nullptr;
    }
    if (PyUnicode_READY(pat_obj) < 0 || PyUnicode_READY(path_obj) < 0) return nullptr;
    const bool ignore_case = (slots[2] != nullptr) ? (PyObject_IsTrue(slots[2]) > 0) : false;
    const bool q_wild = (slots[3] != nullptr) ? (PyObject_IsTrue(slots[3]) > 0) : true;
    if (PyErr_Occurred()) return nullptr;

    // For non-ASCII + ignore_case, delegate to _fallback for exact Python re.IGNORECASE semantics.
    if (ignore_case && (!is_pure_ascii_unicode(pat_obj) || !is_pure_ascii_unicode(path_obj))) {
        PyObject* fb = get_fallback_module();
        if (!fb) return nullptr;
        PyObject* res = PyObject_CallMethod(
            fb, "glob_match", "OOOO", pat_obj, path_obj, Py_True, q_wild ? Py_True : Py_False);
        Py_DECREF(fb);
        return res;
    }

    std::vector<uint32_t> pat_cp, path_cp;
    extract_codepoints(pat_obj, pat_cp);
    extract_codepoints(path_obj, path_cp);

    std::vector<GlobToken> toks;
    compile_glob_tokens(pat_cp.data(), pat_cp.size(), ignore_case, q_wild, toks);
    const bool matched =
        match_glob_tokens(toks.data(), toks.size(), path_cp.data(), path_cp.size(), ignore_case);
    return PyBool_FromLong(matched ? 1 : 0);
}

// Compiled single-glob reusable matcher (used by FileGuardChecker & policy_engine)
struct CompiledGlobObject {
    PyObject_HEAD
    std::vector<GlobToken> toks;
    PyObject* orig_pattern;
    PyObject* py_fallback;
    bool ignore_case;
    bool question_wildcard;
    bool pattern_ascii;
};

static void CompiledGlob_dealloc(CompiledGlobObject* self) {
    Py_XDECREF(self->orig_pattern);
    Py_XDECREF(self->py_fallback);
    self->toks.~vector<GlobToken>();
    Py_TYPE(self)->tp_free(reinterpret_cast<PyObject*>(self));
}

static int CompiledGlob_init(CompiledGlobObject* self, PyObject* args, PyObject* kwds) {
    static const char* kwlist[] = {"pattern", "ignore_case", "question_wildcard", nullptr};
    PyObject* pat_obj = nullptr;
    int ignore_case = 0;
    int question_wildcard = 1;
    new (&self->toks) std::vector<GlobToken>();
    self->orig_pattern = nullptr;
    self->py_fallback = nullptr;
    if (!PyArg_ParseTupleAndKeywords(args, kwds, "U|pp", const_cast<char**>(kwlist),
                                     &pat_obj, &ignore_case, &question_wildcard)) {
        return -1;
    }
    if (PyUnicode_READY(pat_obj) < 0) return -1;
    self->ignore_case = (ignore_case != 0);
    self->question_wildcard = (question_wildcard != 0);
    self->pattern_ascii = is_pure_ascii_unicode(pat_obj);
    Py_INCREF(pat_obj);
    self->orig_pattern = pat_obj;

    if (!self->ignore_case || self->pattern_ascii) {
        std::vector<uint32_t> pat_cp;
        extract_codepoints(pat_obj, pat_cp);
        compile_glob_tokens(pat_cp.data(), pat_cp.size(), self->ignore_case,
                            self->question_wildcard, self->toks);
    }
    return 0;
}

static PyObject* CompiledGlob_ensure_fallback(CompiledGlobObject* self) {
    if (self->py_fallback) return self->py_fallback;
    PyObject* fb = get_fallback_module();
    if (!fb) return nullptr;
    PyObject* inst = PyObject_CallMethod(
        fb, "CompiledGlob", "OOO", self->orig_pattern,
        self->ignore_case ? Py_True : Py_False,
        self->question_wildcard ? Py_True : Py_False);
    Py_DECREF(fb);
    if (!inst) return nullptr;
    self->py_fallback = inst;
    return self->py_fallback;
}

static bool compiled_glob_match_buf(const CompiledGlobObject* self,
                                    const uint32_t* buf, size_t len,
                                    bool ascii_fold) noexcept {
    return match_glob_tokens(self->toks.data(), self->toks.size(), buf, len, ascii_fold);
}

static PyObject* CompiledGlob_match(CompiledGlobObject* self, PyObject* const* args,
                                    Py_ssize_t nargs, PyObject* kwnames) {
    static const char* const kParams[] = {"path"};
    PyObject* slots[1];
    if (!parse_fastcall_kw(args, nargs, kwnames, "match", kParams, 1, 1, slots)) {
        return nullptr;
    }
    PyObject* path_obj = slots[0];
    if (!PyUnicode_Check(path_obj)) {
        PyErr_SetString(PyExc_TypeError, "path must be str");
        return nullptr;
    }
    if (PyUnicode_READY(path_obj) < 0) return nullptr;
    if (self->ignore_case && (!self->pattern_ascii || !is_pure_ascii_unicode(path_obj))) {
        PyObject* fb = CompiledGlob_ensure_fallback(self);
        if (!fb) return nullptr;
        return PyObject_CallMethod(fb, "match", "O", path_obj);
    }
    const bool ascii_fold = self->ignore_case;
    // Stack buffer for common paths <= 512 chars
    const Py_ssize_t n = PyUnicode_GET_LENGTH(path_obj);
    uint32_t stack_buf[512];
    std::vector<uint32_t> heap_buf;
    uint32_t* buf = stack_buf;
    if (n > 512) {
        heap_buf.resize(static_cast<size_t>(n));
        buf = heap_buf.data();
    }
    const int kind = PyUnicode_KIND(path_obj);
    const void* data = PyUnicode_DATA(path_obj);
    if (kind == PyUnicode_1BYTE_KIND) {
        const auto* p = static_cast<const Py_UCS1*>(data);
        for (Py_ssize_t i = 0; i < n; ++i) buf[i] = p[i];
    } else if (kind == PyUnicode_2BYTE_KIND) {
        const auto* p = static_cast<const Py_UCS2*>(data);
        for (Py_ssize_t i = 0; i < n; ++i) buf[i] = p[i];
    } else {
        std::memcpy(buf, data, static_cast<size_t>(n) * sizeof(uint32_t));
    }

    const bool ok = compiled_glob_match_buf(self, buf, static_cast<size_t>(n), ascii_fold);
    return PyBool_FromLong(ok ? 1 : 0);
}

static PyObject* CompiledGlob_match_with_parents(CompiledGlobObject* self, PyObject* const* args,
                                                 Py_ssize_t nargs, PyObject* kwnames) {
    static const char* const kParams[] = {"path"};
    PyObject* slots[1];
    if (!parse_fastcall_kw(args, nargs, kwnames, "match_with_parents", kParams, 1, 1, slots)) {
        return nullptr;
    }
    PyObject* path_obj = slots[0];
    if (!PyUnicode_Check(path_obj)) {
        PyErr_SetString(PyExc_TypeError, "path must be str");
        return nullptr;
    }
    if (PyUnicode_READY(path_obj) < 0) return nullptr;
    const Py_ssize_t orig_n = PyUnicode_GET_LENGTH(path_obj);
    if (orig_n == 0) {
        Py_RETURN_FALSE;
    }
    if (self->ignore_case && (!self->pattern_ascii || !is_pure_ascii_unicode(path_obj))) {
        PyObject* fb = CompiledGlob_ensure_fallback(self);
        if (!fb) return nullptr;
        return PyObject_CallMethod(fb, "match_with_parents", "O", path_obj);
    }
    if (self->toks.empty()) {
        Py_RETURN_FALSE;
    }
    const bool ascii_fold = self->ignore_case;
    const Py_ssize_t n = orig_n;
    // Reserve +2 extra chars so we can append "/" and "/*" in-place!
    uint32_t stack_buf[516];
    std::vector<uint32_t> heap_buf;
    uint32_t* buf = stack_buf;
    if (n + 2 > 516) {
        heap_buf.resize(static_cast<size_t>(n + 2));
        buf = heap_buf.data();
    }
    const int kind = PyUnicode_KIND(path_obj);
    const void* data = PyUnicode_DATA(path_obj);
    if (kind == PyUnicode_1BYTE_KIND) {
        const auto* p = static_cast<const Py_UCS1*>(data);
        for (Py_ssize_t i = 0; i < n; ++i) buf[i] = p[i];
    } else if (kind == PyUnicode_2BYTE_KIND) {
        const auto* p = static_cast<const Py_UCS2*>(data);
        for (Py_ssize_t i = 0; i < n; ++i) buf[i] = p[i];
    } else {
        std::memcpy(buf, data, static_cast<size_t>(n) * sizeof(uint32_t));
    }

    // 1. Direct match on full path (preserves literal backslashes verbatim).
    if (compiled_glob_match_buf(self, buf, static_cast<size_t>(n), ascii_fold)) {
        Py_RETURN_TRUE;
    }

    // 2. Walk parent directories in-place (mirrors Path(path_posix).parents):
    // Determine anchor length:
    //   - Windows drive root "X:/" -> anchor = 3
    //   - POSIX root "/"           -> anchor = 1
    //   - Relative path            -> anchor = 0 (final parent is ".")
    size_t anchor = 0;
    if (n >= 2 && ((buf[0] >= 'A' && buf[0] <= 'Z') || (buf[0] >= 'a' && buf[0] <= 'z')) &&
        buf[1] == ':') {
        anchor = (n >= 3 && buf[2] == '/') ? 3 : 2;
    } else if (n >= 1 && buf[0] == '/') {
        anchor = 1;
    }

    // Strip trailing slashes beyond anchor to match pathlib normalization.
    size_t cur = static_cast<size_t>(n);
    while (cur > anchor && buf[cur - 1] == '/') {
        --cur;
    }

    auto test_parent = [&](uint32_t* pbuf, size_t plen) noexcept -> bool {
        if (compiled_glob_match_buf(self, pbuf, plen, ascii_fold)) return true;
        const uint32_t saved0 = pbuf[plen];
        const uint32_t saved1 = pbuf[plen + 1];
        pbuf[plen] = '/';
        if (compiled_glob_match_buf(self, pbuf, plen + 1, ascii_fold)) {
            pbuf[plen] = saved0;
            return true;
        }
        pbuf[plen + 1] = '*';
        const bool m = compiled_glob_match_buf(self, pbuf, plen + 2, ascii_fold);
        pbuf[plen] = saved0;
        pbuf[plen + 1] = saved1;
        return m;
    };

    while (cur > anchor) {
        // Find previous '/'
        size_t pos = cur;
        while (pos > anchor && buf[pos - 1] != '/') {
            --pos;
        }
        if (pos == anchor) {
            if (anchor > 0) {
                if (test_parent(buf, anchor)) Py_RETURN_TRUE;
            } else if (!(cur == 1 && buf[0] == '.')) {
                // Relative path parent is "." (except "." itself which has no parent)
                uint32_t dot[4] = {'.', 0, 0, 0};
                if (test_parent(dot, 1)) Py_RETURN_TRUE;
            }
            break;
        }
        // Strip '/' right before component -> parent length is pos - 1 (unless at anchor)
        size_t parent_len = pos - 1;
        while (parent_len > anchor && buf[parent_len - 1] == '/') {
            --parent_len;
        }
        if (parent_len < anchor) parent_len = anchor;
        if (test_parent(buf, parent_len)) {
            Py_RETURN_TRUE;
        }
        cur = parent_len;
    }

    Py_RETURN_FALSE;
}

static PyMethodDef CompiledGlob_methods[] = {
    {"match", reinterpret_cast<PyCFunction>(CompiledGlob_match), METH_FASTCALL | METH_KEYWORDS,
     "Match path against compiled glob."},
    {"match_with_parents", reinterpret_cast<PyCFunction>(CompiledGlob_match_with_parents),
     METH_FASTCALL | METH_KEYWORDS,
     "Match path or any parent directory against compiled glob."},
    {nullptr, nullptr, 0, nullptr},
};

static PyTypeObject CompiledGlobType = {
    PyVarObject_HEAD_INIT(nullptr, 0)
    "security_accel._native.CompiledGlob",
    sizeof(CompiledGlobObject),
    0,
    reinterpret_cast<destructor>(CompiledGlob_dealloc),
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    Py_TPFLAGS_DEFAULT,
    "Compiled linear-time non-backtracking glob matcher.",
    0, 0, 0, 0, 0, 0,
    CompiledGlob_methods,
    0, 0, 0, 0, 0, 0, 0,
    reinterpret_cast<initproc>(CompiledGlob_init),
    0,
    PyType_GenericNew,
};

// Batch multi-glob matcher: single C++ call + single codepoint extraction for N globs.
struct GlobSetEntry {
    std::vector<GlobToken> primary;
    bool has_base = false;
    std::vector<GlobToken> base_glob;
    std::vector<uint32_t> base_prefix;  // normalized (and folded if ignore_case)
};

struct CompiledGlobSetObject {
    PyObject_HEAD
    std::vector<GlobSetEntry> entries;
    PyObject* orig_patterns;
    PyObject* py_fallback;
    bool ignore_case;
    bool question_wildcard;
    bool all_ascii;
};

static void CompiledGlobSet_dealloc(CompiledGlobSetObject* self) {
    Py_XDECREF(self->orig_patterns);
    Py_XDECREF(self->py_fallback);
    self->entries.~vector();
    Py_TYPE(self)->tp_free(reinterpret_cast<PyObject*>(self));
}

static int CompiledGlobSet_init(CompiledGlobSetObject* self, PyObject* args, PyObject* kwds) {
    static const char* kwlist[] = {"patterns", "ignore_case", "question_wildcard", nullptr};
    PyObject* pats_obj = nullptr;
    int ignore_case = 0;
    int question_wildcard = 1;
    new (&self->entries) std::vector<GlobSetEntry>();
    self->orig_patterns = nullptr;
    self->py_fallback = nullptr;
    if (!PyArg_ParseTupleAndKeywords(args, kwds, "O|pp", const_cast<char**>(kwlist),
                                     &pats_obj, &ignore_case, &question_wildcard)) {
        return -1;
    }
    self->ignore_case = (ignore_case != 0);
    self->question_wildcard = (question_wildcard != 0);
    self->all_ascii = true;

    PyObject* seq = PySequence_Fast(pats_obj, "patterns must be a sequence of str");
    if (!seq) return -1;
    const Py_ssize_t n = PySequence_Fast_GET_SIZE(seq);
    PyObject* pat_tuple = PyTuple_New(n);
    if (!pat_tuple) {
        Py_DECREF(seq);
        return -1;
    }
    self->entries.reserve(static_cast<size_t>(n));
    PyObject** items = PySequence_Fast_ITEMS(seq);

    for (Py_ssize_t i = 0; i < n; ++i) {
        PyObject* pat_obj = items[i];
        if (!PyUnicode_Check(pat_obj) || PyUnicode_READY(pat_obj) < 0) {
            Py_DECREF(pat_tuple);
            Py_DECREF(seq);
            if (!PyErr_Occurred()) PyErr_SetString(PyExc_TypeError, "each pattern must be str");
            return -1;
        }
        Py_INCREF(pat_obj);
        PyTuple_SET_ITEM(pat_tuple, i, pat_obj);
        if (!is_pure_ascii_unicode(pat_obj)) self->all_ascii = false;
    }
    self->orig_patterns = pat_tuple;

    if (!self->ignore_case || self->all_ascii) {
        for (Py_ssize_t i = 0; i < n; ++i) {
            PyObject* pat_obj = items[i];
            std::vector<uint32_t> pat_cp;
            extract_codepoints(pat_obj, pat_cp);

            GlobSetEntry entry;
            compile_glob_tokens(pat_cp.data(), pat_cp.size(), self->ignore_case,
                                self->question_wildcard, entry.primary);

            const size_t plen = pat_cp.size();
            if (plen >= 3 && (pat_cp[plen - 3] == '/' || pat_cp[plen - 3] == '\\') &&
                pat_cp[plen - 2] == '*' && pat_cp[plen - 1] == '*') {
                entry.has_base = true;
                compile_glob_tokens(pat_cp.data(), plen - 3, self->ignore_case,
                                    self->question_wildcard, entry.base_glob);
                std::vector<uint32_t> bnorm;
                bnorm.reserve(plen - 3);
                const bool base_unc =
                    (plen - 3 > 2 &&
                     (pat_cp[0] == '/' || pat_cp[0] == '\\') &&
                     (pat_cp[1] == '/' || pat_cp[1] == '\\') &&
                     pat_cp[2] != '/' && pat_cp[2] != '\\');
                size_t start_k = 0;
                if (base_unc) {
                    bnorm.push_back('/');
                    bnorm.push_back('/');
                    start_k = 2;
                }
                bool prev_sl = false;
                for (size_t k = start_k; k < plen - 3; ++k) {
                    uint32_t c = pat_cp[k] == '\\' ? '/' : pat_cp[k];
                    if (c == '/') {
                        if (!prev_sl) {
                            bnorm.push_back('/');
                            prev_sl = true;
                        }
                    } else {
                        bnorm.push_back(self->ignore_case ? fold_ascii(c) : c);
                        prev_sl = false;
                    }
                }
                const size_t min_keep = base_unc ? 2 : 1;
                while (bnorm.size() > min_keep && bnorm.back() == '/') bnorm.pop_back();
                entry.base_prefix = std::move(bnorm);
            }
            self->entries.push_back(std::move(entry));
        }
    }
    Py_DECREF(seq);
    return 0;
}

static PyObject* CompiledGlobSet_ensure_fallback(CompiledGlobSetObject* self) {
    if (self->py_fallback) return self->py_fallback;
    PyObject* fb = get_fallback_module();
    if (!fb) return nullptr;
    PyObject* inst = PyObject_CallMethod(
        fb, "CompiledGlobSet", "OOO", self->orig_patterns,
        self->ignore_case ? Py_True : Py_False,
        self->question_wildcard ? Py_True : Py_False);
    Py_DECREF(fb);
    if (!inst) return nullptr;
    self->py_fallback = inst;
    return self->py_fallback;
}

static PyObject* CompiledGlobSet_match_any(CompiledGlobSetObject* self, PyObject* const* args,
                                           Py_ssize_t nargs, PyObject* kwnames) {
    static const char* const kParams[] = {"path"};
    PyObject* slots[1];
    if (!parse_fastcall_kw(args, nargs, kwnames, "match_any", kParams, 1, 1, slots)) {
        return nullptr;
    }
    PyObject* path_obj = slots[0];
    if (!PyUnicode_Check(path_obj)) {
        PyErr_SetString(PyExc_TypeError, "path must be str");
        return nullptr;
    }
    if (PyTuple_GET_SIZE(self->orig_patterns) == 0) Py_RETURN_FALSE;
    if (PyUnicode_READY(path_obj) < 0) return nullptr;
    const Py_ssize_t orig_n = PyUnicode_GET_LENGTH(path_obj);
    if (orig_n == 0) Py_RETURN_FALSE;

    if (self->ignore_case && (!self->all_ascii || !is_pure_ascii_unicode(path_obj))) {
        PyObject* fb = CompiledGlobSet_ensure_fallback(self);
        if (!fb) return nullptr;
        return PyObject_CallMethod(fb, "match_any", "O", path_obj);
    }

    const bool ascii_fold = self->ignore_case;
    const Py_ssize_t n = orig_n;
    uint32_t stack_buf[512];
    std::vector<uint32_t> heap_buf;
    uint32_t* buf = stack_buf;
    if (n > 512) {
        heap_buf.resize(static_cast<size_t>(n));
        buf = heap_buf.data();
    }
    const int kind = PyUnicode_KIND(path_obj);
    const void* data = PyUnicode_DATA(path_obj);
    if (kind == PyUnicode_1BYTE_KIND) {
        const auto* p = static_cast<const Py_UCS1*>(data);
        for (Py_ssize_t i = 0; i < n; ++i) buf[i] = p[i];
    } else if (kind == PyUnicode_2BYTE_KIND) {
        const auto* p = static_cast<const Py_UCS2*>(data);
        for (Py_ssize_t i = 0; i < n; ++i) buf[i] = p[i];
    } else {
        std::memcpy(buf, data, static_cast<size_t>(n) * sizeof(uint32_t));
    }

    const size_t un = static_cast<size_t>(n);
    for (const auto& entry : self->entries) {
        if (match_glob_tokens(entry.primary.data(), entry.primary.size(), buf, un, ascii_fold)) {
            Py_RETURN_TRUE;
        }
        if (entry.has_base) {
            if (match_glob_tokens(entry.base_glob.data(), entry.base_glob.size(), buf, un, ascii_fold)) {
                Py_RETURN_TRUE;
            }
            const auto& bp = entry.base_prefix;
            if (!bp.empty() && un >= bp.size()) {
                bool eq = true;
                for (size_t k = 0; k < bp.size(); ++k) {
                    const uint32_t c = ascii_fold ? fold_ascii(buf[k]) : buf[k];
                    if (c != bp[k]) {
                        eq = false;
                        break;
                    }
                }
                if (eq && (un == bp.size() || buf[bp.size()] == '/')) {
                    Py_RETURN_TRUE;
                }
            }
        }
    }
    Py_RETURN_FALSE;
}

static PyObject* CompiledGlobSet_match_all_parents(CompiledGlobSetObject* self,
                                                   PyObject* const* args, Py_ssize_t nargs,
                                                   PyObject* kwnames) {
    // Returns list of matching entry indices (with parent-level matching, for FileGuard).
    static const char* const kParams[] = {"path"};
    PyObject* slots[1];
    if (!parse_fastcall_kw(args, nargs, kwnames, "match_all_parents", kParams, 1, 1, slots)) {
        return nullptr;
    }
    PyObject* path_obj = slots[0];
    if (!PyUnicode_Check(path_obj)) {
        PyErr_SetString(PyExc_TypeError, "path must be str");
        return nullptr;
    }
    if (PyTuple_GET_SIZE(self->orig_patterns) == 0) return PyList_New(0);
    if (PyUnicode_READY(path_obj) < 0) return nullptr;
    const Py_ssize_t orig_n = PyUnicode_GET_LENGTH(path_obj);
    if (orig_n == 0) return PyList_New(0);

    if (self->ignore_case && (!self->all_ascii || !is_pure_ascii_unicode(path_obj))) {
        PyObject* fb = CompiledGlobSet_ensure_fallback(self);
        if (!fb) return nullptr;
        return PyObject_CallMethod(fb, "match_all_parents", "O", path_obj);
    }

    const bool ascii_fold = self->ignore_case;
    const Py_ssize_t n = orig_n;
    uint32_t stack_buf[516];
    std::vector<uint32_t> heap_buf;
    uint32_t* buf = stack_buf;
    if (n + 2 > 516) {
        heap_buf.resize(static_cast<size_t>(n + 2));
        buf = heap_buf.data();
    }
    const int kind = PyUnicode_KIND(path_obj);
    const void* data = PyUnicode_DATA(path_obj);
    if (kind == PyUnicode_1BYTE_KIND) {
        const auto* p = static_cast<const Py_UCS1*>(data);
        for (Py_ssize_t i = 0; i < n; ++i) buf[i] = p[i];
    } else if (kind == PyUnicode_2BYTE_KIND) {
        const auto* p = static_cast<const Py_UCS2*>(data);
        for (Py_ssize_t i = 0; i < n; ++i) buf[i] = p[i];
    } else {
        std::memcpy(buf, data, static_cast<size_t>(n) * sizeof(uint32_t));
    }

    // Precompute parent cut lengths ONCE for all globs (POSIX '/' semantics, no '\' rewrite).
    size_t anchor = 0;
    if (n >= 2 && ((buf[0] >= 'A' && buf[0] <= 'Z') || (buf[0] >= 'a' && buf[0] <= 'z')) &&
        buf[1] == ':') {
        anchor = (n >= 3 && buf[2] == '/') ? 3 : 2;
    } else if (n >= 1 && buf[0] == '/') {
        anchor = 1;
    }
    size_t cur = static_cast<size_t>(n);
    while (cur > anchor && buf[cur - 1] == '/') --cur;

    std::vector<size_t> parent_lens;
    bool has_dot_parent = false;
    while (cur > anchor) {
        size_t pos = cur;
        while (pos > anchor && buf[pos - 1] != '/') --pos;
        if (pos == anchor) {
            if (anchor > 0) {
                parent_lens.push_back(anchor);
            } else if (!(cur == 1 && buf[0] == '.')) {
                has_dot_parent = true;
            }
            break;
        }
        size_t plen = pos - 1;
        while (plen > anchor && buf[plen - 1] == '/') --plen;
        if (plen < anchor) plen = anchor;
        parent_lens.push_back(plen);
        cur = plen;
    }
    const size_t n_parents = parent_lens.size();

    PyObject* res = PyList_New(0);
    if (!res) return nullptr;
    const size_t un = static_cast<size_t>(n);
    uint32_t dot_buf[4] = {'.', '/', '*', 0};

    for (size_t idx = 0; idx < self->entries.size(); ++idx) {
        const auto& toks = self->entries[idx].primary;
        if (toks.empty()) continue;
        bool matched = match_glob_tokens(toks.data(), toks.size(), buf, un, ascii_fold);
        if (!matched) {
            for (size_t pi = 0; pi < n_parents && !matched; ++pi) {
                const size_t plen = parent_lens[pi];
                if (match_glob_tokens(toks.data(), toks.size(), buf, plen, ascii_fold)) {
                    matched = true;
                    break;
                }
                const uint32_t s0 = buf[plen];
                const uint32_t s1 = buf[plen + 1];
                buf[plen] = '/';
                if (match_glob_tokens(toks.data(), toks.size(), buf, plen + 1, ascii_fold)) {
                    buf[plen] = s0;
                    matched = true;
                    break;
                }
                buf[plen + 1] = '*';
                matched = match_glob_tokens(toks.data(), toks.size(), buf, plen + 2, ascii_fold);
                buf[plen] = s0;
                buf[plen + 1] = s1;
            }
            if (!matched && has_dot_parent) {
                matched = match_glob_tokens(toks.data(), toks.size(), dot_buf, 1, ascii_fold) ||
                          match_glob_tokens(toks.data(), toks.size(), dot_buf, 2, ascii_fold) ||
                          match_glob_tokens(toks.data(), toks.size(), dot_buf, 3, ascii_fold);
            }
        }
        if (matched) {
            PyObject* v = PyLong_FromSize_t(idx);
            if (!v || PyList_Append(res, v) < 0) {
                Py_XDECREF(v);
                Py_DECREF(res);
                return nullptr;
            }
            Py_DECREF(v);
        }
    }
    return res;
}

static PyMethodDef CompiledGlobSet_methods[] = {
    {"match_any", reinterpret_cast<PyCFunction>(CompiledGlobSet_match_any),
     METH_FASTCALL | METH_KEYWORDS,
     "Return True if path matches any glob (with /** base parity) in one C++ call."},
    {"match_all_parents", reinterpret_cast<PyCFunction>(CompiledGlobSet_match_all_parents),
     METH_FASTCALL | METH_KEYWORDS,
     "Return list of matching glob indices including parent directory matches."},
    {nullptr, nullptr, 0, nullptr},
};

static PyTypeObject CompiledGlobSetType = {
    PyVarObject_HEAD_INIT(nullptr, 0)
    "security_accel._native.CompiledGlobSet",
    sizeof(CompiledGlobSetObject),
    0,
    reinterpret_cast<destructor>(CompiledGlobSet_dealloc),
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    Py_TPFLAGS_DEFAULT,
    "Batch linear-time C++17 multi-glob matcher.",
    0, 0, 0, 0, 0, 0,
    CompiledGlobSet_methods,
    0, 0, 0, 0, 0, 0, 0,
    reinterpret_cast<initproc>(CompiledGlobSet_init),
    0,
    PyType_GenericNew,
};

// ============================================================================
// 5. High-Speed Aho-Corasick Flat-Table DFA (Multi-Pattern Prefilter)
// ============================================================================

struct AhoCorasickObject {
    PyObject_HEAD
    bool ignore_case;
    bool use_flat_dfa;
    size_t num_states;
    size_t num_rules;
    std::vector<int32_t> dfa;  // num_states * 256 (when use_flat_dfa)
    // Fallback sparse representation when num_states > 4096
    std::vector<std::vector<std::pair<uint8_t, int32_t>>> sparse_next;
    std::vector<int32_t> fail;
    // Output offsets into flat_outputs (rule compact indices 0..num_rules-1)
    std::vector<uint32_t> out_start;
    std::vector<uint32_t> out_len;
    std::vector<uint32_t> flat_outputs;
    std::vector<Py_ssize_t> rule_ids;  // compact index -> caller's rule_id
};

static void AhoCorasick_dealloc(AhoCorasickObject* self) {
    self->dfa.~vector();
    self->sparse_next.~vector();
    self->fail.~vector();
    self->out_start.~vector();
    self->out_len.~vector();
    self->flat_outputs.~vector();
    self->rule_ids.~vector();
    Py_TYPE(self)->tp_free(reinterpret_cast<PyObject*>(self));
}

static int AhoCorasick_init(AhoCorasickObject* self, PyObject* args, PyObject* kwds) {
    static const char* kwlist[] = {"patterns", "ignore_case", nullptr};
    PyObject* patterns_obj = nullptr;
    int ignore_case = 0;
    if (!PyArg_ParseTupleAndKeywords(args, kwds, "O|p", const_cast<char**>(kwlist),
                                     &patterns_obj, &ignore_case)) {
        return -1;
    }

    new (&self->dfa) std::vector<int32_t>();
    new (&self->sparse_next) std::vector<std::vector<std::pair<uint8_t, int32_t>>>();
    new (&self->fail) std::vector<int32_t>();
    new (&self->out_start) std::vector<uint32_t>();
    new (&self->out_len) std::vector<uint32_t>();
    new (&self->flat_outputs) std::vector<uint32_t>();
    new (&self->rule_ids) std::vector<Py_ssize_t>();
    self->ignore_case = (ignore_case != 0);
    self->use_flat_dfa = false;
    self->num_states = 1;
    self->num_rules = 0;

    PyObject* seq = PySequence_Fast(patterns_obj, "patterns must be a sequence of (str, int)");
    if (!seq) return -1;
    const Py_ssize_t n = PySequence_Fast_GET_SIZE(seq);

    // Build trie first.
    struct TrieNode {
        std::vector<std::pair<uint8_t, int32_t>> edges;
        int32_t fail = 0;
        std::vector<uint32_t> outputs;
    };
    std::vector<TrieNode> nodes(1);
    std::unordered_map<Py_ssize_t, uint32_t> id_to_compact;

    PyObject** items = PySequence_Fast_ITEMS(seq);
    for (Py_ssize_t i = 0; i < n; ++i) {
        PyObject* tup = PySequence_Fast(items[i], "each pattern entry must be (str, int)");
        if (!tup) {
            Py_DECREF(seq);
            return -1;
        }
        if (PySequence_Fast_GET_SIZE(tup) != 2) {
            Py_DECREF(tup);
            Py_DECREF(seq);
            PyErr_SetString(PyExc_ValueError, "each entry must be (str, int)");
            return -1;
        }
        PyObject* pat_obj = PySequence_Fast_GET_ITEM(tup, 0);
        PyObject* rid_obj = PySequence_Fast_GET_ITEM(tup, 1);
        if (!PyUnicode_Check(pat_obj) || PyUnicode_READY(pat_obj) < 0) {
            Py_DECREF(tup);
            Py_DECREF(seq);
            if (!PyErr_Occurred()) PyErr_SetString(PyExc_TypeError, "pattern must be str");
            return -1;
        }
        PyObject* pat_use = pat_obj;
        bool own_pat = false;
        bool fold_ascii_pat = false;
        if (self->ignore_case) {
            if (is_pure_ascii_unicode(pat_obj)) {
                fold_ascii_pat = true;
            } else {
                pat_use = PyObject_CallMethod(pat_obj, "lower", nullptr);
                if (!pat_use) {
                    Py_DECREF(tup);
                    Py_DECREF(seq);
                    return -1;
                }
                own_pat = true;
            }
        }
        Py_ssize_t pat_len = 0;
        const char* pat_bytes = PyUnicode_AsUTF8AndSize(pat_use, &pat_len);
        const Py_ssize_t rid = PyLong_AsSsize_t(rid_obj);
        if (!pat_bytes || PyErr_Occurred()) {
            if (own_pat) Py_DECREF(pat_use);
            Py_DECREF(tup);
            Py_DECREF(seq);
            return -1;
        }
        if (pat_len == 0) {
            if (own_pat) Py_DECREF(pat_use);
            Py_DECREF(tup);
            continue;
        }

        uint32_t compact_id = 0;
        auto it_id = id_to_compact.find(rid);
        if (it_id == id_to_compact.end()) {
            compact_id = static_cast<uint32_t>(self->rule_ids.size());
            id_to_compact.emplace(rid, compact_id);
            self->rule_ids.push_back(rid);
        } else {
            compact_id = it_id->second;
        }

        int32_t cur = 0;
        for (Py_ssize_t k = 0; k < pat_len; ++k) {
            uint8_t b = static_cast<uint8_t>(pat_bytes[k]);
            if (fold_ascii_pat) b = kLowerLut[b];
            int32_t nxt = -1;
            for (const auto& kv : nodes[static_cast<size_t>(cur)].edges) {
                if (kv.first == b) {
                    nxt = kv.second;
                    break;
                }
            }
            if (nxt < 0) {
                nxt = static_cast<int32_t>(nodes.size());
                nodes[static_cast<size_t>(cur)].edges.push_back({b, nxt});
                nodes.emplace_back();
            }
            cur = nxt;
        }
        nodes[static_cast<size_t>(cur)].outputs.push_back(compact_id);
        if (own_pat) Py_DECREF(pat_use);
        Py_DECREF(tup);
    }
    Py_DECREF(seq);

    self->num_states = nodes.size();
    self->num_rules = self->rule_ids.size();

    // Helper to look up edge in trie node
    auto find_edge = [&](int32_t st, uint8_t b) noexcept -> int32_t {
        for (const auto& kv : nodes[static_cast<size_t>(st)].edges) {
            if (kv.first == b) return kv.second;
        }
        return -1;
    };

    // BFS to compute failure links & merge outputs
    std::queue<int32_t> q;
    for (const auto& kv : nodes[0].edges) {
        nodes[static_cast<size_t>(kv.second)].fail = 0;
        q.push(kv.second);
    }
    while (!q.empty()) {
        const int32_t u = q.front();
        q.pop();
        for (const auto& kv : nodes[static_cast<size_t>(u)].edges) {
            const uint8_t b = kv.first;
            const int32_t v = kv.second;
            int32_t f = nodes[static_cast<size_t>(u)].fail;
            while (f != 0 && find_edge(f, b) < 0) {
                f = nodes[static_cast<size_t>(f)].fail;
            }
            int32_t nf = find_edge(f, b);
            nodes[static_cast<size_t>(v)].fail = (nf >= 0) ? nf : 0;
            // Inherit outputs from failure link
            const auto& fout = nodes[static_cast<size_t>(nodes[static_cast<size_t>(v)].fail)].outputs;
            if (!fout.empty()) {
                auto& vout = nodes[static_cast<size_t>(v)].outputs;
                vout.insert(vout.end(), fout.begin(), fout.end());
            }
            q.push(v);
        }
    }

    // Deduplicate outputs per state and flatten into contiguous arrays.
    self->out_start.resize(self->num_states, 0);
    self->out_len.resize(self->num_states, 0);
    for (size_t s = 0; s < self->num_states; ++s) {
        auto& vout = nodes[s].outputs;
        if (!vout.empty()) {
            std::sort(vout.begin(), vout.end());
            vout.erase(std::unique(vout.begin(), vout.end()), vout.end());
            self->out_start[s] = static_cast<uint32_t>(self->flat_outputs.size());
            self->out_len[s] = static_cast<uint32_t>(vout.size());
            self->flat_outputs.insert(self->flat_outputs.end(), vout.begin(), vout.end());
        }
    }

    // Build full flat 256-transition DFA when num_states <= 4096 (<= 4 MB max).
    if (self->num_states <= 4096) {
        self->use_flat_dfa = true;
        self->dfa.assign(self->num_states * 256, 0);
        // Root transitions
        for (const auto& kv : nodes[0].edges) {
            self->dfa[kv.first] = kv.second;
        }
        // BFS order guarantees fail[u] already has completed DFA row!
        std::queue<int32_t> bq;
        for (const auto& kv : nodes[0].edges) {
            bq.push(kv.second);
        }
        while (!bq.empty()) {
            const int32_t u = bq.front();
            bq.pop();
            const int32_t f = nodes[static_cast<size_t>(u)].fail;
            int32_t* u_row = self->dfa.data() + static_cast<size_t>(u) * 256;
            const int32_t* f_row = self->dfa.data() + static_cast<size_t>(f) * 256;
            std::memcpy(u_row, f_row, 256 * sizeof(int32_t));
            for (const auto& kv : nodes[static_cast<size_t>(u)].edges) {
                u_row[kv.first] = kv.second;
                bq.push(kv.second);
            }
        }
    } else {
        self->use_flat_dfa = false;
        self->sparse_next.resize(self->num_states);
        self->fail.resize(self->num_states);
        for (size_t s = 0; s < self->num_states; ++s) {
            self->fail[s] = nodes[s].fail;
            auto& edges = nodes[s].edges;
            std::sort(edges.begin(), edges.end(),
                      [](const auto& a, const auto& b) noexcept { return a.first < b.first; });
            self->sparse_next[s] = std::move(edges);
        }
    }
    return 0;
}

inline int32_t sparse_step(const AhoCorasickObject* self, int32_t state, uint8_t b) noexcept {
    while (true) {
        const auto& edges = self->sparse_next[static_cast<size_t>(state)];
        auto it = std::lower_bound(
            edges.begin(), edges.end(), b,
            [](const std::pair<uint8_t, int32_t>& e, uint8_t val) noexcept {
                return e.first < val;
            });
        if (it != edges.end() && it->first == b) {
            return it->second;
        }
        if (state == 0) return 0;
        state = self->fail[static_cast<size_t>(state)];
    }
}

static PyObject* AhoCorasick_match_ids(AhoCorasickObject* self, PyObject* const* args,
                                       Py_ssize_t nargs, PyObject* kwnames) {
    static const char* const kParams[] = {"text"};
    PyObject* slots[1];
    if (!parse_fastcall_kw(args, nargs, kwnames, "match_ids", kParams, 1, 1, slots)) {
        return nullptr;
    }
    PyObject* text_obj = slots[0];
    if (!PyUnicode_Check(text_obj)) {
        PyErr_SetString(PyExc_TypeError, "text must be str");
        return nullptr;
    }
    if (self->num_rules == 0) {
        return PyList_New(0);
    }
    if (PyUnicode_READY(text_obj) < 0) return nullptr;

    // Fast path: pure-ASCII input uses zero-copy ASCII folding; non-ASCII input with
    // ignore_case uses Python `.lower()` so Unicode semantics match `_fallback.py`.
    PyObject* text_use = text_obj;
    bool own_text = false;
    bool fold_ascii_bytes = false;
    if (self->ignore_case) {
        if (is_pure_ascii_unicode(text_obj)) {
            fold_ascii_bytes = true;
        } else {
            text_use = PyObject_CallMethod(text_obj, "lower", nullptr);
            if (!text_use) return nullptr;
            own_text = true;
        }
    }

    Py_ssize_t len = 0;
    const char* raw = PyUnicode_AsUTF8AndSize(text_use, &len);
    if (!raw) {
        if (own_text) Py_DECREF(text_use);
        return nullptr;
    }
    if (len == 0) {
        if (own_text) Py_DECREF(text_use);
        return PyList_New(0);
    }

    // Stack-allocated bitset for <= 512 rules -> zero heap alloc & 100% thread-safe!
    const size_t nwords = (self->num_rules + 63) / 64;
    uint64_t stack_bits[8] = {0};
    std::vector<uint64_t> heap_bits;
    uint64_t* bits = stack_bits;
    if (nwords > 8) {
        heap_bits.assign(nwords, 0);
        bits = heap_bits.data();
    }

    size_t matched_count = 0;
    const auto* bytes = reinterpret_cast<const uint8_t*>(raw);
    const uint32_t* out_start = self->out_start.data();
    const uint32_t* out_len = self->out_len.data();
    const uint32_t* flat_out = self->flat_outputs.data();

    int32_t state = 0;
    if (self->use_flat_dfa) {
        const int32_t* dfa = self->dfa.data();
        if (fold_ascii_bytes) {
            for (Py_ssize_t i = 0; i < len; ++i) {
                state = dfa[static_cast<size_t>(state) * 256 + kLowerLut[bytes[i]]];
                const uint32_t cnt = out_len[static_cast<size_t>(state)];
                if (cnt) {
                    const uint32_t off = out_start[static_cast<size_t>(state)];
                    for (uint32_t k = 0; k < cnt; ++k) {
                        const uint32_t rid = flat_out[off + k];
                        const uint64_t mask = uint64_t{1} << (rid & 63);
                        if (!(bits[rid >> 6] & mask)) {
                            bits[rid >> 6] |= mask;
                            ++matched_count;
                        }
                    }
                    if (matched_count == self->num_rules) break;
                }
            }
        } else {
            for (Py_ssize_t i = 0; i < len; ++i) {
                state = dfa[static_cast<size_t>(state) * 256 + bytes[i]];
                const uint32_t cnt = out_len[static_cast<size_t>(state)];
                if (cnt) {
                    const uint32_t off = out_start[static_cast<size_t>(state)];
                    for (uint32_t k = 0; k < cnt; ++k) {
                        const uint32_t rid = flat_out[off + k];
                        const uint64_t mask = uint64_t{1} << (rid & 63);
                        if (!(bits[rid >> 6] & mask)) {
                            bits[rid >> 6] |= mask;
                            ++matched_count;
                        }
                    }
                    if (matched_count == self->num_rules) break;
                }
            }
        }
    } else {
        for (Py_ssize_t i = 0; i < len; ++i) {
            const uint8_t b = fold_ascii_bytes ? kLowerLut[bytes[i]] : bytes[i];
            state = sparse_step(self, state, b);
            const uint32_t cnt = out_len[static_cast<size_t>(state)];
            if (cnt) {
                const uint32_t off = out_start[static_cast<size_t>(state)];
                for (uint32_t k = 0; k < cnt; ++k) {
                    const uint32_t rid = flat_out[off + k];
                    const uint64_t mask = uint64_t{1} << (rid & 63);
                    if (!(bits[rid >> 6] & mask)) {
                        bits[rid >> 6] |= mask;
                        ++matched_count;
                    }
                }
                if (matched_count == self->num_rules) break;
            }
        }
    }
    if (own_text) Py_DECREF(text_use);

    PyObject* res = PyList_New(static_cast<Py_ssize_t>(matched_count));
    if (!res) return nullptr;
    Py_ssize_t pos = 0;
    for (size_t w = 0; w < nwords; ++w) {
        uint64_t word = bits[w];
        while (word) {
            const unsigned tz = ctz64(word);
            const size_t idx = (w << 6) + tz;
            PyObject* v = PyLong_FromSsize_t(self->rule_ids[idx]);
            if (!v) {
                Py_DECREF(res);
                return nullptr;
            }
            PyList_SET_ITEM(res, pos++, v);
            word &= (word - 1);
        }
    }
    return res;
}

static PyObject* AhoCorasick_has_any(AhoCorasickObject* self, PyObject* const* args,
                                     Py_ssize_t nargs, PyObject* kwnames) {
    static const char* const kParams[] = {"text"};
    PyObject* slots[1];
    if (!parse_fastcall_kw(args, nargs, kwnames, "has_any", kParams, 1, 1, slots)) {
        return nullptr;
    }
    PyObject* text_obj = slots[0];
    if (!PyUnicode_Check(text_obj)) {
        PyErr_SetString(PyExc_TypeError, "text must be str");
        return nullptr;
    }
    if (self->num_rules == 0) Py_RETURN_FALSE;
    if (PyUnicode_READY(text_obj) < 0) return nullptr;

    PyObject* text_use = text_obj;
    bool own_text = false;
    bool fold_ascii_bytes = false;
    if (self->ignore_case) {
        if (is_pure_ascii_unicode(text_obj)) {
            fold_ascii_bytes = true;
        } else {
            text_use = PyObject_CallMethod(text_obj, "lower", nullptr);
            if (!text_use) return nullptr;
            own_text = true;
        }
    }

    Py_ssize_t len = 0;
    const char* raw = PyUnicode_AsUTF8AndSize(text_use, &len);
    if (!raw) {
        if (own_text) Py_DECREF(text_use);
        return nullptr;
    }
    const auto* bytes = reinterpret_cast<const uint8_t*>(raw);
    const uint32_t* out_len = self->out_len.data();
    int32_t state = 0;
    bool found = false;
    if (self->use_flat_dfa) {
        const int32_t* dfa = self->dfa.data();
        if (fold_ascii_bytes) {
            for (Py_ssize_t i = 0; i < len; ++i) {
                state = dfa[static_cast<size_t>(state) * 256 + kLowerLut[bytes[i]]];
                if (out_len[static_cast<size_t>(state)]) {
                    found = true;
                    break;
                }
            }
        } else {
            for (Py_ssize_t i = 0; i < len; ++i) {
                state = dfa[static_cast<size_t>(state) * 256 + bytes[i]];
                if (out_len[static_cast<size_t>(state)]) {
                    found = true;
                    break;
                }
            }
        }
    } else {
        for (Py_ssize_t i = 0; i < len; ++i) {
            const uint8_t b = fold_ascii_bytes ? kLowerLut[bytes[i]] : bytes[i];
            state = sparse_step(self, state, b);
            if (out_len[static_cast<size_t>(state)]) {
                found = true;
                break;
            }
        }
    }
    if (own_text) Py_DECREF(text_use);
    if (found) Py_RETURN_TRUE;
    Py_RETURN_FALSE;
}

static PyMethodDef AhoCorasick_methods[] = {
    {"match_ids", reinterpret_cast<PyCFunction>(AhoCorasick_match_ids),
     METH_FASTCALL | METH_KEYWORDS,
     "Return list of matched rule IDs in one pass."},
    {"has_any", reinterpret_cast<PyCFunction>(AhoCorasick_has_any),
     METH_FASTCALL | METH_KEYWORDS,
     "Return True if any literal pattern matches."},
    {nullptr, nullptr, 0, nullptr},
};

static PyTypeObject AhoCorasickType = {
    PyVarObject_HEAD_INIT(nullptr, 0)
    "security_accel._native.AhoCorasickMatcher",
    sizeof(AhoCorasickObject),
    0,
    reinterpret_cast<destructor>(AhoCorasick_dealloc),
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    Py_TPFLAGS_DEFAULT,
    "Flat-table C++17 Aho-Corasick multi-pattern DFA.",
    0, 0, 0, 0, 0, 0,
    AhoCorasick_methods,
    0, 0, 0, 0, 0, 0, 0,
    reinterpret_cast<initproc>(AhoCorasick_init),
    0,
    PyType_GenericNew,
};

// ============================================================================
// 6. IPv4 / IPv6 Merged Interval CIDR Table (policy_engine/matchers/network.py)
// ============================================================================

#if defined(__SIZEOF_INT128__)
using u128 = unsigned __int128;
inline u128 u128_max() noexcept { return std::numeric_limits<u128>::max(); }
#else
struct u128 {
    uint64_t hi = 0;
    uint64_t lo = 0;
    constexpr u128() noexcept = default;
    constexpr u128(uint64_t v) noexcept : hi(0), lo(v) {}
    constexpr u128(uint64_t h, uint64_t l) noexcept : hi(h), lo(l) {}
    constexpr bool operator==(const u128& o) const noexcept { return hi == o.hi && lo == o.lo; }
    constexpr bool operator<(const u128& o) const noexcept {
        return hi != o.hi ? hi < o.hi : lo < o.lo;
    }
    constexpr bool operator<=(const u128& o) const noexcept { return !(o < *this); }
    constexpr bool operator>(const u128& o) const noexcept { return o < *this; }
    constexpr u128 operator~() const noexcept { return u128(~hi, ~lo); }
    constexpr u128 operator&(const u128& o) const noexcept { return u128(hi & o.hi, lo & o.lo); }
    constexpr u128 operator|(const u128& o) const noexcept { return u128(hi | o.hi, lo | o.lo); }
    constexpr u128 operator<<(int shift) const noexcept {
        if (shift == 0) return *this;
        if (shift >= 128) return u128(0, 0);
        if (shift >= 64) return u128(lo << (shift - 64), 0);
        return u128((hi << shift) | (lo >> (64 - shift)), lo << shift);
    }
    constexpr u128 operator+(uint64_t rhs) const noexcept {
        const uint64_t nlo = lo + rhs;
        return u128(hi + (nlo < lo ? 1u : 0u), nlo);
    }
};
inline u128 u128_max() noexcept { return u128(~uint64_t{0}, ~uint64_t{0}); }
#endif

template <typename UInt>
inline UInt uint_max_val() noexcept {
    if constexpr (std::is_same_v<UInt, u128>) {
        return u128_max();
    } else {
        return std::numeric_limits<UInt>::max();
    }
}

inline bool parse_ipv4(const char* s, size_t len, uint32_t& out) noexcept {
    if (len < 7 || len > 15) return false;
    uint32_t val = 0;
    int octets = 0;
    size_t i = 0;
    while (i < len) {
        if (octets >= 4) return false;
        if (s[i] < '0' || s[i] > '9') return false;
        // Reject leading zeros like "01" (Python ipaddress strict parity).
        if (s[i] == '0' && i + 1 < len && s[i + 1] != '.') return false;
        uint32_t part = 0;
        int digits = 0;
        while (i < len && s[i] >= '0' && s[i] <= '9') {
            part = part * 10 + static_cast<uint32_t>(s[i] - '0');
            if (++digits > 3 || part > 255) return false;
            ++i;
        }
        val = (val << 8) | part;
        ++octets;
        if (i < len) {
            if (s[i] != '.' || octets == 4) return false;
            ++i;
            if (i == len) return false;
        }
    }
    if (octets != 4) return false;
    out = val;
    return true;
}

inline int hex_val(char c) noexcept {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

inline bool parse_ipv6(const char* s, size_t len, u128& out) noexcept {
    // Strip optional zone id (%...) not allowed in strict ip_address without zone
    if (len < 2 || len > 45) return false;
    uint16_t head[8] = {0};
    uint16_t tail[8] = {0};
    int head_n = 0;
    int tail_n = 0;
    bool seen_dc = false;
    size_t i = 0;

    if (s[0] == ':') {
        if (len < 2 || s[1] != ':') return false;
        seen_dc = true;
        i = 2;
        if (i == len) {
            out = 0;
            return true;
        }
    }

    while (i < len) {
        // Check embedded IPv4 tail
        size_t start = i;
        bool has_dot = false;
        while (i < len && s[i] != ':') {
            if (s[i] == '.') has_dot = true;
            ++i;
        }
        if (has_dot) {
            if (i != len) return false;
            uint32_t v4 = 0;
            if (!parse_ipv4(s + start, len - start, v4)) return false;
            uint16_t hi = static_cast<uint16_t>(v4 >> 16);
            uint16_t lo = static_cast<uint16_t>(v4 & 0xFFFFu);
            if (!seen_dc) {
                if (head_n + 2 > 8) return false;
                head[head_n++] = hi;
                head[head_n++] = lo;
            } else {
                if (tail_n + 2 > 8) return false;
                tail[tail_n++] = hi;
                tail[tail_n++] = lo;
            }
            break;
        }
        const size_t glen = i - start;
        if (glen == 0 || glen > 4) return false;
        uint16_t grp = 0;
        for (size_t k = start; k < i; ++k) {
            int hv = hex_val(s[k]);
            if (hv < 0) return false;
            grp = static_cast<uint16_t>((grp << 4) | static_cast<uint16_t>(hv));
        }
        if (!seen_dc) {
            if (head_n >= 8) return false;
            head[head_n++] = grp;
        } else {
            if (tail_n >= 8) return false;
            tail[tail_n++] = grp;
        }
        if (i == len) break;
        // s[i] == ':'
        ++i;
        if (i == len) return false;
        if (s[i] == ':') {
            if (seen_dc) return false;
            seen_dc = true;
            ++i;
            if (i == len) break;
        }
    }

    if (!seen_dc) {
        if (head_n != 8) return false;
    } else {
        if (head_n + tail_n >= 8) return false;
    }

    uint16_t words[8] = {0};
    for (int k = 0; k < head_n; ++k) words[k] = head[k];
    for (int k = 0; k < tail_n; ++k) words[8 - tail_n + k] = tail[k];

    u128 v = 0;
    for (int k = 0; k < 8; ++k) {
        v = (v << 16) | static_cast<u128>(words[k]);
    }
    out = v;
    return true;
}

template <typename UInt>
void merge_intervals(std::vector<std::pair<UInt, UInt>>& ranges) {
    if (ranges.size() <= 1) return;
    std::sort(ranges.begin(), ranges.end());
    size_t w = 0;
    for (size_t i = 1; i < ranges.size(); ++i) {
        if (ranges[i].first <= ranges[w].second ||
            (ranges[w].second < uint_max_val<UInt>() &&
             ranges[i].first == ranges[w].second + 1)) {
            if (ranges[i].second > ranges[w].second) {
                ranges[w].second = ranges[i].second;
            }
        } else {
            ranges[++w] = ranges[i];
        }
    }
    ranges.resize(w + 1);
}

struct CompiledCidrTableObject {
    PyObject_HEAD
    std::vector<std::pair<uint32_t, uint32_t>> v4;
    std::vector<std::pair<u128, u128>> v6;
};

static void CompiledCidrTable_dealloc(CompiledCidrTableObject* self) {
    self->v4.~vector();
    self->v6.~vector();
    Py_TYPE(self)->tp_free(reinterpret_cast<PyObject*>(self));
}

static bool py_long_to_u128(PyObject* long_obj, u128& out) {
    PyObject* bytes_obj = PyObject_CallMethod(long_obj, "to_bytes", "is", 16, "big");
    if (!bytes_obj) return false;
    if (!PyBytes_Check(bytes_obj) || PyBytes_GET_SIZE(bytes_obj) != 16) {
        Py_DECREF(bytes_obj);
        PyErr_SetString(PyExc_ValueError, "expected 16-byte integer");
        return false;
    }
    const auto* raw = reinterpret_cast<const uint8_t*>(PyBytes_AS_STRING(bytes_obj));
    u128 v = 0;
    for (int i = 0; i < 16; ++i) {
        v = (v << 8) | static_cast<u128>(raw[i]);
    }
    Py_DECREF(bytes_obj);
    out = v;
    return true;
}

// Fallback parser delegating dotted netmasks/hostmasks and other valid ipaddress
// network forms to Python's ipaddress.ip_network(s, strict=False).
// Returns: 1 = parsed & appended, 0 = ValueError (skipped), -1 = Python error.
static int parse_cidr_via_ipaddress(
    PyObject*& ip_network_fn,
    PyObject* s_obj,
    std::vector<std::pair<uint32_t, uint32_t>>& v4,
    std::vector<std::pair<u128, u128>>& v6
) {
    if (!ip_network_fn) {
        PyObject* mod = PyImport_ImportModule("ipaddress");
        if (!mod) return -1;
        ip_network_fn = PyObject_GetAttrString(mod, "ip_network");
        Py_DECREF(mod);
        if (!ip_network_fn) return -1;
    }
    PyObject* call_args = PyTuple_Pack(1, s_obj);
    if (!call_args) return -1;
    PyObject* call_kwargs = PyDict_New();
    if (!call_kwargs) {
        Py_DECREF(call_args);
        return -1;
    }
    if (PyDict_SetItemString(call_kwargs, "strict", Py_False) < 0) {
        Py_DECREF(call_kwargs);
        Py_DECREF(call_args);
        return -1;
    }
    PyObject* net = PyObject_Call(ip_network_fn, call_args, call_kwargs);
    Py_DECREF(call_kwargs);
    Py_DECREF(call_args);
    if (!net) {
        if (PyErr_ExceptionMatches(PyExc_ValueError)) {
            PyErr_Clear();
            return 0;
        }
        return -1;
    }

    PyObject* ver_obj = PyObject_GetAttrString(net, "version");
    PyObject* net_addr = PyObject_GetAttrString(net, "network_address");
    PyObject* bcast_addr = PyObject_GetAttrString(net, "broadcast_address");
    Py_DECREF(net);
    if (!ver_obj || !net_addr || !bcast_addr) {
        Py_XDECREF(ver_obj);
        Py_XDECREF(net_addr);
        Py_XDECREF(bcast_addr);
        return -1;
    }
    const long version = PyLong_AsLong(ver_obj);
    Py_DECREF(ver_obj);
    PyObject* lo_int = PyNumber_Long(net_addr);
    PyObject* hi_int = PyNumber_Long(bcast_addr);
    Py_DECREF(net_addr);
    Py_DECREF(bcast_addr);
    if (PyErr_Occurred() || !lo_int || !hi_int) {
        Py_XDECREF(lo_int);
        Py_XDECREF(hi_int);
        return -1;
    }

    int rc = 1;
    if (version == 4) {
        const unsigned long lo = PyLong_AsUnsignedLong(lo_int);
        const unsigned long hi = PyLong_AsUnsignedLong(hi_int);
        if (PyErr_Occurred()) {
            rc = -1;
        } else {
            v4.push_back({static_cast<uint32_t>(lo), static_cast<uint32_t>(hi)});
        }
    } else if (version == 6) {
        u128 lo = 0, hi = 0;
        if (!py_long_to_u128(lo_int, lo) || !py_long_to_u128(hi_int, hi)) {
            rc = -1;
        } else {
            v6.push_back({lo, hi});
        }
    } else {
        rc = 0;
    }
    Py_DECREF(lo_int);
    Py_DECREF(hi_int);
    return rc;
}

static int CompiledCidrTable_init(CompiledCidrTableObject* self, PyObject* args, PyObject* kwds) {
    static const char* kwlist[] = {"cidrs", nullptr};
    PyObject* cidrs_obj = nullptr;
    if (!PyArg_ParseTupleAndKeywords(args, kwds, "O", const_cast<char**>(kwlist), &cidrs_obj)) {
        return -1;
    }
    new (&self->v4) std::vector<std::pair<uint32_t, uint32_t>>();
    new (&self->v6) std::vector<std::pair<u128, u128>>();

    PyObject* seq = PySequence_Fast(cidrs_obj, "cidrs must be a sequence");
    if (!seq) return -1;
    const Py_ssize_t n = PySequence_Fast_GET_SIZE(seq);
    PyObject** items = PySequence_Fast_ITEMS(seq);
    PyObject* ip_network_fn = nullptr;

    for (Py_ssize_t i = 0; i < n; ++i) {
        PyObject* s_obj = items[i];
        bool own = false;
        if (!PyUnicode_Check(s_obj)) {
            s_obj = PyObject_Str(s_obj);
            if (!s_obj) {
                Py_XDECREF(ip_network_fn);
                Py_DECREF(seq);
                return -1;
            }
            own = true;
        }
        Py_ssize_t slen = 0;
        const char* s = PyUnicode_AsUTF8AndSize(s_obj, &slen);
        if (!s) {
            if (own) Py_DECREF(s_obj);
            Py_XDECREF(ip_network_fn);
            Py_DECREF(seq);
            return -1;
        }
        const char* slash = static_cast<const char*>(std::memchr(s, '/', static_cast<size_t>(slen)));
        const size_t addr_len = slash ? static_cast<size_t>(slash - s) : static_cast<size_t>(slen);
        int prefix = -1;
        bool bad_prefix = false;
        if (slash) {
            const char* ps = slash + 1;
            const size_t plen = static_cast<size_t>(slen) - addr_len - 1;
            if (plen == 0 || plen > 3) {
                bad_prefix = true;
            } else {
                prefix = 0;
                for (size_t k = 0; k < plen; ++k) {
                    if (ps[k] < '0' || ps[k] > '9') {
                        bad_prefix = true;
                        break;
                    }
                    prefix = prefix * 10 + (ps[k] - '0');
                }
            }
        }
        bool parsed = false;
        if (!bad_prefix) {
            uint32_t a4 = 0;
            u128 a6 = 0;
            if (parse_ipv4(s, addr_len, a4)) {
                if (prefix < 0) prefix = 32;
                if (prefix <= 32) {
                    const uint32_t mask = (prefix == 0) ? 0u : (~uint32_t{0} << (32 - prefix));
                    const uint32_t lo = a4 & mask;
                    const uint32_t hi = lo | ~mask;
                    self->v4.push_back({lo, hi});
                    parsed = true;
                }
            } else if (parse_ipv6(s, addr_len, a6)) {
                if (prefix < 0) prefix = 128;
                if (prefix <= 128) {
                    const u128 mask = (prefix == 0) ? u128{0} : (~u128{0} << (128 - prefix));
                    const u128 lo = a6 & mask;
                    const u128 hi = lo | ~mask;
                    self->v6.push_back({lo, hi});
                    parsed = true;
                }
            }
        }
        if (!parsed) {
            const int fb_rc = parse_cidr_via_ipaddress(ip_network_fn, s_obj, self->v4, self->v6);
            if (fb_rc < 0) {
                if (own) Py_DECREF(s_obj);
                Py_XDECREF(ip_network_fn);
                Py_DECREF(seq);
                return -1;
            }
        }
        if (own) Py_DECREF(s_obj);
    }
    Py_XDECREF(ip_network_fn);
    Py_DECREF(seq);

    merge_intervals(self->v4);
    merge_intervals(self->v6);
    return 0;
}

static PyObject* CompiledCidrTable_contains(CompiledCidrTableObject* self, PyObject* const* args,
                                            Py_ssize_t nargs, PyObject* kwnames) {
    static const char* const kParams[] = {"ip"};
    PyObject* slots[1];
    if (!parse_fastcall_kw(args, nargs, kwnames, "contains", kParams, 1, 1, slots)) {
        return nullptr;
    }
    PyObject* ip_obj = slots[0];
    if (!PyUnicode_Check(ip_obj)) {
        Py_RETURN_FALSE;
    }
    if (self->v4.empty() && self->v6.empty()) {
        Py_RETURN_FALSE;
    }
    Py_ssize_t len = 0;
    const char* s = PyUnicode_AsUTF8AndSize(ip_obj, &len);
    if (!s) return nullptr;
    if (len == 0) Py_RETURN_FALSE;

    uint32_t a4 = 0;
    if (parse_ipv4(s, static_cast<size_t>(len), a4)) {
        if (self->v4.empty()) Py_RETURN_FALSE;
        auto it = std::upper_bound(
            self->v4.begin(), self->v4.end(), a4,
            [](uint32_t val, const std::pair<uint32_t, uint32_t>& r) noexcept {
                return val < r.first;
            });
        if (it != self->v4.begin()) {
            --it;
            if (a4 <= it->second) Py_RETURN_TRUE;
        }
        Py_RETURN_FALSE;
    }
    u128 a6 = 0;
    bool has_v6 = parse_ipv6(s, static_cast<size_t>(len), a6);
    if (!has_v6 && !self->v6.empty() && std::memchr(s, '%', static_cast<size_t>(len)) != nullptr) {
        PyObject* mod = PyImport_ImportModule("ipaddress");
        if (!mod) return nullptr;
        PyObject* addr = PyObject_CallMethod(mod, "ip_address", "O", ip_obj);
        Py_DECREF(mod);
        if (!addr) {
            if (PyErr_ExceptionMatches(PyExc_ValueError)) {
                PyErr_Clear();
                Py_RETURN_FALSE;
            }
            return nullptr;
        }
        PyObject* ver_obj = PyObject_GetAttrString(addr, "version");
        PyObject* addr_int = PyNumber_Long(addr);
        Py_DECREF(addr);
        if (!ver_obj || !addr_int) {
            Py_XDECREF(ver_obj);
            Py_XDECREF(addr_int);
            return nullptr;
        }
        const long version = PyLong_AsLong(ver_obj);
        Py_DECREF(ver_obj);
        if (PyErr_Occurred()) {
            Py_DECREF(addr_int);
            return nullptr;
        }
        if (version == 6) {
            if (!py_long_to_u128(addr_int, a6)) {
                Py_DECREF(addr_int);
                return nullptr;
            }
            has_v6 = true;
        }
        Py_DECREF(addr_int);
    }
    if (has_v6) {
        if (self->v6.empty()) Py_RETURN_FALSE;
        auto it = std::upper_bound(
            self->v6.begin(), self->v6.end(), a6,
            [](u128 val, const std::pair<u128, u128>& r) noexcept { return val < r.first; });
        if (it != self->v6.begin()) {
            --it;
            if (a6 <= it->second) Py_RETURN_TRUE;
        }
    }
    Py_RETURN_FALSE;
}

static PyMethodDef CompiledCidrTable_methods[] = {
    {"contains", reinterpret_cast<PyCFunction>(CompiledCidrTable_contains),
     METH_FASTCALL | METH_KEYWORDS,
     "Return True if ip_str belongs to any CIDR in this table."},
    {nullptr, nullptr, 0, nullptr},
};

static PyTypeObject CompiledCidrTableType = {
    PyVarObject_HEAD_INIT(nullptr, 0)
    "security_accel._native.CompiledCidrTable",
    sizeof(CompiledCidrTableObject),
    0,
    reinterpret_cast<destructor>(CompiledCidrTable_dealloc),
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    Py_TPFLAGS_DEFAULT,
    "Merged IPv4/IPv6 CIDR interval binary-search table.",
    0, 0, 0, 0, 0, 0,
    CompiledCidrTable_methods,
    0, 0, 0, 0, 0, 0, 0,
    reinterpret_cast<initproc>(CompiledCidrTable_init),
    0,
    PyType_GenericNew,
};

// ============================================================================
// 7. Native memchr LineIndex (security_skill_scan)
// ============================================================================

struct LineIndexObject {
    PyObject_HEAD
    std::vector<Py_ssize_t> newlines;
};

static void LineIndex_dealloc(LineIndexObject* self) {
    self->newlines.~vector();
    Py_TYPE(self)->tp_free(reinterpret_cast<PyObject*>(self));
}

static int LineIndex_init(LineIndexObject* self, PyObject* args, PyObject* kwds) {
    static const char* kwlist[] = {"text", nullptr};
    PyObject* text_obj = nullptr;
    if (!PyArg_ParseTupleAndKeywords(args, kwds, "U", const_cast<char**>(kwlist), &text_obj)) {
        return -1;
    }
    if (PyUnicode_READY(text_obj) < 0) return -1;
    new (&self->newlines) std::vector<Py_ssize_t>();

    const Py_ssize_t n = PyUnicode_GET_LENGTH(text_obj);
    const int kind = PyUnicode_KIND(text_obj);
    const void* data = PyUnicode_DATA(text_obj);

    if (kind == PyUnicode_1BYTE_KIND) {
        const auto* base = static_cast<const char*>(data);
        const char* p = base;
        const char* end = base + n;
        while (p < end) {
            const void* found = std::memchr(p, '\n', static_cast<size_t>(end - p));
            if (!found) break;
            const auto* fp = static_cast<const char*>(found);
            self->newlines.push_back(fp - base);
            p = fp + 1;
        }
    } else if (kind == PyUnicode_2BYTE_KIND) {
        const auto* p = static_cast<const Py_UCS2*>(data);
        for (Py_ssize_t i = 0; i < n; ++i) {
            if (p[i] == '\n') self->newlines.push_back(i);
        }
    } else {
        const auto* p = static_cast<const Py_UCS4*>(data);
        for (Py_ssize_t i = 0; i < n; ++i) {
            if (p[i] == '\n') self->newlines.push_back(i);
        }
    }
    return 0;
}

static PyObject* LineIndex_line_at(LineIndexObject* self, PyObject* const* args, Py_ssize_t nargs,
                                   PyObject* kwnames) {
    static const char* const kParams[] = {"offset"};
    PyObject* slots[1];
    if (!parse_fastcall_kw(args, nargs, kwnames, "line_at", kParams, 1, 1, slots)) {
        return nullptr;
    }
    PyObject* offset_obj = slots[0];
    const Py_ssize_t off = PyLong_AsSsize_t(offset_obj);
    if (off == -1 && PyErr_Occurred()) return nullptr;
    // Number of '\n' strictly before `off`, plus 1 (exact parity with text[:off].count('\n') + 1).
    auto it = std::lower_bound(self->newlines.begin(), self->newlines.end(), off);
    return PyLong_FromSsize_t(static_cast<Py_ssize_t>(it - self->newlines.begin()) + 1);
}

static PyMethodDef LineIndex_methods[] = {
    {"line_at", reinterpret_cast<PyCFunction>(LineIndex_line_at), METH_FASTCALL | METH_KEYWORDS,
     "Return 1-based line number at codepoint offset in O(log L)."},
    {nullptr, nullptr, 0, nullptr},
};

static PyTypeObject LineIndexType = {
    PyVarObject_HEAD_INIT(nullptr, 0)
    "security_accel._native.LineIndex",
    sizeof(LineIndexObject),
    0,
    reinterpret_cast<destructor>(LineIndex_dealloc),
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    Py_TPFLAGS_DEFAULT,
    "memchr-accelerated newline offset index for O(log L) line lookup.",
    0, 0, 0, 0, 0, 0,
    LineIndex_methods,
    0, 0, 0, 0, 0, 0, 0,
    reinterpret_cast<initproc>(LineIndex_init),
    0,
    PyType_GenericNew,
};

// ============================================================================
// 8. Native VREC Binary Container Codec (security_gateway/vault/codec.py)
// ============================================================================

inline void put_be16(uint8_t* p, uint16_t v) noexcept {
    p[0] = static_cast<uint8_t>((v >> 8) & 0xFF);
    p[1] = static_cast<uint8_t>(v & 0xFF);
}

inline void put_be32(uint8_t* p, uint32_t v) noexcept {
    p[0] = static_cast<uint8_t>((v >> 24) & 0xFF);
    p[1] = static_cast<uint8_t>((v >> 16) & 0xFF);
    p[2] = static_cast<uint8_t>((v >> 8) & 0xFF);
    p[3] = static_cast<uint8_t>(v & 0xFF);
}

inline uint16_t get_be16(const uint8_t* p) noexcept {
    return static_cast<uint16_t>((static_cast<uint16_t>(p[0]) << 8) | p[1]);
}

inline uint32_t get_be32(const uint8_t* p) noexcept {
    return (static_cast<uint32_t>(p[0]) << 24) |
           (static_cast<uint32_t>(p[1]) << 16) |
           (static_cast<uint32_t>(p[2]) << 8) |
           static_cast<uint32_t>(p[3]);
}

PyObject* py_vrec_encode(PyObject*, PyObject* const* args, Py_ssize_t nargs, PyObject* kwnames) {
    static const char* const kParams[] = {"fields", "error_cls"};
    PyObject* slots[2];
    if (!parse_fastcall_kw(args, nargs, kwnames, "vrec_encode", kParams, 2, 2, slots)) {
        return nullptr;
    }
    PyObject* fields_obj = slots[0];
    PyObject* err_cls = slots[1];

    PyObject* seq = PySequence_Fast(fields_obj, "fields must be a sequence");
    if (!seq) return nullptr;
    const Py_ssize_t count = PySequence_Fast_GET_SIZE(seq);
    if (count > 0xFFFF) {
        Py_DECREF(seq);
        PyErr_Format(err_cls, "vault: container: %zd fields exceeds the 65535 limit", count);
        return nullptr;
    }

    struct EncField {
        const char* name;
        Py_ssize_t name_len;
        uint8_t type_byte;
        uint8_t flags;
        const char* data;
        Py_ssize_t data_len;
        Py_buffer view;
        bool has_view;
    };

    std::vector<EncField> enc;
    enc.reserve(static_cast<size_t>(count));
    size_t total_size = 7;  // "VREC" + 0x01 + u16 count

    static PyObject* kName = PyUnicode_InternFromString("name");
    static PyObject* kType = PyUnicode_InternFromString("type");
    static PyObject* kEnc = PyUnicode_InternFromString("encrypted");
    static PyObject* kData = PyUnicode_InternFromString("data");

    auto cleanup = [&]() {
        for (auto& ef : enc) {
            if (ef.has_view) PyBuffer_Release(&ef.view);
        }
        Py_DECREF(seq);
    };

    PyObject** items = PySequence_Fast_ITEMS(seq);
    for (Py_ssize_t i = 0; i < count; ++i) {
        PyObject* f = items[i];
        PyObject* name_obj = PyObject_GetAttr(f, kName);
        PyObject* type_obj = PyObject_GetAttr(f, kType);
        PyObject* enc_obj = PyObject_GetAttr(f, kEnc);
        PyObject* data_obj = PyObject_GetAttr(f, kData);
        if (!name_obj || !type_obj || !enc_obj || !data_obj) {
            Py_XDECREF(name_obj);
            Py_XDECREF(type_obj);
            Py_XDECREF(enc_obj);
            Py_XDECREF(data_obj);
            cleanup();
            return nullptr;
        }
        Py_ssize_t nlen = 0;
        const char* nptr = PyUnicode_AsUTF8AndSize(name_obj, &nlen);
        const long tval = PyLong_AsLong(type_obj);
        const int is_enc = PyObject_IsTrue(enc_obj);

        EncField ef{};
        ef.has_view = false;
        if (!nptr || PyErr_Occurred() || is_enc < 0) {
            Py_DECREF(name_obj);
            Py_DECREF(type_obj);
            Py_DECREF(enc_obj);
            Py_DECREF(data_obj);
            cleanup();
            return nullptr;
        }
        if (nlen > 0xFFFF) {
            PyErr_Format(err_cls, "vault: container: field name %R is too long", name_obj);
            Py_DECREF(name_obj);
            Py_DECREF(type_obj);
            Py_DECREF(enc_obj);
            Py_DECREF(data_obj);
            cleanup();
            return nullptr;
        }
        if (PyBytes_CheckExact(data_obj)) {
            ef.data = PyBytes_AS_STRING(data_obj);
            ef.data_len = PyBytes_GET_SIZE(data_obj);
        } else {
            if (PyObject_GetBuffer(data_obj, &ef.view, PyBUF_SIMPLE) < 0) {
                Py_DECREF(name_obj);
                Py_DECREF(type_obj);
                Py_DECREF(enc_obj);
                Py_DECREF(data_obj);
                cleanup();
                return nullptr;
            }
            ef.has_view = true;
            ef.data = static_cast<const char*>(ef.view.buf);
            ef.data_len = ef.view.len;
        }
        if (ef.data_len > 0xFFFFFFFFLL) {
            PyErr_Format(err_cls, "vault: container: field %R value is too long", name_obj);
            if (ef.has_view) PyBuffer_Release(&ef.view);
            Py_DECREF(name_obj);
            Py_DECREF(type_obj);
            Py_DECREF(enc_obj);
            Py_DECREF(data_obj);
            cleanup();
            return nullptr;
        }

        // Note: nptr and PyBytes_AS_STRING stay valid because `seq` holds ref to `f`
        // whose attributes hold `name_obj` and `data_obj` throughout this call.
        ef.name = nptr;
        ef.name_len = nlen;
        ef.type_byte = static_cast<uint8_t>(tval & 0xFF);
        ef.flags = is_enc ? 1 : 0;
        total_size += 2 + static_cast<size_t>(nlen) + 2 + 4 + static_cast<size_t>(ef.data_len);
        enc.push_back(ef);

        Py_DECREF(name_obj);
        Py_DECREF(type_obj);
        Py_DECREF(enc_obj);
        Py_DECREF(data_obj);
    }

    PyObject* out = PyBytes_FromStringAndSize(nullptr, static_cast<Py_ssize_t>(total_size));
    if (!out) {
        cleanup();
        return nullptr;
    }
    auto* dst = reinterpret_cast<uint8_t*>(PyBytes_AS_STRING(out));
    dst[0] = 'V';
    dst[1] = 'R';
    dst[2] = 'E';
    dst[3] = 'C';
    dst[4] = 0x01;
    put_be16(dst + 5, static_cast<uint16_t>(count));
    dst += 7;

    for (const auto& ef : enc) {
        put_be16(dst, static_cast<uint16_t>(ef.name_len));
        dst += 2;
        if (ef.name_len > 0) {
            std::memcpy(dst, ef.name, static_cast<size_t>(ef.name_len));
            dst += ef.name_len;
        }
        *dst++ = ef.type_byte;
        *dst++ = ef.flags;
        put_be32(dst, static_cast<uint32_t>(ef.data_len));
        dst += 4;
        if (ef.data_len > 0) {
            std::memcpy(dst, ef.data, static_cast<size_t>(ef.data_len));
            dst += ef.data_len;
        }
    }

    cleanup();
    return out;
}

PyObject* py_vrec_decode(PyObject*, PyObject* const* args, Py_ssize_t nargs, PyObject* kwnames) {
    static const char* const kParams[] = {
        "data", "type_map", "invalid_type", "field_cls", "error_cls"};
    PyObject* slots[5];
    if (!parse_fastcall_kw(args, nargs, kwnames, "vrec_decode", kParams, 5, 5, slots)) {
        return nullptr;
    }
    PyObject* data_obj = slots[0];
    PyObject* type_map = slots[1];  // tuple of length 256 mapping byte -> Type enum
    PyObject* invalid_type = slots[2];
    PyObject* field_cls = slots[3];
    PyObject* err_cls = slots[4];

    Py_buffer view;
    if (PyObject_GetBuffer(data_obj, &view, PyBUF_SIMPLE) < 0) return nullptr;
    const auto* buf = static_cast<const uint8_t*>(view.buf);
    const Py_ssize_t total = view.len;

    if (total < 7) {
        PyBuffer_Release(&view);
        PyErr_Format(err_cls, "vault: container: %zd bytes is shorter than the header", total);
        return nullptr;
    }
    if (buf[0] != 'V' || buf[1] != 'R' || buf[2] != 'E' || buf[3] != 'C') {
        PyObject* bad = PyBytes_FromStringAndSize(reinterpret_cast<const char*>(buf), 4);
        PyBuffer_Release(&view);
        if (bad) {
            PyErr_Format(err_cls, "vault: container: bad magic %R", bad);
            Py_DECREF(bad);
        }
        return nullptr;
    }
    if (buf[4] != 0x01) {
        const unsigned fmt = buf[4];
        PyBuffer_Release(&view);
        PyErr_Format(err_cls, "vault: container: unsupported format 0x%02x", fmt);
        return nullptr;
    }

    const uint16_t count = get_be16(buf + 5);
    PyObject* out = PyList_New(count);
    if (!out) {
        PyBuffer_Release(&view);
        return nullptr;
    }

    const bool fast_tmap = PyTuple_CheckExact(type_map) && PyTuple_GET_SIZE(type_map) == 256;
    Py_ssize_t off = 7;

    for (uint16_t i = 0; i < count; ++i) {
        if (off + 2 > total) {
            Py_DECREF(out);
            PyBuffer_Release(&view);
            PyErr_Format(err_cls, "vault: container: truncated at field %u name length", i);
            return nullptr;
        }
        const uint16_t nlen = get_be16(buf + off);
        off += 2;
        if (off + nlen > total) {
            Py_DECREF(out);
            PyBuffer_Release(&view);
            PyErr_Format(err_cls, "vault: container: truncated at field %u name", i);
            return nullptr;
        }
        PyObject* name_obj = PyUnicode_DecodeUTF8(
            reinterpret_cast<const char*>(buf + off), nlen, "replace");
        off += nlen;
        if (!name_obj) {
            Py_DECREF(out);
            PyBuffer_Release(&view);
            return nullptr;
        }

        if (off + 2 > total) {
            Py_DECREF(name_obj);
            Py_DECREF(out);
            PyBuffer_Release(&view);
            PyErr_Format(err_cls, "vault: container: truncated at field %u header", i);
            return nullptr;
        }
        const uint8_t tcode = buf[off];
        const uint8_t flags = buf[off + 1];
        off += 2;

        if (off + 4 > total) {
            Py_DECREF(name_obj);
            Py_DECREF(out);
            PyBuffer_Release(&view);
            PyErr_Format(err_cls, "vault: container: truncated at field %u value length", i);
            return nullptr;
        }
        const uint32_t vlen = get_be32(buf + off);
        off += 4;
        if (off + static_cast<Py_ssize_t>(vlen) > total) {
            Py_DECREF(name_obj);
            Py_DECREF(out);
            PyBuffer_Release(&view);
            PyErr_Format(err_cls, "vault: container: truncated at field %u value", i);
            return nullptr;
        }
        PyObject* val_obj = PyBytes_FromStringAndSize(
            reinterpret_cast<const char*>(buf + off), static_cast<Py_ssize_t>(vlen));
        off += static_cast<Py_ssize_t>(vlen);
        if (!val_obj) {
            Py_DECREF(name_obj);
            Py_DECREF(out);
            PyBuffer_Release(&view);
            return nullptr;
        }

        PyObject* typ_obj = fast_tmap ? PyTuple_GET_ITEM(type_map, tcode) : invalid_type;
        PyObject* enc_obj = (flags & 1) ? Py_True : Py_False;

        PyObject* call_args[4] = {name_obj, typ_obj, enc_obj, val_obj};
        PyObject* field_obj = PyObject_Vectorcall(field_cls, call_args, 4, nullptr);
        Py_DECREF(name_obj);
        Py_DECREF(val_obj);
        if (!field_obj) {
            Py_DECREF(out);
            PyBuffer_Release(&view);
            return nullptr;
        }
        PyList_SET_ITEM(out, i, field_obj);
    }

    PyBuffer_Release(&view);
    return out;
}

// ============================================================================
// 9. Native C++17 SM4-GCM AEAD (GB/T 32907 algebraic GF(2^8) + Shoup GHASH)
// ============================================================================

struct SM4Tables {
    uint8_t sbox[256];
    uint32_t t0[256];
    uint32_t t1[256];
    uint32_t t2[256];
    uint32_t t3[256];
    uint32_t ck[32];
};

inline uint32_t rotl32(uint32_t x, unsigned n) noexcept {
    return (x << n) | (x >> (32u - n));
}

inline uint8_t gf28_mul_f5(uint8_t a, uint8_t b) noexcept {
    uint8_t r = 0;
    for (int i = 0; i < 8; ++i) {
        if (b & 1u) r ^= a;
        const uint8_t hi = a & 0x80u;
        a = static_cast<uint8_t>(a << 1);
        if (hi) a ^= 0xF5u;
        b >>= 1;
    }
    return r;
}

inline uint8_t gf28_inv_f5(uint8_t a) noexcept {
    if (a == 0) return 0;
    uint8_t r = 1, base = a, exp = 254;
    while (exp) {
        if (exp & 1u) r = gf28_mul_f5(r, base);
        base = gf28_mul_f5(base, base);
        exp >>= 1;
    }
    return r;
}

inline uint8_t sm4_affine(uint8_t x) noexcept {
    uint8_t y = 0;
    for (int i = 0; i < 8; ++i) {
        const uint8_t row = static_cast<uint8_t>((0xD3u >> i) | (0xD3u << (8 - i)));
        uint8_t p = static_cast<uint8_t>(x & row);
        p ^= static_cast<uint8_t>(p >> 4);
        p ^= static_cast<uint8_t>(p >> 2);
        p ^= static_cast<uint8_t>(p >> 1);
        y |= static_cast<uint8_t>((p & 1u) << (7 - i));
    }
    return static_cast<uint8_t>(y ^ 0xD3u);
}

const SM4Tables& sm4_tables() noexcept {
    static const SM4Tables tbl = []() {
        SM4Tables t{};
        for (int x = 0; x < 256; ++x) {
            const uint8_t s = sm4_affine(gf28_inv_f5(sm4_affine(static_cast<uint8_t>(x))));
            t.sbox[x] = s;
            const uint32_t b0 = static_cast<uint32_t>(s) << 24;
            const uint32_t b1 = static_cast<uint32_t>(s) << 16;
            const uint32_t b2 = static_cast<uint32_t>(s) << 8;
            const uint32_t b3 = static_cast<uint32_t>(s);
            auto lin = [](uint32_t v) noexcept -> uint32_t {
                return v ^ rotl32(v, 2) ^ rotl32(v, 10) ^ rotl32(v, 18) ^ rotl32(v, 24);
            };
            t.t0[x] = lin(b0);
            t.t1[x] = lin(b1);
            t.t2[x] = lin(b2);
            t.t3[x] = lin(b3);
        }
        for (uint32_t i = 0; i < 32; ++i) {
            uint32_t w = 0;
            for (uint32_t j = 0; j < 4; ++j) {
                w = (w << 8) | (((4u * i + j) * 7u) & 0xFFu);
            }
            t.ck[i] = w;
        }
        return t;
    }();
    return tbl;
}

inline void sm4_expand_key(const uint8_t key[16], uint32_t rk[32]) noexcept {
    const auto& tbl = sm4_tables();
    constexpr uint32_t fk[4] = {0xA3B1BAC6u, 0x56AA3350u, 0x677D9197u, 0xB27022DCu};
    uint32_t k[4];
    for (int i = 0; i < 4; ++i) {
        k[i] = get_be32(key + i * 4) ^ fk[i];
    }
    for (int i = 0; i < 32; ++i) {
        const uint32_t x = k[(i + 1) & 3] ^ k[(i + 2) & 3] ^ k[(i + 3) & 3] ^ tbl.ck[i];
        const uint32_t s =
            (static_cast<uint32_t>(tbl.sbox[(x >> 24) & 0xFFu]) << 24) |
            (static_cast<uint32_t>(tbl.sbox[(x >> 16) & 0xFFu]) << 16) |
            (static_cast<uint32_t>(tbl.sbox[(x >> 8) & 0xFFu]) << 8) |
            static_cast<uint32_t>(tbl.sbox[x & 0xFFu]);
        const uint32_t l_prime = s ^ rotl32(s, 13) ^ rotl32(s, 23);
        rk[i] = k[i & 3] ^ l_prime;
        k[i & 3] = rk[i];
    }
}

inline void sm4_encrypt_block(const uint32_t rk[32], const uint8_t in[16], uint8_t out[16]) noexcept {
    const auto& tbl = sm4_tables();
    uint32_t x0 = get_be32(in);
    uint32_t x1 = get_be32(in + 4);
    uint32_t x2 = get_be32(in + 8);
    uint32_t x3 = get_be32(in + 12);

    for (int i = 0; i < 32; i += 4) {
        uint32_t a = x1 ^ x2 ^ x3 ^ rk[i];
        x0 ^= tbl.t0[(a >> 24) & 0xFFu] ^ tbl.t1[(a >> 16) & 0xFFu] ^
              tbl.t2[(a >> 8) & 0xFFu] ^ tbl.t3[a & 0xFFu];

        a = x2 ^ x3 ^ x0 ^ rk[i + 1];
        x1 ^= tbl.t0[(a >> 24) & 0xFFu] ^ tbl.t1[(a >> 16) & 0xFFu] ^
              tbl.t2[(a >> 8) & 0xFFu] ^ tbl.t3[a & 0xFFu];

        a = x3 ^ x0 ^ x1 ^ rk[i + 2];
        x2 ^= tbl.t0[(a >> 24) & 0xFFu] ^ tbl.t1[(a >> 16) & 0xFFu] ^
              tbl.t2[(a >> 8) & 0xFFu] ^ tbl.t3[a & 0xFFu];

        a = x0 ^ x1 ^ x2 ^ rk[i + 3];
        x3 ^= tbl.t0[(a >> 24) & 0xFFu] ^ tbl.t1[(a >> 16) & 0xFFu] ^
              tbl.t2[(a >> 8) & 0xFFu] ^ tbl.t3[a & 0xFFu];
    }

    put_be32(out, x3);
    put_be32(out + 4, x2);
    put_be32(out + 8, x1);
    put_be32(out + 12, x0);
}

// GHASH over GF(2^128) with NIST SP 800-38D polynomial x^128 + x^7 + x^2 + x + 1
// Using 4-bit Shoup table (16 entries -> 256 bytes in L1 cache).
struct GHashKey {
    uint64_t hi[16];
    uint64_t lo[16];
};

inline uint64_t get_be64(const uint8_t* p) noexcept {
    return (static_cast<uint64_t>(get_be32(p)) << 32) | static_cast<uint64_t>(get_be32(p + 4));
}

inline void put_be64(uint8_t* p, uint64_t v) noexcept {
    put_be32(p, static_cast<uint32_t>(v >> 32));
    put_be32(p + 4, static_cast<uint32_t>(v & 0xFFFFFFFFu));
}

inline void ghash_init(const uint8_t h_bytes[16], GHashKey& gk) noexcept {
    gk.hi[0] = 0;
    gk.lo[0] = 0;
    gk.hi[8] = get_be64(h_bytes);
    gk.lo[8] = get_be64(h_bytes + 8);
    // Repeatedly multiply by x (shift right 1 in reflected bit order)
    for (int i = 4; i >= 1; i >>= 1) {
        const uint64_t vh = gk.hi[i * 2];
        const uint64_t vl = gk.lo[i * 2];
        const uint64_t carry = (vl & 1u) ? 0xE100000000000000ULL : 0ULL;
        gk.lo[i] = (vl >> 1) | (vh << 63);
        gk.hi[i] = (vh >> 1) ^ carry;
    }
    for (int i = 2; i < 16; i <<= 1) {
        for (int j = 1; j < i; ++j) {
            gk.hi[i + j] = gk.hi[i] ^ gk.hi[j];
            gk.lo[i + j] = gk.lo[i] ^ gk.lo[j];
        }
    }
}

inline void ghash_mul_block(const GHashKey& gk, uint64_t& zh, uint64_t& zl) noexcept {
    static constexpr uint16_t kRem4[16] = {
        0x0000, 0x1C20, 0x3840, 0x2460, 0x7080, 0x6CA0, 0x48C0, 0x54E0,
        0xE100, 0xFD20, 0xD940, 0xC560, 0x9180, 0x8DA0, 0xA9C0, 0xB5E0,
    };
    uint64_t rh = 0, rl = 0;
    uint64_t xh = zh, xl = zl;
    // Process 32 nibbles from LSB to MSB
    for (int n = 0; n < 16; ++n) {
        const unsigned nib = static_cast<unsigned>(xl & 0xFu);
        xl >>= 4;
        const unsigned rem = static_cast<unsigned>(rl & 0xFu);
        rl = (rl >> 4) | (rh << 60);
        rh = (rh >> 4) ^ (static_cast<uint64_t>(kRem4[rem]) << 48);
        rh ^= gk.hi[nib];
        rl ^= gk.lo[nib];
    }
    for (int n = 0; n < 16; ++n) {
        const unsigned nib = static_cast<unsigned>(xh & 0xFu);
        xh >>= 4;
        const unsigned rem = static_cast<unsigned>(rl & 0xFu);
        rl = (rl >> 4) | (rh << 60);
        rh = (rh >> 4) ^ (static_cast<uint64_t>(kRem4[rem]) << 48);
        rh ^= gk.hi[nib];
        rl ^= gk.lo[nib];
    }
    zh = rh;
    zl = rl;
}

inline void ghash_update(const GHashKey& gk, uint64_t& zh, uint64_t& zl,
                         const uint8_t* data, size_t len) noexcept {
    size_t off = 0;
    while (off + 16 <= len) {
        zh ^= get_be64(data + off);
        zl ^= get_be64(data + off + 8);
        ghash_mul_block(gk, zh, zl);
        off += 16;
    }
    if (off < len) {
        uint8_t tail[16] = {0};
        std::memcpy(tail, data + off, len - off);
        zh ^= get_be64(tail);
        zl ^= get_be64(tail + 8);
        ghash_mul_block(gk, zh, zl);
    }
}

struct SM4GCMObject {
    PyObject_HEAD
    uint32_t rk[32];
    GHashKey ghash;
};

static int SM4GCM_init(SM4GCMObject* self, PyObject* args, PyObject* kwds) {
    static const char* kwlist[] = {"key", nullptr};
    PyObject* key_obj = nullptr;
    if (!PyArg_ParseTupleAndKeywords(args, kwds, "O", const_cast<char**>(kwlist), &key_obj)) {
        return -1;
    }
    Py_buffer view;
    if (PyObject_GetBuffer(key_obj, &view, PyBUF_SIMPLE) < 0) return -1;
    if (view.len != 16) {
        PyBuffer_Release(&view);
        PyErr_SetString(PyExc_ValueError, "SM4GCM key must be 16 bytes");
        return -1;
    }
    sm4_expand_key(static_cast<const uint8_t*>(view.buf), self->rk);
    PyBuffer_Release(&view);

    uint8_t zero[16] = {0};
    uint8_t h[16];
    sm4_encrypt_block(self->rk, zero, h);
    ghash_init(h, self->ghash);
    return 0;
}

static PyObject* SM4GCM_encrypt(SM4GCMObject* self, PyObject* const* args, Py_ssize_t nargs,
                                PyObject* kwnames) {
    static const char* const kParams[] = {"nonce", "plaintext"};
    PyObject* slots[2];
    if (!parse_fastcall_kw(args, nargs, kwnames, "encrypt", kParams, 2, 2, slots)) {
        return nullptr;
    }
    Py_buffer nview, pview;
    if (PyObject_GetBuffer(slots[0], &nview, PyBUF_SIMPLE) < 0) return nullptr;
    if (nview.len != 12) {
        PyBuffer_Release(&nview);
        PyErr_SetString(PyExc_ValueError, "nonce must be 12 bytes");
        return nullptr;
    }
    if (PyObject_GetBuffer(slots[1], &pview, PyBUF_SIMPLE) < 0) {
        PyBuffer_Release(&nview);
        return nullptr;
    }

    const auto* nonce = static_cast<const uint8_t*>(nview.buf);
    const auto* pt = static_cast<const uint8_t*>(pview.buf);
    const size_t pt_len = static_cast<size_t>(pview.len);

    PyObject* out = PyBytes_FromStringAndSize(nullptr, static_cast<Py_ssize_t>(pt_len + 16));
    if (!out) {
        PyBuffer_Release(&pview);
        PyBuffer_Release(&nview);
        return nullptr;
    }
    auto* ct = reinterpret_cast<uint8_t*>(PyBytes_AS_STRING(out));

    // J0 = nonce || 0x00000001
    uint8_t ctr[16];
    std::memcpy(ctr, nonce, 12);
    put_be32(ctr + 12, 1u);
    uint8_t s0[16];
    sm4_encrypt_block(self->rk, ctr, s0);

    // GCTR encryption starting at counter = 2
    uint32_t cnt = 2u;
    size_t off = 0;
    uint8_t ks[16];
    while (off + 16 <= pt_len) {
        put_be32(ctr + 12, cnt++);
        sm4_encrypt_block(self->rk, ctr, ks);
        for (size_t k = 0; k < 16; ++k) ct[off + k] = pt[off + k] ^ ks[k];
        off += 16;
    }
    if (off < pt_len) {
        put_be32(ctr + 12, cnt);
        sm4_encrypt_block(self->rk, ctr, ks);
        for (size_t k = 0; k < pt_len - off; ++k) ct[off + k] = pt[off + k] ^ ks[k];
    }

    // GHASH over ciphertext (no AAD) + length block [0, pt_len * 8]
    uint64_t zh = 0, zl = 0;
    ghash_update(self->ghash, zh, zl, ct, pt_len);
    zl ^= static_cast<uint64_t>(pt_len) * 8ULL;
    ghash_mul_block(self->ghash, zh, zl);

    uint8_t tag[16];
    put_be64(tag, zh);
    put_be64(tag + 8, zl);
    for (int k = 0; k < 16; ++k) ct[pt_len + k] = tag[k] ^ s0[k];

    PyBuffer_Release(&pview);
    PyBuffer_Release(&nview);
    return out;
}

static PyObject* SM4GCM_decrypt(SM4GCMObject* self, PyObject* const* args, Py_ssize_t nargs,
                                PyObject* kwnames) {
    static const char* const kParams[] = {"nonce", "ciphertext"};
    PyObject* slots[2];
    if (!parse_fastcall_kw(args, nargs, kwnames, "decrypt", kParams, 2, 2, slots)) {
        return nullptr;
    }
    Py_buffer nview, cview;
    if (PyObject_GetBuffer(slots[0], &nview, PyBUF_SIMPLE) < 0) return nullptr;
    if (nview.len != 12) {
        PyBuffer_Release(&nview);
        PyErr_SetString(PyExc_ValueError, "nonce must be 12 bytes");
        return nullptr;
    }
    if (PyObject_GetBuffer(slots[1], &cview, PyBUF_SIMPLE) < 0) {
        PyBuffer_Release(&nview);
        return nullptr;
    }
    if (cview.len < 16) {
        PyBuffer_Release(&cview);
        PyBuffer_Release(&nview);
        Py_RETURN_NONE;
    }

    const auto* nonce = static_cast<const uint8_t*>(nview.buf);
    const auto* ct = static_cast<const uint8_t*>(cview.buf);
    const size_t body_len = static_cast<size_t>(cview.len - 16);
    const uint8_t* recv_tag = ct + body_len;

    uint8_t ctr[16];
    std::memcpy(ctr, nonce, 12);
    put_be32(ctr + 12, 1u);
    uint8_t s0[16];
    sm4_encrypt_block(self->rk, ctr, s0);

    // Verify GHASH tag BEFORE decrypting (encrypt-then-MAC constant-time verify)
    uint64_t zh = 0, zl = 0;
    ghash_update(self->ghash, zh, zl, ct, body_len);
    zl ^= static_cast<uint64_t>(body_len) * 8ULL;
    ghash_mul_block(self->ghash, zh, zl);

    uint8_t expected_tag[16];
    put_be64(expected_tag, zh);
    put_be64(expected_tag + 8, zl);
    uint8_t diff = 0;
    for (int k = 0; k < 16; ++k) {
        diff |= static_cast<uint8_t>((expected_tag[k] ^ s0[k]) ^ recv_tag[k]);
    }
    if (diff != 0) {
        PyBuffer_Release(&cview);
        PyBuffer_Release(&nview);
        Py_RETURN_NONE;
    }

    PyObject* out = PyBytes_FromStringAndSize(nullptr, static_cast<Py_ssize_t>(body_len));
    if (!out) {
        PyBuffer_Release(&cview);
        PyBuffer_Release(&nview);
        return nullptr;
    }
    auto* pt = reinterpret_cast<uint8_t*>(PyBytes_AS_STRING(out));

    uint32_t cnt = 2u;
    size_t off = 0;
    uint8_t ks[16];
    while (off + 16 <= body_len) {
        put_be32(ctr + 12, cnt++);
        sm4_encrypt_block(self->rk, ctr, ks);
        for (size_t k = 0; k < 16; ++k) pt[off + k] = ct[off + k] ^ ks[k];
        off += 16;
    }
    if (off < body_len) {
        put_be32(ctr + 12, cnt);
        sm4_encrypt_block(self->rk, ctr, ks);
        for (size_t k = 0; k < body_len - off; ++k) pt[off + k] = ct[off + k] ^ ks[k];
    }

    PyBuffer_Release(&cview);
    PyBuffer_Release(&nview);
    return out;
}

static PyMethodDef SM4GCM_methods[] = {
    {"encrypt", reinterpret_cast<PyCFunction>(SM4GCM_encrypt), METH_FASTCALL | METH_KEYWORDS,
     "Encrypt plaintext with SM4-GCM returning ciphertext || 16-byte tag."},
    {"decrypt", reinterpret_cast<PyCFunction>(SM4GCM_decrypt), METH_FASTCALL | METH_KEYWORDS,
     "Verify tag in constant time and decrypt SM4-GCM; returns None on auth failure."},
    {nullptr, nullptr, 0, nullptr},
};

static PyTypeObject SM4GCMType = {
    PyVarObject_HEAD_INIT(nullptr, 0)
    "security_accel._native.SM4GCM",
    sizeof(SM4GCMObject),
    0,
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
    Py_TPFLAGS_DEFAULT,
    "Native C++17 SM4-GCM AEAD engine (GB/T 32907 + NIST SP 800-38D).",
    0, 0, 0, 0, 0, 0,
    SM4GCM_methods,
    0, 0, 0, 0, 0, 0, 0,
    reinterpret_cast<initproc>(SM4GCM_init),
    0,
    PyType_GenericNew,
};

// ============================================================================
// Module Definition
// ============================================================================

static PyMethodDef module_methods[] = {
    {"last_delimiter", reinterpret_cast<PyCFunction>(py_last_delimiter),
     METH_FASTCALL | METH_KEYWORDS,
     "Return index of last non-token delimiter character, or -1."},
    {"resolve_and_mask", reinterpret_cast<PyCFunction>(py_resolve_and_mask),
     METH_FASTCALL | METH_KEYWORDS,
     "Resolve overlapping spans in O(M log M) and redact in one pass."},
    {"normalize_path", reinterpret_cast<PyCFunction>(py_normalize_path),
     METH_FASTCALL | METH_KEYWORDS,
     "Normalize slashes in a path string with zero copy when already normalized."},
    {"glob_match", reinterpret_cast<PyCFunction>(py_glob_match),
     METH_FASTCALL | METH_KEYWORDS,
     "Linear-time non-backtracking path glob match."},
    {"vrec_encode", reinterpret_cast<PyCFunction>(py_vrec_encode),
     METH_FASTCALL | METH_KEYWORDS,
     "Single-allocation C++ VREC binary container encoder."},
    {"vrec_decode", reinterpret_cast<PyCFunction>(py_vrec_decode),
     METH_FASTCALL | METH_KEYWORDS,
     "Zero-copy pointer C++ VREC binary container decoder."},
    {nullptr, nullptr, 0, nullptr},
};

static PyModuleDef module_def = {
    PyModuleDef_HEAD_INIT,
    "security_accel._native",
    "High-performance C++17 native kernel for openJiuwen agent-security.",
    -1,
    module_methods,
};

}  // namespace

PyMODINIT_FUNC PyInit__native(void) {
    if (PyType_Ready(&CompiledGlobType) < 0) return nullptr;
    if (PyType_Ready(&CompiledGlobSetType) < 0) return nullptr;
    if (PyType_Ready(&AhoCorasickType) < 0) return nullptr;
    if (PyType_Ready(&CompiledCidrTableType) < 0) return nullptr;
    if (PyType_Ready(&LineIndexType) < 0) return nullptr;
    if (PyType_Ready(&SM4GCMType) < 0) return nullptr;

    PyObject* m = PyModule_Create(&module_def);
    if (!m) return nullptr;

    Py_INCREF(&CompiledGlobType);
    if (PyModule_AddObject(m, "CompiledGlob", reinterpret_cast<PyObject*>(&CompiledGlobType)) < 0) {
        Py_DECREF(&CompiledGlobType);
        Py_DECREF(m);
        return nullptr;
    }
    Py_INCREF(&CompiledGlobSetType);
    if (PyModule_AddObject(m, "CompiledGlobSet", reinterpret_cast<PyObject*>(&CompiledGlobSetType)) < 0) {
        Py_DECREF(&CompiledGlobSetType);
        Py_DECREF(m);
        return nullptr;
    }
    Py_INCREF(&AhoCorasickType);
    if (PyModule_AddObject(m, "AhoCorasickMatcher", reinterpret_cast<PyObject*>(&AhoCorasickType)) < 0) {
        Py_DECREF(&AhoCorasickType);
        Py_DECREF(m);
        return nullptr;
    }
    Py_INCREF(&CompiledCidrTableType);
    if (PyModule_AddObject(m, "CompiledCidrTable", reinterpret_cast<PyObject*>(&CompiledCidrTableType)) < 0) {
        Py_DECREF(&CompiledCidrTableType);
        Py_DECREF(m);
        return nullptr;
    }
    Py_INCREF(&LineIndexType);
    if (PyModule_AddObject(m, "LineIndex", reinterpret_cast<PyObject*>(&LineIndexType)) < 0) {
        Py_DECREF(&LineIndexType);
        Py_DECREF(m);
        return nullptr;
    }
    Py_INCREF(&SM4GCMType);
    if (PyModule_AddObject(m, "SM4GCM", reinterpret_cast<PyObject*>(&SM4GCMType)) < 0) {
        Py_DECREF(&SM4GCMType);
        Py_DECREF(m);
        return nullptr;
    }
    return m;
}
