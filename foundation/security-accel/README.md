# security-accel

High-performance C++17 native CPython C-API acceleration kernel for `openJiuwen/agent-security`, with a 100% API-compatible pure-Python fallback (`_fallback.py`) when the native extension is not built.

## Accelerated Kernels

- **Streaming Masking**: 256-entry LUT backward delimiter scanner (`last_delimiter`) and $O(M \log M)$ interval overlap resolver & single-pass full-width redactor (`resolve_and_mask`).
- **Aho-Corasick DFA Prefilter**: Flat 256-entry C++17 DFA (`AhoCorasickMatcher`) for single-pass multi-pattern literal prefiltering across `security_mask`, `security_skill_scan`, `agent_shield`, and `agent_ssas`, paired with sound regex AST literal extraction (`extract_required_literals`, `extract_ascii_prefilter`).
- **Path & Glob Engine**: Zero-copy `normalize_path`, linear-time non-backtracking `glob_match` / `CompiledGlob`, and batch matcher `CompiledGlobSet` (`match_any`, `match_all_parents`).
- **CIDR Interval Table**: Merged IPv4 (`uint32_t`) / IPv6 (`uint128`) interval binary search (`CompiledCidrTable`).
- **VREC Binary Codec**: Single-allocation C++ encoder and zero-copy pointer decoder (`vrec_encode`, `vrec_decode`) for `security_gateway`.
- **Line Indexer**: `memchr`-accelerated newline offset index (`LineIndex`) for $O(\log L)$ byte-offset-to-line lookup.
- **SM4-GCM AEAD**: Native GB/T 32907 SM4-GCM (`SM4GCM`) with 4-table T-box rounds, 4-bit Shoup GHASH, and constant-time tag verification (automatically falls back to `cryptography` when `_native` is unavailable).

## Build Native Extension (Optional)

If `_native` is not compiled, `security_accel` transparently uses the pure-Python fallback with identical semantics. To enable native C++17 acceleration (requires `g++` or `clang++` with C++17 support and Python development headers):

```bash
python foundation/security-accel/build_native.py
```

## Run Parity Tests

```bash
pytest foundation/security-accel/tests -q
```
