# security-accel

High-performance C++17 native CPython C-API acceleration kernel for `openJiuwen/agent-security`, with a 100% API-compatible pure-Python fallback (`_fallback.py`) when the native extension is not built.

## Accelerated Kernels

- **Streaming Masking**: 256-entry LUT backward delimiter scanner (`last_delimiter`) and $O(M \log M)$ interval overlap resolver & single-pass full-width redactor (`resolve_and_mask`).
- **Aho-Corasick DFA Prefilter**: Flat 256-entry C++17 DFA (`AhoCorasickMatcher`) for single-pass multi-pattern literal prefiltering across `security_mask`, `security_skill_scan`, `agent_shield`, and `agent_ssas`, paired with sound regex AST literal extraction (`extract_required_literals`, `extract_ascii_prefilter`, `pattern_requires_non_ascii`).
- **Path & Glob Engine**: OS-independent `normalize_path`, linear-time non-backtracking `glob_match` / `CompiledGlob`, and batch matcher `CompiledGlobSet` (`match_any`, `match_all_parents`).
- **CIDR Interval Table**: Merged IPv4 (`uint32_t`) / IPv6 (`uint128`) interval binary search (`CompiledCidrTable`).
- **VREC Binary Codec**: Single-allocation C++ encoder and zero-copy pointer decoder (`vrec_encode`, `vrec_decode`) for `security_gateway`.
- **Line Indexer**: `memchr`-accelerated newline offset index (`LineIndex`) for $O(\log L)$ byte-offset-to-line lookup.
- **SM4-GCM AEAD**: Native GB/T 32907 SM4-GCM (`SM4GCM`) with 4-table T-box rounds, 4-bit Shoup GHASH, and constant-time tag verification. When `_native` is not built, `_fallback.SM4GCM` delegates automatically to `cryptography>=43` (included in `openjiuwen-security`, `security-accel[crypto]`, and `security-accel[dev]`); instantiating `SM4GCM` without either `_native` or `cryptography` raises `ImportError`.

## Local Editable Development Build (Optional)

If `_native` is not compiled, `security_accel` transparently uses `_fallback.py` with identical positional and keyword-argument signatures. To compile `_native` in-place for local editable development (requires `g++` or `clang++` with C++17 support and Python development headers):

```bash
python foundation/security-accel/build_native.py
```

## Wheel Packaging (Universal Pure-Python vs Platform Native)

- **Default universal pure-Python wheel** (`py3-none-any`, `Root-Is-Purelib: true`): excludes any local `_native.*` binaries even if `build_native.py` was run in the working tree:
  ```bash
  python -m build --wheel foundation/security-accel   # standalone wheel
  python -m build --wheel .                           # aggregated openjiuwen-security wheel
  ```
- **Platform-specific native wheel** (`cp3XX-cp3XX-<platform>`, `Root-Is-Purelib: false`): set `SECURITY_ACCEL_BUILD_NATIVE=1` so `setuptools` compiles `security_accel._native` as a proper extension module and stamps exact interpreter, ABI, and platform tags:
  ```bash
  SECURITY_ACCEL_BUILD_NATIVE=1 python -m build --wheel foundation/security-accel
  SECURITY_ACCEL_BUILD_NATIVE=1 python -m build --wheel .
  ```

## Run Parity Tests

```bash
pip install -e "foundation/security-accel[dev]"
pytest foundation/security-accel/tests -q
```
