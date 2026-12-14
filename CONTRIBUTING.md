# Contributing to OmniOS / OmniCore

Thank you for helping make **OmniOS / OmniCore** a universal, hardened, open-source meta-OS!

## Development Workflow

1. **Fork & Clone**
   ```bash
   git clone https://github.com/Belalingbi/OmniCore.git
   cd OmniCore
   ```

2. **Build & Run All Security Tests**
   ```bash
   python scripts/build.py --all
   ```

3. **Coding & Security Standards**
   - Strict C11 with zero warnings (`-Wall -Wextra -Werror`).
   - All integer arithmetic on sizes/addresses must check for overflow (`omni_add_overflow_u64`).
   - No `RWX` page allocations; all data/IPC/stack mappings must enforce `W^X` (`PTE_NX`).
   - Any new parser (`UVFS`, `OmniBinLoader`, `OmniStore`) must include negative/fuzz test cases in `tests/`.
   - Cryptographic comparisons must use `omni_ct_equal` / `omni_ct_hex_equal`.

4. **Pull Requests**
   - Ensure `python scripts/build.py --all` passes locally and CI checks succeed on both Linux and Windows runners.
