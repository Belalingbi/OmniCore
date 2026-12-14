# Security Policy — OmniOS / OmniCore

## Supported Versions

| Version | Supported          | Security Status |
| ------- | ------------------ | --------------- |
| 2.0.x   | :white_check_mark: | Hardened (W^X, SMEP/SMAP, HMAC-SHA256, Zero-Trust IPC) |
| 1.x     | :x:                | Legacy prototype |

## Threat Model & Built-In Mitigations

OmniOS / OmniCore is designed with **Zero-Trust Security by Design** across all layers:

1. **Cryptographic Integrity & Anti-Rollback (`OmniBoot` + `OmniStore`)**
   - FIPS 180-4 **SHA-256** and **RFC 2104 HMAC-SHA256** verification for kernel images, `.omni` packages, and audit chains.
   - Constant-time hash/MAC verification (`omni_ct_equal`) to prevent timing side-channel attacks.
   - Key revocation (CRL) and monotonic version anti-rollback (`min_allowed_version`).

2. **Hardware CPU & MMU Isolation (`OmniCore` + `OmniMMU`)**
   - Strict **W^X** (*Write XOR Execute*) enforced on every 4-level x86_64 page table mapping (`PTE_NX` + `EFER.NXE`).
   - Canonical address validation and strict separation between user (`<= 0x00007FFFFFFFFFFF`) and kernel virtual address spaces.
   - Hardware `CR0.WP`, `CR4.SMEP`, `CR4.SMAP`, `CR4.UMIP`, IST1 dedicated stack for `#PF` / `#DF`, and `-fstack-protector-strong`.
   - Safe `omni_copy_from_user()` / `omni_copy_user_cstr()` validating user pointers and page-table permissions before kernel dereference.

3. **Inter-Ecosystem & Sandbox Isolation (`Seccomp-Omni` + `OmniIPC` + `UVFS`)**
   - **Zero-Trust Cross-Personality IPC**: Processes from different OS personalities (`WINDOWS`, `LINUX`, `MACOS`, `ANDROID`) cannot map shared memory without explicit capability authorization, and shared IPC regions are strictly **non-executable**.
   - **Path Traversal & Prefix-Confusion Prevention**: Boundary-aware volume prefix matching, rejection of `..`, control characters, Win32 device namespaces (`\\.\`, `\\?\`), and Zip-Slip traversal in `.apk` archives.
   - **Per-PID Virtual Registry Isolation**: Windows applications cannot read or tamper with another PID's private registry hive.

4. **Hardware Driver Containment (`UDAL` / IOMMU) & Egress Control (`OmniFirewall`)**
   - PCIe BDF IOMMU DMA domain validation with overflow checks and automatic quarantine/restart on DMA fault.
   - Default-deny per-application egress firewall blocking raw sockets, cloud metadata SSRF (`169.254.169.254`), and bandwidth exfiltration.

## Reporting a Vulnerability

If you discover a security vulnerability in OmniOS / OmniCore:
- **Do NOT** open a public issue with exploit details before a fix is available.
- Contact the maintainer via GitHub Security Advisories at `https://github.com/Belalingbi/` or open a confidential security report.
- Include reproduction steps, affected subsystem (`OmniCore`, `OmniMMU`, `UVFS`, `Seccomp-Omni`, `OmniStore`, `UDAL`), and impact assessment.
