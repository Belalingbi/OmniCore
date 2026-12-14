#!/usr/bin/env python3
"""
OmniOS / OmniCore Universal Cross-Platform Build, Hardening & Verification Script.
Supports Windows, Linux, and macOS via gcc, clang, or ziglang (python -m ziglang).
"""
import argparse
import os
import platform
import shutil
import struct
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
BUILD_DIR = ROOT / "build"
INC_DIR = ROOT / "include"

CORE_HOST_SRCS = [
    ROOT / "src" / "crypto" / "omni_sha256.c",
    ROOT / "src" / "kernel" / "omni_pmm.c",
    ROOT / "src" / "kernel" / "omnimmu_paging.c",
    ROOT / "src" / "kernel" / "omni_sched.c",
    ROOT / "src" / "kernel" / "omni_ipc.c",
    ROOT / "src" / "kernel" / "omni_syscall.c",
    ROOT / "src" / "security" / "seccomp_omni.c",
    ROOT / "src" / "security" / "omniguard.c",
    ROOT / "src" / "security" / "omni_firewall.c",
    ROOT / "src" / "subsystems" / "uvfs_manager.c",
    ROOT / "src" / "subsystems" / "udal_iommu.c",
    ROOT / "src" / "subsystems" / "omni_bin_loader.c",
    ROOT / "src" / "subsystems" / "omnistore_pkg.c",
    ROOT / "src" / "subsystems" / "omni_compositor.c",
    ROOT / "src" / "subsystems" / "omni_subsystems_ext.c",
    ROOT / "src" / "subsystems" / "omni_abi_runtime.c",
    ROOT / "src" / "subsystems" / "omni_net_stack.c",
]

KERNEL_SRCS = [
    ROOT / "src" / "crypto" / "omni_sha256.c",
    ROOT / "src" / "kernel" / "omni_pmm.c",
    ROOT / "src" / "kernel" / "omnimmu_paging.c",
    ROOT / "src" / "kernel" / "omni_paging_boot.c",
    ROOT / "src" / "kernel" / "omni_x86_64_init.c",
    ROOT / "src" / "kernel" / "omni_tss_pf.c",
    ROOT / "src" / "kernel" / "omni_sched.c",
    ROOT / "src" / "kernel" / "omni_ipc.c",
    ROOT / "src" / "kernel" / "omni_syscall.c",
    ROOT / "src" / "security" / "seccomp_omni.c",
    ROOT / "src" / "kernel" / "kernel_main.c",
]

BOOT_SRCS = [
    ROOT / "src" / "crypto" / "omni_sha256.c",
    ROOT / "src" / "boot" / "omniboot_efi.c",
]

EXE_EXT = ".exe" if platform.system() == "Windows" else ""


def find_zig_exe() -> str | None:
    try:
        import ziglang  # type: ignore
        z = Path(ziglang.__file__).resolve().parent / ("zig.exe" if platform.system() == "Windows" else "zig")
        if z.exists():
            return str(z)
    except ImportError:
        pass
    return shutil.which("zig")


def detect_host_cc() -> list[str]:
    env_cc = os.environ.get("CC")
    if env_cc:
        return [env_cc]
    zig = find_zig_exe()
    if zig:
        return [zig, "cc"]
    for candidate in ("gcc", "clang", "cc"):
        found = shutil.which(candidate)
        if found:
            return [found]
    raise RuntimeError("No C compiler found (install gcc, clang, or `pip install ziglang`).")


def run_cmd(cmd: list[str], env: dict[str, str] | None = None) -> None:
    print("+", " ".join(cmd))
    subprocess.run(cmd, check=True, env=env)


def make_compiler_env() -> dict[str, str]:
    env = os.environ.copy()
    cache_dir = BUILD_DIR / ".zig-cache"
    cache_dir.mkdir(parents=True, exist_ok=True)
    env.setdefault("ZIG_GLOBAL_CACHE_DIR", str(cache_dir))
    env.setdefault("ZIG_LOCAL_CACHE_DIR", str(cache_dir))
    return env


def build_host_targets(cc: list[str], env: dict[str, str]) -> list[Path]:
    BUILD_DIR.mkdir(parents=True, exist_ok=True)
    cflags = [
        "-std=c11",
        "-O2",
        "-Wall",
        "-Wextra",
        "-Werror",
        "-Wformat",
        "-Wformat-security",
        "-fstack-protector-strong",
        f"-I{INC_DIR}",
    ]
    if platform.system() != "Windows":
        cflags.extend(["-fPIE", "-D_FORTIFY_SOURCE=2"])

    targets = [
        ("omnios", [ROOT / "src" / "cli" / "omnios_shell.c"] + CORE_HOST_SRCS),
        ("test_security_suite", [ROOT / "tests" / "test_security_suite.c"] + CORE_HOST_SRCS),
        ("test_fuzz_security", [ROOT / "tests" / "test_fuzz_security.c"] + CORE_HOST_SRCS),
    ]

    built: list[Path] = []
    for name, srcs in targets:
        out = BUILD_DIR / f"{name}{EXE_EXT}"
        cmd = cc + cflags + [str(s) for s in srcs] + ["-o", str(out)]
        run_cmd(cmd, env=env)
        built.append(out)
    return built


def build_uefi_and_kernel(env: dict[str, str]) -> tuple[Path, Path] | None:
    zig = find_zig_exe()
    if not zig:
        print("[INFO] zig not found; skipping standalone UEFI/freestanding kernel cross-build.")
        return None

    BUILD_DIR.mkdir(parents=True, exist_ok=True)

    # 1. Build UEFI BOOTX64.EFI (PE32+ EFI Application, no external gnu-efi needed)
    efi_out = BUILD_DIR / "BOOTX64.EFI"
    efi_cmd = [
        zig, "cc",
        "-target", "x86_64-uefi-msvc",
        "-std=c11", "-O2", "-ffreestanding", "-fno-stack-protector",
        "-nostdlib", "-DOMNI_FREESTANDING",
        "-Wall", "-Wextra",
        f"-I{INC_DIR}",
    ] + [str(s) for s in BOOT_SRCS] + ["-o", str(efi_out)]
    run_cmd(efi_cmd, env=env)

    # 2. Build freestanding x86_64 OmniCore kernel ELF
    kern_elf = BUILD_DIR / "omnicore.elf"
    linker_ld = ROOT / "src" / "kernel" / "linker.ld"
    kern_cmd = [
        zig, "cc",
        "-target", "x86_64-freestanding-none",
        "-std=c11", "-O2", "-ffreestanding", "-fno-stack-protector",
        "-mno-red-zone",
        "-DOMNI_KERNEL_BARE_METAL",
        "-Wall", "-Wextra",
        "-Wl,--entry=kernel_main", f"-Wl,-T,{linker_ld}",
        f"-I{INC_DIR}",
    ] + [str(s) for s in KERNEL_SRCS] + ["-o", str(kern_elf)]
    run_cmd(kern_cmd, env=env)

    # Extract raw flat binary from ELF PT_LOAD segments for OmniBoot
    kern_bin = BUILD_DIR / "omnicore.bin"
    elf_bytes = kern_elf.read_bytes()
    # Simple ELF64 PT_LOAD flattener when objcopy isn't installed
    e_phoff = struct.unpack_from("<Q", elf_bytes, 32)[0]
    e_phentsize = struct.unpack_from("<H", elf_bytes, 54)[0]
    e_phnum = struct.unpack_from("<H", elf_bytes, 56)[0]
    min_va = None
    segments = []
    for i in range(e_phnum):
        off = e_phoff + i * e_phentsize
        p_type, _p_flags, p_offset, p_vaddr, _p_paddr, p_filesz, p_memsz, _ = struct.unpack_from("<IIQQQQQQ", elf_bytes, off)
        if p_type == 1 and p_memsz > 0:
            if min_va is None or p_vaddr < min_va:
                min_va = p_vaddr
            segments.append((p_offset, p_vaddr, p_filesz, p_memsz))
    if min_va is None:
        raise RuntimeError("No PT_LOAD segment in omnicore.elf")
    total_sz = max((va - min_va) + msz for _, va, _, msz in segments)
    flat = bytearray(total_sz)
    for p_offset, p_vaddr, p_filesz, _ in segments:
        start = p_vaddr - min_va
        flat[start:start + p_filesz] = elf_bytes[p_offset:p_offset + p_filesz]
    kern_bin.write_bytes(bytes(flat))
    esp_img = BUILD_DIR / "omnios_uefi.img"
    build_fat32_esp_image(esp_img, efi_out.read_bytes(), bytes(flat))
    print(f"[OK] Built UEFI BOOTX64.EFI ({efi_out.stat().st_size} bytes), OMNICORE.BIN ({len(flat)} bytes) & ESP Image ({esp_img.name})")
    return efi_out, kern_bin


def build_fat32_esp_image(out_path: Path, boot_efi: bytes, kernel_bin: bytes) -> None:
    """Create a 32 MiB FAT32 EFI System Partition image containing EFI/BOOT/BOOTX64.EFI and EFI/OMNIOS/OMNICORE.BIN."""
    sector_size = 512
    total_sectors = 65536  # 32 MiB
    reserved_sectors = 32
    num_fats = 2
    sectors_per_fat = 512
    spc = 1  # 1 sector per cluster (512 bytes)
    root_cluster = 2
    fat_start = reserved_sectors
    data_start = fat_start + num_fats * sectors_per_fat

    img = bytearray(total_sectors * sector_size)
    fat = bytearray(sectors_per_fat * sector_size)

    def fat_set(cluster: int, val: int) -> None:
        struct.pack_into("<I", fat, cluster * 4, val & 0x0FFFFFFF)

    # Reserved FAT entries
    fat_set(0, 0x0FFFFFF8)
    fat_set(1, 0x0FFFFFFF)

    next_cluster = 2

    def alloc_chain(data: bytes) -> tuple[int, int]:
        nonlocal next_cluster
        start = next_cluster
        n_clusters = max(1, (len(data) + sector_size - 1) // sector_size)
        for i in range(n_clusters):
            c = start + i
            fat_set(c, 0x0FFFFFFF if i == n_clusters - 1 else c + 1)
            off = (data_start + (c - 2) * spc) * sector_size
            chunk = data[i * sector_size:(i + 1) * sector_size]
            img[off:off + len(chunk)] = chunk
        next_cluster += n_clusters
        return start, len(data)

    def make_dir_entry(name83: bytes, attr: int, cluster: int, size: int) -> bytes:
        entry = bytearray(32)
        entry[0:11] = name83
        entry[11] = attr
        struct.pack_into("<H", entry, 20, (cluster >> 16) & 0xFFFF)
        struct.pack_into("<H", entry, 26, cluster & 0xFFFF)
        struct.pack_into("<I", entry, 28, size)
        return bytes(entry)

    # Pre-allocate clusters for directory tree:
    # root (cluster 2), EFI (cluster 3), BOOT (cluster 4), OMNIOS (cluster 5)
    root_cl = next_cluster; fat_set(root_cl, 0x0FFFFFFF); next_cluster += 1
    efi_cl = next_cluster; fat_set(efi_cl, 0x0FFFFFFF); next_cluster += 1
    boot_cl = next_cluster; fat_set(boot_cl, 0x0FFFFFFF); next_cluster += 1
    omnios_cl = next_cluster; fat_set(omnios_cl, 0x0FFFFFFF); next_cluster += 1

    efi_file_cl, efi_file_sz = alloc_chain(boot_efi)
    kern_file_cl, kern_file_sz = alloc_chain(kernel_bin)

    def write_dir(cl: int, entries: list[bytes]) -> None:
        off = (data_start + (cl - 2) * spc) * sector_size
        buf = b"".join(entries)
        img[off:off + len(buf)] = buf

    write_dir(root_cl, [make_dir_entry(b"EFI        ", 0x10, efi_cl, 0)])
    write_dir(efi_cl, [
        make_dir_entry(b".          ", 0x10, efi_cl, 0),
        make_dir_entry(b"..         ", 0x10, root_cl, 0),
        make_dir_entry(b"BOOT       ", 0x10, boot_cl, 0),
        make_dir_entry(b"OMNIOS     ", 0x10, omnios_cl, 0),
    ])
    write_dir(boot_cl, [
        make_dir_entry(b".          ", 0x10, boot_cl, 0),
        make_dir_entry(b"..         ", 0x10, efi_cl, 0),
        make_dir_entry(b"BOOTX64 EFI", 0x20, efi_file_cl, efi_file_sz),
    ])
    write_dir(omnios_cl, [
        make_dir_entry(b".          ", 0x10, omnios_cl, 0),
        make_dir_entry(b"..         ", 0x10, efi_cl, 0),
        make_dir_entry(b"OMNICOREBIN", 0x20, kern_file_cl, kern_file_sz),
    ])

    # Write BPB (FAT32 Boot Sector)
    bpb = bytearray(512)
    bpb[0:3] = b"\xEB\x58\x90"
    bpb[3:11] = b"OMNIOS  "
    struct.pack_into("<H", bpb, 11, sector_size)
    bpb[13] = spc
    struct.pack_into("<H", bpb, 14, reserved_sectors)
    bpb[16] = num_fats
    bpb[21] = 0xF8
    struct.pack_into("<I", bpb, 32, total_sectors)
    struct.pack_into("<I", bpb, 36, sectors_per_fat)
    struct.pack_into("<I", bpb, 44, root_cluster)
    struct.pack_into("<H", bpb, 48, 1)
    struct.pack_into("<H", bpb, 50, 6)
    bpb[64] = 0x80
    bpb[66] = 0x29
    bpb[71:82] = b"OMNIOS_ESP "
    bpb[82:90] = b"FAT32   "
    bpb[510:512] = b"\x55\xAA"
    img[0:512] = bpb
    img[6 * 512:7 * 512] = bpb

    for f_idx in range(num_fats):
        f_off = (fat_start + f_idx * sectors_per_fat) * sector_size
        img[f_off:f_off + len(fat)] = fat

    out_path.write_bytes(bytes(img))


def main() -> int:
    parser = argparse.ArgumentParser(description="OmniOS / OmniCore Build & Verification")
    parser.add_argument("--test", action="store_true", help="Run all unit and fuzz security tests")
    parser.add_argument("--demo", action="store_true", help="Run OmniOS full live simulation demo")
    parser.add_argument("--uefi", action="store_true", help="Cross-compile BOOTX64.EFI & omnicore.bin")
    parser.add_argument("--all", action="store_true", help="Build host, UEFI/kernel, run tests & demo")
    args = parser.parse_args()

    if not any([args.test, args.demo, args.uefi, args.all]):
        args.all = True

    env = make_compiler_env()
    cc = detect_host_cc()
    if args.test or args.demo or args.all:
        build_host_targets(cc, env)

    if args.test or args.all:
        for tname in ("test_security_suite", "test_fuzz_security"):
            run_cmd([str(BUILD_DIR / f"{tname}{EXE_EXT}")], env=env)

    if args.demo or args.all:
        run_cmd([str(BUILD_DIR / f"omnios{EXE_EXT}"), "--demo"], env=env)

    if args.uefi or args.all:
        build_uefi_and_kernel(env)

    print("\n[SUCCESS] OmniOS / OmniCore build and verification completed.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
