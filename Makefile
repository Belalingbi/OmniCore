CC_HOST ?= gcc
CFLAGS_HOST ?= -std=c11 -O2 -Wall -Wextra -Werror -Wformat -Wformat-security -fstack-protector-strong -Iinclude

CC_EFI ?= x86_64-w64-mingw32-gcc
LD_EFI ?= x86_64-w64-mingw32-ld
CFLAGS_EFI ?= -Iinclude -I/usr/include/efi -I/usr/include/efi/x86_64 -DOMNI_USE_GNU_EFI -fno-stack-protector -fpic -fshort-wchar -mno-red-zone -Wall
LDFLAGS_EFI ?= -shared -Bsymbolic -T /usr/lib/elf_x86_64_efi.lds /usr/lib/crt0-efi-x86_64.o -lc -lefi -lgnuefi

CC_KERN ?= gcc
CFLAGS_KERN ?= -std=c11 -ffreestanding -fno-stack-protector -fno-pic -mno-red-zone -DOMNI_KERNEL_BARE_METAL -O2 -Wall -Wextra -Iinclude
LD_KERN ?= ld
LDFLAGS_KERN ?= -nostdlib -static -T src/kernel/linker.ld

OVMF_CODE ?= /usr/share/OVMF/OVMF_CODE.fd
OVMF_VARS_SRC ?= /usr/share/OVMF/OVMF_VARS.fd
OVMF_VARS_LOCAL ?= build/ovmf_vars.fd

BUILD_DIR := build
ISO_ROOT := $(BUILD_DIR)/iso_root
ISO_IMAGE := $(BUILD_DIR)/omnios_full.iso

CORE_HOST_SRCS := \
	src/crypto/omni_sha256.c \
	src/kernel/omni_pmm.c \
	src/kernel/omnimmu_paging.c \
	src/kernel/omni_sched.c \
	src/kernel/omni_ipc.c \
	src/kernel/omni_syscall.c \
	src/security/seccomp_omni.c \
	src/security/omniguard.c \
	src/security/omni_firewall.c \
	src/subsystems/uvfs_manager.c \
	src/subsystems/udal_iommu.c \
	src/subsystems/omni_bin_loader.c \
	src/subsystems/omnistore_pkg.c \
	src/subsystems/omni_compositor.c \
	src/subsystems/omni_subsystems_ext.c \
	src/subsystems/omni_abi_runtime.c \
	src/subsystems/omni_net_stack.c

KERNEL_SRCS := \
	src/crypto/omni_sha256.c \
	src/kernel/omni_pmm.c \
	src/kernel/omnimmu_paging.c \
	src/kernel/omni_paging_boot.c \
	src/kernel/omni_x86_64_init.c \
	src/kernel/omni_tss_pf.c \
	src/kernel/omni_sched.c \
	src/kernel/omni_ipc.c \
	src/kernel/omni_syscall.c \
	src/security/seccomp_omni.c \
	src/kernel/kernel_main.c

.PHONY: all cli tests demo uefi-iso verify-qemu qemu clean

all: cli tests

$(BUILD_DIR):
	mkdir -p $(BUILD_DIR)

cli: $(BUILD_DIR)/omnios

$(BUILD_DIR)/omnios: src/cli/omnios_shell.c $(CORE_HOST_SRCS) | $(BUILD_DIR)
	$(CC_HOST) $(CFLAGS_HOST) $^ -o $@

$(BUILD_DIR)/test_security_suite: tests/test_security_suite.c $(CORE_HOST_SRCS) | $(BUILD_DIR)
	$(CC_HOST) $(CFLAGS_HOST) $^ -o $@

$(BUILD_DIR)/test_fuzz_security: tests/test_fuzz_security.c $(CORE_HOST_SRCS) | $(BUILD_DIR)
	$(CC_HOST) $(CFLAGS_HOST) $^ -o $@

tests: $(BUILD_DIR)/test_security_suite $(BUILD_DIR)/test_fuzz_security
	./$(BUILD_DIR)/test_security_suite
	./$(BUILD_DIR)/test_fuzz_security

demo: cli
	./$(BUILD_DIR)/omnios --demo

$(BUILD_DIR)/omniboot.efi: src/boot/omniboot_efi.c src/crypto/omni_sha256.c | $(BUILD_DIR)
	$(CC_EFI) $(CFLAGS_EFI) -c src/boot/omniboot_efi.c -o $(BUILD_DIR)/omniboot_efi.o
	$(CC_EFI) $(CFLAGS_EFI) -c src/crypto/omni_sha256.c -o $(BUILD_DIR)/boot_sha256.o
	$(LD_EFI) $(LDFLAGS_EFI) $(BUILD_DIR)/omniboot_efi.o $(BUILD_DIR)/boot_sha256.o -o $(BUILD_DIR)/omniboot_raw.efi
	objcopy -j .text -j .sdata -j .data -j .dynamic -j .dynsym -j .rel -j .rela -j .reloc \
		--target=efi-app-x86_64 $(BUILD_DIR)/omniboot_raw.efi $@

$(BUILD_DIR)/omnicore.bin: $(KERNEL_SRCS) | $(BUILD_DIR)
	$(CC_KERN) $(CFLAGS_KERN) $^ -c
	mv *.o $(BUILD_DIR)/
	$(LD_KERN) $(LDFLAGS_KERN) $(BUILD_DIR)/*.o -o $(BUILD_DIR)/omnicore.elf
	objcopy -O binary $(BUILD_DIR)/omnicore.elf $@

uefi-iso: $(BUILD_DIR)/omniboot.efi $(BUILD_DIR)/omnicore.bin
	mkdir -p $(ISO_ROOT)/EFI/BOOT $(ISO_ROOT)/EFI/OMNIOS
	cp $(BUILD_DIR)/omniboot.efi $(ISO_ROOT)/EFI/BOOT/BOOTX64.EFI
	cp $(BUILD_DIR)/omnicore.bin $(ISO_ROOT)/EFI/OMNIOS/OMNICORE.BIN
	xorriso -as mkisofs -e EFI/BOOT/BOOTX64.EFI -no-emul-boot -o $(ISO_IMAGE) $(ISO_ROOT)

$(OVMF_VARS_LOCAL): | $(BUILD_DIR)
	cp $(OVMF_VARS_SRC) $(OVMF_VARS_LOCAL)

verify-qemu: uefi-iso
	chmod +x scripts/run_qemu_verify.sh
	./scripts/run_qemu_verify.sh $(ISO_IMAGE)

qemu: uefi-iso $(OVMF_VARS_LOCAL)
	qemu-system-x86_64 -m 2G \
		-drive if=pflash,format=raw,readonly=on,file=$(OVMF_CODE) \
		-drive if=pflash,format=raw,file=$(OVMF_VARS_LOCAL) \
		-cdrom $(ISO_IMAGE) -boot d -serial stdio

clean:
	rm -rf $(BUILD_DIR)
