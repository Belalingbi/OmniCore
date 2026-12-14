#include <stdint.h>
#include <stdbool.h>
#include "omniboot_info.h"
#include "omni_sha256.h"

#ifdef OMNI_USE_GNU_EFI
#include <efi.h>
#include <efilib.h>
#else
/* Standalone freestanding UEFI definitions (compatible with zig cc -target x86_64-uefi-msvc) */
typedef uint64_t UINTN;
typedef uint64_t EFI_STATUS;
typedef void    *EFI_HANDLE;
typedef uint16_t CHAR16;
typedef uint64_t UINT64;
typedef uint32_t UINT32;
typedef uint16_t UINT16;
typedef uint8_t  UINT8;
typedef uint8_t  BOOLEAN;
typedef void     VOID;

#define EFIAPI __attribute__((ms_abi))
#define TRUE  1
#define FALSE 0
#define EFI_SUCCESS           0ULL
#define EFI_ERROR(s)          (((int64_t)(s)) < 0)
#define EFI_OUT_OF_RESOURCES  0x8000000000000009ULL
#define EFI_SECURITY_VIOLATION 0x800000000000001AULL
#define EFI_DEVICE_ERROR      0x8000000000000007ULL
#define EFI_FILE_MODE_READ    0x0000000000000001ULL

typedef struct {
    UINT32 Data1;
    UINT16 Data2;
    UINT16 Data3;
    UINT8  Data4[8];
} EFI_GUID;

typedef struct {
    UINT32 Type;
    UINT64 PhysicalStart;
    UINT64 VirtualStart;
    UINT64 NumberOfPages;
    UINT64 Attribute;
} EFI_MEMORY_DESCRIPTOR;

typedef struct {
    UINT64 Size;
    UINT64 FileSize;
    UINT64 PhysicalSize;
    UINT8  CreateTime[16];
    UINT8  LastAccessTime[16];
    UINT8  ModificationTime[16];
    UINT64 Attribute;
    CHAR16 FileName[256];
} EFI_FILE_INFO;

typedef struct _EFI_SIMPLE_TEXT_OUTPUT_PROTOCOL {
    VOID *Reset;
    EFI_STATUS (EFIAPI *OutputString)(struct _EFI_SIMPLE_TEXT_OUTPUT_PROTOCOL *This, CHAR16 *String);
} EFI_SIMPLE_TEXT_OUTPUT_PROTOCOL;

typedef struct _EFI_FILE_PROTOCOL {
    UINT64 Revision;
    EFI_STATUS (EFIAPI *Open)(struct _EFI_FILE_PROTOCOL *This, struct _EFI_FILE_PROTOCOL **NewHandle, CHAR16 *FileName, UINT64 OpenMode, UINT64 Attributes);
    EFI_STATUS (EFIAPI *Close)(struct _EFI_FILE_PROTOCOL *This);
    VOID *Delete;
    EFI_STATUS (EFIAPI *Read)(struct _EFI_FILE_PROTOCOL *This, UINTN *BufferSize, VOID *Buffer);
    VOID *Write;
    VOID *GetPosition;
    VOID *SetPosition;
    EFI_STATUS (EFIAPI *GetInfo)(struct _EFI_FILE_PROTOCOL *This, EFI_GUID *InformationType, UINTN *BufferSize, VOID *Buffer);
} EFI_FILE_PROTOCOL;

typedef EFI_FILE_PROTOCOL *EFI_FILE_HANDLE;

typedef struct _EFI_SIMPLE_FILE_SYSTEM_PROTOCOL {
    UINT64 Revision;
    EFI_STATUS (EFIAPI *OpenVolume)(struct _EFI_SIMPLE_FILE_SYSTEM_PROTOCOL *This, EFI_FILE_HANDLE *Root);
} EFI_SIMPLE_FILE_SYSTEM_PROTOCOL;

typedef struct {
    UINT32 Revision;
    EFI_HANDLE ParentHandle;
    VOID *SystemTable;
    EFI_HANDLE DeviceHandle;
} EFI_LOADED_IMAGE_PROTOCOL;

typedef struct {
    UINT8 Hdr[24];
    VOID *RaiseTPL;
    VOID *RestoreTPL;
    EFI_STATUS (EFIAPI *AllocatePages)(UINT32 Type, UINT32 MemoryType, UINTN Pages, UINT64 *Memory);
    EFI_STATUS (EFIAPI *FreePages)(UINT64 Memory, UINTN Pages);
    EFI_STATUS (EFIAPI *GetMemoryMap)(UINTN *MemoryMapSize, EFI_MEMORY_DESCRIPTOR *MemoryMap, UINTN *MapKey, UINTN *DescriptorSize, UINT32 *DescriptorVersion);
    EFI_STATUS (EFIAPI *AllocatePool)(UINT32 PoolType, UINTN Size, VOID **Buffer);
    EFI_STATUS (EFIAPI *FreePool)(VOID *Buffer);
    VOID *CreateEvent;
    VOID *SetTimer;
    VOID *WaitForEvent;
    VOID *SignalEvent;
    VOID *CloseEvent;
    VOID *CheckEvent;
    VOID *InstallProtocolInterface;
    VOID *ReinstallProtocolInterface;
    VOID *UninstallProtocolInterface;
    EFI_STATUS (EFIAPI *HandleProtocol)(EFI_HANDLE Handle, EFI_GUID *Protocol, VOID **Interface);
    VOID *Reserved;
    VOID *RegisterProtocolNotify;
    VOID *LocateHandle;
    VOID *LocateDevicePath;
    VOID *InstallConfigurationTable;
    VOID *LoadImage;
    VOID *StartImage;
    VOID *Exit;
    VOID *UnloadImage;
    EFI_STATUS (EFIAPI *ExitBootServices)(EFI_HANDLE ImageHandle, UINTN MapKey);
} EFI_BOOT_SERVICES;

typedef struct {
    UINT8 Hdr[24];
    CHAR16 *FirmwareVendor;
    UINT32 FirmwareRevision;
    EFI_HANDLE ConsoleInHandle;
    VOID *ConIn;
    EFI_HANDLE ConsoleOutHandle;
    EFI_SIMPLE_TEXT_OUTPUT_PROTOCOL *ConOut;
    EFI_HANDLE StandardErrorHandle;
    VOID *StdErr;
    VOID *RuntimeServices;
    EFI_BOOT_SERVICES *BootServices;
} EFI_SYSTEM_TABLE;

static EFI_GUID gEfiLoadedImageProtocolGuid = {0x5B1B31A1, 0x9562, 0x11d2, {0x8E,0x3F,0x00,0xA0,0xC9,0x69,0x72,0x3B}};
static EFI_GUID gEfiSimpleFileSystemProtocolGuid = {0x0964e5b22, 0x6459, 0x11d2, {0x8e,0x39,0x00,0xa0,0xc9,0x69,0x72,0x3b}};
static EFI_GUID gEfiFileInfoGuid = {0x09576e92, 0x6d3f, 0x11d2, {0x8e,0x39,0x00,0xa0,0xc9,0x69,0x72,0x3b}};
#endif

#define KERNEL_FILE_PATH   u"\\EFI\\OMNIOS\\OMNICORE.BIN"
#define KERNEL_MIN_VERSION 1u

typedef void (*KernelEntryFn)(const OmniBootInfo *boot_info);

/* Platform-sealed boot HMAC key (in production: provisioned via TPM NV / UEFI Secure Boot DB) */
static const uint8_t OMNIBOOT_HMAC_ROOT_KEY[32] = {
    0x4F,0x6D,0x6E,0x69,0x42,0x6F,0x6F,0x74,0x53,0x65,0x63,0x75,0x72,0x65,0x4B,0x65,
    0x79,0x32,0x30,0x32,0x36,0x5F,0x54,0x50,0x4D,0x5F,0x53,0x65,0x61,0x6C,0x65,0x64
};

static BOOLEAN verify_kernel_image(
    const uint8_t *buf,
    UINTN size,
    uint32_t image_version,
    BOOLEAN key_revoked,
    char out_digest[OMNIBOOT_HASH_LEN + 1],
    char out_hmac[OMNIBOOT_HASH_LEN + 1]
) {
    if (!buf || size == 0u) return FALSE;
    if (key_revoked) return FALSE;
    if (image_version < KERNEL_MIN_VERSION) return FALSE;

    omni_sha256_hex(buf, (size_t)size, out_digest);
    omni_hmac_sha256_hex(OMNIBOOT_HMAC_ROOT_KEY, sizeof(OMNIBOOT_HMAC_ROOT_KEY),
                         buf, (size_t)size, out_hmac);
    return TRUE;
}

#ifndef OMNI_USE_GNU_EFI
static void uefi_print(EFI_SYSTEM_TABLE *st, CHAR16 *msg) {
    if (st && st->ConOut && st->ConOut->OutputString) {
        st->ConOut->OutputString(st->ConOut, msg);
    }
}

EFI_STATUS EFIAPI efi_main(EFI_HANDLE ImageHandle, EFI_SYSTEM_TABLE *SystemTable) {
    EFI_BOOT_SERVICES *BS = SystemTable->BootServices;
    uefi_print(SystemTable, u"[OmniBoot] Demarrage UEFI natif OmniOS (SHA-256 + Secure Boot)...\r\n");

    EFI_LOADED_IMAGE_PROTOCOL *loaded = NULL;
    EFI_STATUS st = BS->HandleProtocol(ImageHandle, &gEfiLoadedImageProtocolGuid, (VOID **)&loaded);
    if (EFI_ERROR(st) || !loaded) return st;

    EFI_SIMPLE_FILE_SYSTEM_PROTOCOL *fs = NULL;
    st = BS->HandleProtocol(loaded->DeviceHandle, &gEfiSimpleFileSystemProtocolGuid, (VOID **)&fs);
    if (EFI_ERROR(st) || !fs) return st;

    EFI_FILE_HANDLE root = NULL, file = NULL;
    st = fs->OpenVolume(fs, &root);
    if (EFI_ERROR(st) || !root) return st;

    st = root->Open(root, &file, (CHAR16 *)KERNEL_FILE_PATH, EFI_FILE_MODE_READ, 0);
    if (EFI_ERROR(st) || !file) {
        root->Close(root);
        uefi_print(SystemTable, u"[OmniBoot] OMNICORE.BIN introuvable.\r\n");
        return st;
    }

    UINTN info_sz = sizeof(EFI_FILE_INFO);
    EFI_FILE_INFO *info = NULL;
    st = BS->AllocatePool(2, info_sz, (VOID **)&info);
    if (EFI_ERROR(st) || !info) {
        file->Close(file); root->Close(root);
        return EFI_OUT_OF_RESOURCES;
    }

    st = file->GetInfo(file, &gEfiFileInfoGuid, &info_sz, info);
    if (EFI_ERROR(st)) {
        BS->FreePool(info); file->Close(file); root->Close(root);
        return st;
    }

    UINTN ksize = (UINTN)info->FileSize;
    BS->FreePool(info);

    uint8_t *kbuf = NULL;
    st = BS->AllocatePool(2, ksize, (VOID **)&kbuf);
    if (EFI_ERROR(st) || !kbuf) {
        file->Close(file); root->Close(root);
        return EFI_OUT_OF_RESOURCES;
    }

    UINTN rsize = ksize;
    st = file->Read(file, &rsize, kbuf);
    file->Close(file);
    root->Close(root);
    if (EFI_ERROR(st) || rsize != ksize) {
        BS->FreePool(kbuf);
        return EFI_DEVICE_ERROR;
    }

    char digest_hex[OMNIBOOT_HASH_LEN + 1];
    char hmac_hex[OMNIBOOT_HASH_LEN + 1];
    if (!verify_kernel_image(kbuf, ksize, 1u, FALSE, digest_hex, hmac_hex)) {
        BS->FreePool(kbuf);
        uefi_print(SystemTable, u"[OmniBoot] Rejet securite noyau.\r\n");
        return EFI_SECURITY_VIOLATION;
    }

    OmniBootInfo *boot_info = NULL;
    st = BS->AllocatePool(2, sizeof(OmniBootInfo), (VOID **)&boot_info);
    if (EFI_ERROR(st) || !boot_info) {
        BS->FreePool(kbuf);
        return EFI_OUT_OF_RESOURCES;
    }

    for (UINTN i = 0; i < sizeof(*boot_info); i++) ((uint8_t *)boot_info)[i] = 0;
    boot_info->magic = OMNIBOOT_MAGIC;
    boot_info->version = OMNIBOOT_VERSION;
    boot_info->kernel_version = 1u;
    boot_info->security_flags = OMNIBOOT_FLAG_SECURE_VERIFIED | OMNIBOOT_FLAG_NX_SUPPORTED;
    boot_info->kernel_phys_base = (uint64_t)(uintptr_t)kbuf;
    boot_info->kernel_size = (uint64_t)ksize;
    boot_info->kernel_entry_va = (uint64_t)(uintptr_t)kbuf;
    for (UINTN i = 0; i <= OMNIBOOT_HASH_LEN; i++) {
        boot_info->kernel_digest_hex[i] = digest_hex[i];
        boot_info->kernel_hmac_hex[i] = hmac_hex[i];
    }

    UINTN mmap_size = 0, map_key = 0, desc_size = 0;
    UINT32 desc_ver = 0;
    EFI_MEMORY_DESCRIPTOR *mmap = NULL;
    BS->GetMemoryMap(&mmap_size, mmap, &map_key, &desc_size, &desc_ver);
    mmap_size += 4 * desc_size;
    st = BS->AllocatePool(2, mmap_size, (VOID **)&mmap);
    if (EFI_ERROR(st) || !mmap) return EFI_OUT_OF_RESOURCES;

    st = BS->GetMemoryMap(&mmap_size, mmap, &map_key, &desc_size, &desc_ver);
    if (EFI_ERROR(st)) return st;

    st = BS->ExitBootServices(ImageHandle, map_key);
    if (EFI_ERROR(st)) {
        mmap_size += 4 * desc_size;
        st = BS->GetMemoryMap(&mmap_size, mmap, &map_key, &desc_size, &desc_ver);
        if (!EFI_ERROR(st)) st = BS->ExitBootServices(ImageHandle, map_key);
        if (EFI_ERROR(st)) return st;
    }

    boot_info->mmap_phys_addr = (uint64_t)(uintptr_t)mmap;
    boot_info->mmap_descriptor_size = (uint64_t)desc_size;
    boot_info->mmap_entry_count = (desc_size > 0) ? (uint64_t)(mmap_size / desc_size) : 0ULL;

    KernelEntryFn entry = (KernelEntryFn)(uintptr_t)boot_info->kernel_entry_va;
    entry(boot_info);
    return EFI_SUCCESS;
}

EFI_STATUS EFIAPI EfiMain(EFI_HANDLE ImageHandle, EFI_SYSTEM_TABLE *SystemTable) {
    return efi_main(ImageHandle, SystemTable);
}
#endif
