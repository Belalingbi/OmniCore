#ifndef OMNIBOOT_INFO_H
#define OMNIBOOT_INFO_H

#include <stdint.h>

#define OMNIBOOT_MAGIC    0x4F4D4E49424F4F54ULL /* "OMNIBOOT" */
#define OMNIBOOT_VERSION  2u
#define OMNIBOOT_HASH_LEN 64u

#define OMNIBOOT_FLAG_SECURE_VERIFIED (1u << 0)
#define OMNIBOOT_FLAG_NX_SUPPORTED    (1u << 1)
#define OMNIBOOT_FLAG_TPM_MEASURED    (1u << 2)
#define OMNIBOOT_FLAG_RECOVERY_MODE   (1u << 3)

typedef struct {
    uint64_t physical_start;
    uint64_t virtual_start;
    uint64_t num_pages;
    uint32_t efi_memory_type;
    uint32_t attributes;
} OmniMemoryDescriptor;

typedef struct {
    uint64_t magic;
    uint32_t version;
    uint32_t kernel_version;
    uint32_t security_flags;
    uint32_t reserved0;
    uint64_t kernel_phys_base;
    uint64_t kernel_size;
    uint64_t kernel_entry_va;
    uint64_t mmap_phys_addr;
    uint64_t mmap_entry_count;
    uint64_t mmap_descriptor_size;
    char     kernel_digest_hex[OMNIBOOT_HASH_LEN + 1];
    char     kernel_hmac_hex[OMNIBOOT_HASH_LEN + 1];
} OmniBootInfo;

#endif /* OMNIBOOT_INFO_H */
