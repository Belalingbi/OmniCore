#ifndef OMNI_PAGING_BOOT_H
#define OMNI_PAGING_BOOT_H

#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>
#include "omnimmu_paging.h"

bool omni_kernel_paging_init(
    OmniAddressSpace *kernel_as,
    OmniPmmAllocator *pmm,
    OmniPageTable *fallback_pool,
    size_t fallback_pool_count,
    uint64_t identity_limit_bytes,
    uint64_t kernel_code_start,
    uint64_t kernel_code_end,
    uint64_t kernel_data_start,
    uint64_t kernel_data_end
);

#endif /* OMNI_PAGING_BOOT_H */
