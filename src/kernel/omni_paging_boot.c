#include "omni_paging_boot.h"
#include "omni_x86_64_init.h"

#define MSR_IA32_EFER 0xC0000080u
#define EFER_NXE_BIT  (1ULL << 11)

static inline uint64_t rdmsr(uint32_t msr) {
    uint32_t low, high;
    __asm__ volatile("rdmsr" : "=a"(low), "=d"(high) : "c"(msr));
    return ((uint64_t)high << 32) | (uint64_t)low;
}

static inline void wrmsr(uint32_t msr, uint64_t val) {
    uint32_t low = (uint32_t)(val & 0xFFFFFFFFULL);
    uint32_t high = (uint32_t)(val >> 32);
    __asm__ volatile("wrmsr" : : "c"(msr), "a"(low), "d"(high) : "memory");
}

static inline void write_cr3(uint64_t phys_pml4) {
    __asm__ volatile("mov %0, %%cr3" : : "r"(phys_pml4) : "memory");
}

static uint64_t page_align_down(uint64_t addr) {
    return addr & OMNIMMU_PAGE_MASK;
}

static uint64_t page_align_up(uint64_t addr) {
    return (addr + (OMNIMMU_PAGE_SIZE - 1ULL)) & OMNIMMU_PAGE_MASK;
}

static bool map_region(
    OmniAddressSpace *as,
    uint64_t start,
    uint64_t end,
    OmniMemProt prot,
    OmniPageTable *pool,
    size_t pool_count
) {
    if (!as || end <= start) return true;
    uint64_t s = page_align_down(start);
    uint64_t e = page_align_up(end);
    for (uint64_t addr = s; addr < e; addr += OMNIMMU_PAGE_SIZE) {
        if (!omnimmu_map_page(as, addr, addr, prot, false, pool, pool_count)) {
            return false;
        }
    }
    return true;
}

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
) {
    if (!kernel_as) return false;

    if (pmm != NULL) {
        uint64_t pml4_phys = 0ULL;
        if (!omnimmu_as_init_with_pmm(kernel_as, 0u, pmm, &pml4_phys)) {
            return false;
        }
    } else {
        if (!fallback_pool || fallback_pool_count < 4u) return false;
        if (!omnimmu_as_init(kernel_as, 0u, fallback_pool, fallback_pool_count)) {
            return false;
        }
    }

    if (!map_region(kernel_as, 0ULL, identity_limit_bytes, OMNI_PROT_RO, fallback_pool, fallback_pool_count)) {
        return false;
    }
    if (!map_region(kernel_as, kernel_data_start, kernel_data_end, OMNI_PROT_RW, fallback_pool, fallback_pool_count)) {
        return false;
    }
    if (!map_region(kernel_as, kernel_code_start, kernel_code_end, OMNI_PROT_RX, fallback_pool, fallback_pool_count)) {
        return false;
    }

    uint64_t efer = rdmsr(MSR_IA32_EFER);
    if ((efer & EFER_NXE_BIT) == 0ULL) {
        wrmsr(MSR_IA32_EFER, efer | EFER_NXE_BIT);
    }

    write_cr3(kernel_as->cr3_phys);
    kernel_as->tlb_flushes++;
    return true;
}
