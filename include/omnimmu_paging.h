#ifndef OMNIMMU_PAGING_H
#define OMNIMMU_PAGING_H

#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>
#include "omni_types.h"
#include "omni_pmm.h"

#define OMNIMMU_PAGE_SIZE       OMNI_PAGE_SIZE
#define OMNIMMU_PAGE_MASK       OMNI_PAGE_MASK
#define OMNIMMU_PT_ENTRIES      512ULL

#define PTE_PRESENT             (1ULL << 0)
#define PTE_RW                  (1ULL << 1)
#define PTE_USER                (1ULL << 2)
#define PTE_PWT                 (1ULL << 3)
#define PTE_PCD                 (1ULL << 4)
#define PTE_ACCESSED            (1ULL << 5)
#define PTE_DIRTY               (1ULL << 6)
#define PTE_NX                  (1ULL << 63)

#define PTE_PHYS_ADDR_MASK      0x000FFFFFFFFFF000ULL

typedef enum {
    OMNI_PROT_NONE = 0,
    OMNI_PROT_RO   = 1 << 0,
    OMNI_PROT_RW   = 1 << 1,
    OMNI_PROT_RX   = 1 << 2
} OmniMemProt;

typedef struct __attribute__((aligned(4096))) {
    uint64_t entries[OMNIMMU_PT_ENTRIES];
} OmniPageTable;

typedef struct {
    uint32_t asid;
    OmniPageTable *pml4;
    OmniPmmAllocator *pmm;
    size_t pool_cursor;     /* Per-address-space cursor (reentrant, zero wrap-around corruption) */
    uint64_t cr3_phys;
    uint64_t tlb_flushes;
    uint64_t wx_violations;
    uint64_t security_violations;
} OmniAddressSpace;

bool omnimmu_as_init(OmniAddressSpace *as, uint32_t asid, OmniPageTable *pml4_pool, size_t pool_count);
bool omnimmu_as_init_with_pmm(OmniAddressSpace *as, uint32_t asid, OmniPmmAllocator *pmm, uint64_t *out_pml4_phys);

bool omnimmu_map_page(
    OmniAddressSpace *as,
    uint64_t va,
    uint64_t pa,
    OmniMemProt prot,
    bool user_accessible,
    OmniPageTable *pool,
    size_t pool_count
);
bool omnimmu_unmap_page(OmniAddressSpace *as, uint64_t va);
bool omnimmu_translate(const OmniAddressSpace *as, uint64_t va, uint64_t *out_pa, uint64_t *out_flags);
bool omnimmu_verify_user_range(const OmniAddressSpace *as, uint64_t va, size_t len, bool write_required);

bool omnimmu_map_shared_zero_copy(
    OmniAddressSpace *src_as,
    uint64_t src_va,
    OmniAddressSpace *dst_as,
    uint64_t dst_va,
    size_t size_bytes,
    OmniMemProt dst_prot,
    bool user_accessible,
    OmniPageTable *pool,
    size_t pool_count
);
void omnimmu_switch_address_space(OmniAddressSpace *as, uint64_t *simulated_cr3);

#endif /* OMNIMMU_PAGING_H */
