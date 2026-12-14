#include "omnimmu_paging.h"
#include "omni_freestanding.h"

static inline uint64_t pml4_index(uint64_t va) { return (va >> 39) & 0x1FFULL; }
static inline uint64_t pdpt_index(uint64_t va) { return (va >> 30) & 0x1FFULL; }
static inline uint64_t pd_index(uint64_t va)   { return (va >> 21) & 0x1FFULL; }
static inline uint64_t pt_index(uint64_t va)   { return (va >> 12) & 0x1FFULL; }

static bool is_page_aligned(uint64_t addr) {
    return (addr & (OMNIMMU_PAGE_SIZE - 1ULL)) == 0ULL;
}

/* Enforce W^X strictly: never writable and executable simultaneously */
static bool validate_wx_prot(OmniAddressSpace *as, OmniMemProt prot) {
    bool writable   = (prot & OMNI_PROT_RW) != 0;
    bool executable = (prot & OMNI_PROT_RX) != 0;
    if (writable && executable) {
        if (as) {
            as->wx_violations++;
        }
        return false;
    }
    return true;
}

static uint64_t prot_to_pte_flags(OmniMemProt prot, bool user_accessible) {
    uint64_t flags = PTE_PRESENT;
    if (user_accessible) {
        flags |= PTE_USER;
    }
    if ((prot & OMNI_PROT_RW) != 0) {
        flags |= PTE_RW | PTE_NX;
    } else if ((prot & OMNI_PROT_RX) != 0) {
        flags &= ~PTE_NX;
    } else if ((prot & OMNI_PROT_RO) != 0) {
        flags |= PTE_NX;
    } else {
        flags = PTE_NX;
    }
    return flags;
}

static OmniPageTable *alloc_zero_pt(
    OmniAddressSpace *as,
    OmniPageTable *pool,
    size_t pool_count
) {
    if (as && as->pmm) {
        uint64_t phys = 0ULL;
        if (!omni_pmm_alloc_page(as->pmm, &phys)) {
            return NULL;
        }
        OmniPageTable *pt = (OmniPageTable *)(uintptr_t)phys;
        memset(pt, 0, sizeof(*pt));
        return pt;
    }

    if (!as || !pool || as->pool_cursor >= pool_count) {
        return NULL;
    }
    OmniPageTable *pt = &pool[as->pool_cursor];
    as->pool_cursor++;
    memset(pt, 0, sizeof(*pt));
    return pt;
}

static OmniPageTable *walk_or_create_pt(
    OmniAddressSpace *as,
    uint64_t va,
    bool user_accessible,
    OmniPageTable *pool,
    size_t pool_count
) {
    if (!as || !as->pml4) return NULL;

    uint64_t intermediate_flags = PTE_PRESENT | PTE_RW | (user_accessible ? PTE_USER : 0ULL);

    uint64_t *pml4e = &as->pml4->entries[pml4_index(va)];
    OmniPageTable *pdpt = NULL;
    if ((*pml4e & PTE_PRESENT) == 0ULL) {
        pdpt = alloc_zero_pt(as, pool, pool_count);
        if (!pdpt) return NULL;
        *pml4e = (((uint64_t)(uintptr_t)pdpt) & PTE_PHYS_ADDR_MASK) | intermediate_flags;
    } else {
        /* Never grant PTE_USER on an existing kernel-only hierarchy unless explicitly requested */
        if (user_accessible && ((*pml4e & PTE_USER) == 0ULL)) {
            as->security_violations++;
            return NULL;
        }
        pdpt = (OmniPageTable *)(uintptr_t)(*pml4e & PTE_PHYS_ADDR_MASK);
    }

    uint64_t *pdpte = &pdpt->entries[pdpt_index(va)];
    OmniPageTable *pd = NULL;
    if ((*pdpte & PTE_PRESENT) == 0ULL) {
        pd = alloc_zero_pt(as, pool, pool_count);
        if (!pd) return NULL;
        *pdpte = (((uint64_t)(uintptr_t)pd) & PTE_PHYS_ADDR_MASK) | intermediate_flags;
    } else {
        if (user_accessible && ((*pdpte & PTE_USER) == 0ULL)) {
            as->security_violations++;
            return NULL;
        }
        pd = (OmniPageTable *)(uintptr_t)(*pdpte & PTE_PHYS_ADDR_MASK);
    }

    uint64_t *pde = &pd->entries[pd_index(va)];
    OmniPageTable *pt = NULL;
    if ((*pde & PTE_PRESENT) == 0ULL) {
        pt = alloc_zero_pt(as, pool, pool_count);
        if (!pt) return NULL;
        *pde = (((uint64_t)(uintptr_t)pt) & PTE_PHYS_ADDR_MASK) | intermediate_flags;
    } else {
        if (user_accessible && ((*pde & PTE_USER) == 0ULL)) {
            as->security_violations++;
            return NULL;
        }
        pt = (OmniPageTable *)(uintptr_t)(*pde & PTE_PHYS_ADDR_MASK);
    }

    return pt;
}

static OmniPageTable *walk_existing_pt(const OmniAddressSpace *as, uint64_t va) {
    if (!as || !as->pml4) return NULL;

    uint64_t pml4e = as->pml4->entries[pml4_index(va)];
    if ((pml4e & PTE_PRESENT) == 0ULL) return NULL;
    const OmniPageTable *pdpt = (const OmniPageTable *)(uintptr_t)(pml4e & PTE_PHYS_ADDR_MASK);

    uint64_t pdpte = pdpt->entries[pdpt_index(va)];
    if ((pdpte & PTE_PRESENT) == 0ULL) return NULL;
    const OmniPageTable *pd = (const OmniPageTable *)(uintptr_t)(pdpte & PTE_PHYS_ADDR_MASK);

    uint64_t pde = pd->entries[pd_index(va)];
    if ((pde & PTE_PRESENT) == 0ULL) return NULL;
    return (OmniPageTable *)(uintptr_t)(pde & PTE_PHYS_ADDR_MASK);
}

static void tlb_invalidate_page(OmniAddressSpace *as, uint64_t va) {
#if defined(OMNI_KERNEL_BARE_METAL)
    __asm__ volatile("invlpg (%0)" : : "r"(va) : "memory");
#else
    (void)va;
#endif
    if (as) {
        as->tlb_flushes++;
    }
}

bool omnimmu_as_init(OmniAddressSpace *as, uint32_t asid, OmniPageTable *pml4_pool, size_t pool_count) {
    if (!as || !pml4_pool || pool_count == 0u) return false;
    if (!is_page_aligned((uint64_t)(uintptr_t)pml4_pool)) return false;
    memset(as, 0, sizeof(*as));
    as->asid = asid;
    as->pmm = NULL;
    as->pml4 = &pml4_pool[0];
    as->pool_cursor = 1u;
    memset(as->pml4, 0, sizeof(*as->pml4));
    as->cr3_phys = ((uint64_t)(uintptr_t)as->pml4) & PTE_PHYS_ADDR_MASK;
    return true;
}

bool omnimmu_as_init_with_pmm(
    OmniAddressSpace *as,
    uint32_t asid,
    OmniPmmAllocator *pmm,
    uint64_t *out_pml4_phys
) {
    uint64_t pml4_phys = 0ULL;
    if (!as || !pmm) return false;
    if (!omni_pmm_alloc_page(pmm, &pml4_phys)) return false;

    memset(as, 0, sizeof(*as));
    as->asid = asid;
    as->pmm = pmm;
    as->pool_cursor = 0u;
    as->pml4 = (OmniPageTable *)(uintptr_t)pml4_phys;
    memset(as->pml4, 0, sizeof(*as->pml4));
    as->cr3_phys = pml4_phys & PTE_PHYS_ADDR_MASK;
    if (out_pml4_phys) {
        *out_pml4_phys = as->cr3_phys;
    }
    return true;
}

bool omnimmu_map_page(
    OmniAddressSpace *as,
    uint64_t va,
    uint64_t pa,
    OmniMemProt prot,
    bool user_accessible,
    OmniPageTable *pool,
    size_t pool_count
) {
    if (!as || !is_page_aligned(va) || !is_page_aligned(pa)) return false;
    if (!omni_is_canonical_addr(va)) {
        as->security_violations++;
        return false;
    }
    if (user_accessible && !omni_is_canonical_user_addr(va)) {
        as->security_violations++;
        return false;
    }
    if (!validate_wx_prot(as, prot)) return false;

    OmniPageTable *pt = walk_or_create_pt(as, va, user_accessible, pool, pool_count);
    if (!pt) return false;

    uint64_t flags = prot_to_pte_flags(prot, user_accessible);
    pt->entries[pt_index(va)] = (pa & PTE_PHYS_ADDR_MASK) | flags;
    tlb_invalidate_page(as, va);
    return true;
}

bool omnimmu_unmap_page(OmniAddressSpace *as, uint64_t va) {
    if (!as || !is_page_aligned(va) || !omni_is_canonical_addr(va)) return false;
    OmniPageTable *pt = walk_existing_pt(as, va);
    if (!pt) return false;

    pt->entries[pt_index(va)] = PTE_NX;
    tlb_invalidate_page(as, va);
    return true;
}

bool omnimmu_translate(const OmniAddressSpace *as, uint64_t va, uint64_t *out_pa, uint64_t *out_flags) {
    if (!as || !omni_is_canonical_addr(va)) return false;
    OmniPageTable *pt = walk_existing_pt(as, va);
    if (!pt) return false;

    uint64_t pte = pt->entries[pt_index(va)];
    if ((pte & PTE_PRESENT) == 0ULL) return false;

    uint64_t page_offset = va & (OMNIMMU_PAGE_SIZE - 1ULL);
    if (out_pa) {
        *out_pa = (pte & PTE_PHYS_ADDR_MASK) | page_offset;
    }
    if (out_flags) {
        *out_flags = pte & ~PTE_PHYS_ADDR_MASK;
    }
    return true;
}

bool omnimmu_verify_user_range(const OmniAddressSpace *as, uint64_t va, size_t len, bool write_required) {
    if (!as || len == 0u) return false;
    uint64_t end_va = 0ULL;
    if (omni_add_overflow_u64(va, (uint64_t)len, &end_va)) return false;
    if (!omni_is_canonical_user_addr(va) || !omni_is_canonical_user_addr(end_va - 1ULL)) {
        return false;
    }

    uint64_t cur = va & OMNIMMU_PAGE_MASK;
    uint64_t last_page = (end_va - 1ULL) & OMNIMMU_PAGE_MASK;
    for (;;) {
        uint64_t flags = 0ULL;
        if (!omnimmu_translate(as, cur, NULL, &flags)) {
            return false;
        }
        if ((flags & PTE_USER) == 0ULL) {
            return false;
        }
        if (write_required && ((flags & PTE_RW) == 0ULL)) {
            return false;
        }
        if (cur == last_page) break;
        cur += OMNIMMU_PAGE_SIZE;
    }
    return true;
}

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
) {
    if (!src_as || !dst_as || size_bytes == 0u) return false;
    if (!is_page_aligned(src_va) || !is_page_aligned(dst_va)) return false;
    if ((size_bytes % (size_t)OMNIMMU_PAGE_SIZE) != 0u) return false;
    if (!validate_wx_prot(dst_as, dst_prot)) return false;

    uint64_t dummy_end = 0ULL;
    if (omni_add_overflow_u64(src_va, (uint64_t)size_bytes, &dummy_end) ||
        omni_add_overflow_u64(dst_va, (uint64_t)size_bytes, &dummy_end)) {
        return false;
    }

    size_t pages = size_bytes / (size_t)OMNIMMU_PAGE_SIZE;
    for (size_t i = 0; i < pages; i++) {
        uint64_t cur_src_va = src_va + (uint64_t)i * OMNIMMU_PAGE_SIZE;
        uint64_t cur_dst_va = dst_va + (uint64_t)i * OMNIMMU_PAGE_SIZE;
        uint64_t pa = 0ULL;

        if (!omnimmu_translate(src_as, cur_src_va, &pa, NULL)) {
            return false;
        }
        if (!omnimmu_map_page(dst_as, cur_dst_va, pa & PTE_PHYS_ADDR_MASK, dst_prot, user_accessible, pool, pool_count)) {
            return false;
        }
    }
    return true;
}

void omnimmu_switch_address_space(OmniAddressSpace *as, uint64_t *simulated_cr3) {
    if (!as) return;
#if defined(OMNI_KERNEL_BARE_METAL)
    __asm__ volatile("mov %0, %%cr3" : : "r"(as->cr3_phys) : "memory");
#endif
    if (simulated_cr3) {
        *simulated_cr3 = as->cr3_phys;
    }
    as->tlb_flushes++;
}
