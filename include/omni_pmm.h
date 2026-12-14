#ifndef OMNI_PMM_H
#define OMNI_PMM_H

#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>

#define OMNI_PMM_PAGE_SIZE    4096ULL
#define OMNI_PMM_PAGE_MASK    (~(OMNI_PMM_PAGE_SIZE - 1ULL))
#define OMNI_PMM_MAX_PAGES    4096u
#define OMNI_PMM_BITMAP_WORDS (OMNI_PMM_MAX_PAGES / 64u)

typedef struct {
    uint64_t arena_base;
    uint32_t total_pages;
    uint32_t free_pages;
    uint64_t bitmap[OMNI_PMM_BITMAP_WORDS]; /* 1 = free, 0 = allocated/reserved */
    uint32_t alloc_hint;
    uint64_t double_free_attempts;
} OmniPmmAllocator;

bool omni_pmm_init(OmniPmmAllocator *pmm, uint64_t arena_base, uint32_t total_pages);
bool omni_pmm_mark_region(OmniPmmAllocator *pmm, uint64_t phys_start, uint64_t size_bytes, bool free_state);
bool omni_pmm_alloc_page(OmniPmmAllocator *pmm, uint64_t *out_phys_addr);
bool omni_pmm_free_page(OmniPmmAllocator *pmm, uint64_t phys_addr);

#endif /* OMNI_PMM_H */
