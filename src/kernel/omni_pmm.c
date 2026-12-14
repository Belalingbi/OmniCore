#include "omni_pmm.h"
#include "omni_freestanding.h"

static inline bool is_page_aligned(uint64_t addr) {
    return (addr & (OMNI_PMM_PAGE_SIZE - 1ULL)) == 0ULL;
}

static inline bool bit_test(const uint64_t *bm, uint32_t idx) {
    return ((bm[idx / 64u] >> (idx % 64u)) & 1ULL) != 0ULL;
}

static inline void bit_set(uint64_t *bm, uint32_t idx) {
    bm[idx / 64u] |= (1ULL << (idx % 64u));
}

static inline void bit_clear(uint64_t *bm, uint32_t idx) {
    bm[idx / 64u] &= ~(1ULL << (idx % 64u));
}

bool omni_pmm_init(OmniPmmAllocator *pmm, uint64_t arena_base, uint32_t total_pages) {
    if (!pmm || !is_page_aligned(arena_base)) return false;
    if (total_pages == 0u || total_pages > OMNI_PMM_MAX_PAGES) return false;

    uint64_t arena_bytes = (uint64_t)total_pages * OMNI_PMM_PAGE_SIZE;
    if (arena_base > UINT64_MAX - arena_bytes) return false;

    memset(pmm, 0, sizeof(*pmm));
    pmm->arena_base = arena_base;
    pmm->total_pages = total_pages;
    pmm->free_pages = 0u;
    pmm->alloc_hint = 0u;
    pmm->double_free_attempts = 0ULL;
    return true;
}

bool omni_pmm_mark_region(OmniPmmAllocator *pmm, uint64_t phys_start, uint64_t size_bytes, bool free_state) {
    if (!pmm || size_bytes == 0ULL) return false;
    if (!is_page_aligned(phys_start)) return false;
    if (phys_start > UINT64_MAX - size_bytes) return false;

    uint64_t arena_end = pmm->arena_base + ((uint64_t)pmm->total_pages * OMNI_PMM_PAGE_SIZE);
    uint64_t reg_end   = phys_start + size_bytes;
    if (phys_start < pmm->arena_base || reg_end > arena_end) {
        return false;
    }

    uint32_t first_page = (uint32_t)((phys_start - pmm->arena_base) / OMNI_PMM_PAGE_SIZE);
    uint64_t rounded_pages = (size_bytes + OMNI_PMM_PAGE_SIZE - 1ULL) / OMNI_PMM_PAGE_SIZE;
    if (rounded_pages > pmm->total_pages || first_page > (pmm->total_pages - (uint32_t)rounded_pages)) {
        return false;
    }
    uint32_t page_count = (uint32_t)rounded_pages;

    for (uint32_t i = 0u; i < page_count; i++) {
        uint32_t idx = first_page + i;
        bool currently_free = bit_test(pmm->bitmap, idx);
        if (free_state && !currently_free) {
            bit_set(pmm->bitmap, idx);
            pmm->free_pages++;
        } else if (!free_state && currently_free) {
            bit_clear(pmm->bitmap, idx);
            if (pmm->free_pages > 0u) {
                pmm->free_pages--;
            }
        }
    }

    return true;
}

bool omni_pmm_alloc_page(OmniPmmAllocator *pmm, uint64_t *out_phys_addr) {
    if (!pmm || !out_phys_addr || pmm->free_pages == 0u) {
        return false;
    }

    for (uint32_t offset = 0u; offset < pmm->total_pages; offset++) {
        uint32_t idx = (pmm->alloc_hint + offset) % pmm->total_pages;
        if (bit_test(pmm->bitmap, idx)) {
            bit_clear(pmm->bitmap, idx);
            pmm->free_pages--;
            pmm->alloc_hint = (idx + 1u) % pmm->total_pages;
            *out_phys_addr = pmm->arena_base + ((uint64_t)idx * OMNI_PMM_PAGE_SIZE);
            return true;
        }
    }

    return false;
}

bool omni_pmm_free_page(OmniPmmAllocator *pmm, uint64_t phys_addr) {
    if (!pmm || !is_page_aligned(phys_addr)) return false;

    uint64_t arena_end = pmm->arena_base + ((uint64_t)pmm->total_pages * OMNI_PMM_PAGE_SIZE);
    if (phys_addr < pmm->arena_base || phys_addr >= arena_end) {
        return false;
    }

    uint32_t idx = (uint32_t)((phys_addr - pmm->arena_base) / OMNI_PMM_PAGE_SIZE);
    if (bit_test(pmm->bitmap, idx)) {
        pmm->double_free_attempts++;
        return false;
    }

    bit_set(pmm->bitmap, idx);
    pmm->free_pages++;
    if (idx < pmm->alloc_hint) {
        pmm->alloc_hint = idx;
    }
    return true;
}
