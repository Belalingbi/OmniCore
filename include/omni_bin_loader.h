#ifndef OMNI_BIN_LOADER_H
#define OMNI_BIN_LOADER_H

#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>
#include "omni_types.h"
#include "omnimmu_paging.h"

#define OMNI_LOADER_MAX_SEGMENTS 32
#define OMNI_LOADER_MAX_INTERP   128

typedef enum {
    OMNI_BIN_UNKNOWN = 0,
    OMNI_BIN_ELF64,
    OMNI_BIN_PE64,
    OMNI_BIN_MACH_O64,
    OMNI_BIN_APK_ZIP
} OmniBinaryKind;

typedef struct {
    uint64_t vaddr;
    uint64_t paddr;
    uint64_t mem_size;
    uint64_t file_size;
    OmniMemProt prot;
    char label[32];
} OmniLoadedSegment;

typedef struct {
    OmniBinaryKind kind;
    OmniPersonality personality;
    uint64_t entry_point;
    bool has_interpreter;
    char interpreter[OMNI_LOADER_MAX_INTERP];
    bool relocations_required;
    bool pie_or_aslr_capable;
    bool wx_validated;
    OmniLoadedSegment segments[OMNI_LOADER_MAX_SEGMENTS];
    size_t segment_count;
} OmniLoadedImage;

OmniBinaryKind omni_detect_binary_kind(const uint8_t *buf, size_t size);
const char *omni_binary_kind_name(OmniBinaryKind kind);

bool omni_load_elf64_image(
    const uint8_t *buf,
    size_t size,
    uint64_t phys_arena_base,
    OmniAddressSpace *as,
    OmniPageTable *pt_pool,
    size_t pt_pool_count,
    OmniLoadedImage *out_img
);

bool omni_load_pe64_image(
    const uint8_t *buf,
    size_t size,
    uint64_t phys_arena_base,
    OmniAddressSpace *as,
    OmniPageTable *pt_pool,
    size_t pt_pool_count,
    OmniLoadedImage *out_img
);

bool omni_load_macho64_image(
    const uint8_t *buf,
    size_t size,
    uint64_t phys_arena_base,
    OmniAddressSpace *as,
    OmniPageTable *pt_pool,
    size_t pt_pool_count,
    OmniLoadedImage *out_img
);

bool omni_load_apk_image(
    const uint8_t *buf,
    size_t size,
    uint64_t phys_arena_base,
    OmniAddressSpace *as,
    OmniPageTable *pt_pool,
    size_t pt_pool_count,
    OmniLoadedImage *out_img
);

bool omni_load_universal_binary(
    const uint8_t *buf,
    size_t size,
    uint64_t phys_arena_base,
    OmniAddressSpace *as,
    OmniPageTable *pt_pool,
    size_t pt_pool_count,
    OmniLoadedImage *out_img
);

#endif /* OMNI_BIN_LOADER_H */
