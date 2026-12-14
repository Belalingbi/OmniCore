#include "omni_bin_loader.h"
#include <stdio.h>
#include <string.h>

/* ELF64 constants */
#define ELF_MAGIC0  0x7Fu
#define ELF_MAGIC1  'E'
#define ELF_MAGIC2  'L'
#define ELF_MAGIC3  'F'
#define ELF_CLASS64 2u
#define ET_DYN      3u
#define PT_LOAD     1u
#define PT_INTERP   3u
#define PF_X        0x1u
#define PF_W        0x2u
#define PF_R        0x4u

/* PE/COFF constants */
#define DOS_MAGIC_MZ               0x5A4Du
#define PE_SIG_VAL                 0x00004550u
#define IMAGE_DLLCHAR_DYNAMIC_BASE 0x0040u
#define IMAGE_SCN_MEM_EXECUTE      0x20000000u
#define IMAGE_SCN_MEM_READ         0x40000000u
#define IMAGE_SCN_MEM_WRITE        0x80000000u

/* Mach-O 64-bit constants */
#define MH_MAGIC_64    0xFEEDFACFu
#define MH_PIE         0x00200000u
#define LC_SEGMENT_64  0x19u
#define LC_MAIN        0x80000028u
#define VM_PROT_READ   0x01u
#define VM_PROT_WRITE  0x02u
#define VM_PROT_EXEC   0x04u

static uint16_t read_u16_le(const uint8_t *p) {
    return (uint16_t)p[0] | ((uint16_t)p[1] << 8);
}

static uint32_t read_u32_le(const uint8_t *p) {
    return (uint32_t)p[0] |
           ((uint32_t)p[1] << 8) |
           ((uint32_t)p[2] << 16) |
           ((uint32_t)p[3] << 24);
}

static uint64_t read_u64_le(const uint8_t *p) {
    return (uint64_t)read_u32_le(p) | ((uint64_t)read_u32_le(p + 4) << 32);
}

static uint64_t align_up_page(uint64_t val) {
    return (val + (OMNIMMU_PAGE_SIZE - 1ULL)) & OMNIMMU_PAGE_MASK;
}

static uint64_t align_down_page(uint64_t val) {
    return val & OMNIMMU_PAGE_MASK;
}

static bool range_in_bounds(size_t total, uint64_t offset, uint64_t len) {
    if (offset > (uint64_t)total) return false;
    return len <= ((uint64_t)total - offset);
}

static bool validate_user_segment_range(uint64_t vaddr, uint64_t mem_size) {
    if (mem_size == 0ULL) return false;
    uint64_t end_va = 0ULL;
    if (omni_add_overflow_u64(vaddr, mem_size, &end_va)) return false;
    if (!omni_is_canonical_user_addr(vaddr) || !omni_is_canonical_user_addr(end_va - 1ULL)) {
        return false;
    }
    return true;
}

static bool segments_overlap(const OmniLoadedImage *img, uint64_t vaddr, uint64_t mem_size) {
    uint64_t new_start = align_down_page(vaddr);
    uint64_t new_end = align_up_page(vaddr + mem_size);
    for (size_t i = 0; i < img->segment_count; i++) {
        uint64_t s_start = align_down_page(img->segments[i].vaddr);
        uint64_t s_end   = align_up_page(img->segments[i].vaddr + img->segments[i].mem_size);
        if (new_start < s_end && s_start < new_end) {
            return true;
        }
    }
    return false;
}

static bool entry_in_executable_segment(const OmniLoadedImage *img, uint64_t entry) {
    for (size_t i = 0; i < img->segment_count; i++) {
        const OmniLoadedSegment *s = &img->segments[i];
        if ((s->prot & OMNI_PROT_RX) != 0 &&
            entry >= s->vaddr &&
            entry < (s->vaddr + s->mem_size)) {
            return true;
        }
    }
    return false;
}

static bool map_segment_pages(
    OmniAddressSpace *as,
    uint64_t vaddr,
    uint64_t paddr,
    uint64_t mem_size,
    OmniMemProt prot,
    OmniPageTable *pt_pool,
    size_t pt_pool_count
) {
    if (!as || !validate_user_segment_range(vaddr, mem_size)) return false;
    uint64_t start_va = align_down_page(vaddr);
    uint64_t start_pa = align_down_page(paddr);
    uint64_t end_va   = align_up_page(vaddr + mem_size);
    if (end_va <= start_va) return false;

    uint64_t pages = (end_va - start_va) / OMNIMMU_PAGE_SIZE;
    for (uint64_t i = 0; i < pages; i++) {
        uint64_t cur_va = start_va + i * OMNIMMU_PAGE_SIZE;
        uint64_t cur_pa = start_pa + i * OMNIMMU_PAGE_SIZE;
        if (!omnimmu_map_page(as, cur_va, cur_pa, prot, true, pt_pool, pt_pool_count)) {
            return false;
        }
    }
    return true;
}

static bool record_segment(
    OmniLoadedImage *img,
    uint64_t vaddr,
    uint64_t paddr,
    uint64_t mem_size,
    uint64_t file_size,
    OmniMemProt prot,
    const char *label
) {
    if (!img || img->segment_count >= OMNI_LOADER_MAX_SEGMENTS) return false;
    OmniLoadedSegment *seg = &img->segments[img->segment_count++];
    seg->vaddr = vaddr;
    seg->paddr = paddr;
    seg->mem_size = mem_size;
    seg->file_size = file_size;
    seg->prot = prot;
    snprintf(seg->label, sizeof(seg->label), "%s", label ? label : "seg");
    return true;
}

OmniBinaryKind omni_detect_binary_kind(const uint8_t *buf, size_t size) {
    if (!buf || size < 32u) return OMNI_BIN_UNKNOWN;
    if (size >= 64u &&
        buf[0] == ELF_MAGIC0 && buf[1] == ELF_MAGIC1 &&
        buf[2] == ELF_MAGIC2 && buf[3] == ELF_MAGIC3 &&
        buf[4] == ELF_CLASS64) {
        return OMNI_BIN_ELF64;
    }
    if (size >= 64u && read_u16_le(buf) == DOS_MAGIC_MZ) {
        uint32_t pe_off = read_u32_le(buf + 0x3Cu);
        if (range_in_bounds(size, pe_off, 4u) && read_u32_le(buf + pe_off) == PE_SIG_VAL) {
            return OMNI_BIN_PE64;
        }
    }
    if (size >= 32u && read_u32_le(buf) == MH_MAGIC_64) {
        return OMNI_BIN_MACH_O64;
    }
    if (size >= 4u && buf[0] == 'P' && buf[1] == 'K' && buf[2] == 0x03u && buf[3] == 0x04u) {
        return OMNI_BIN_APK_ZIP;
    }
    return OMNI_BIN_UNKNOWN;
}

const char *omni_binary_kind_name(OmniBinaryKind kind) {
    switch (kind) {
        case OMNI_BIN_ELF64:    return "ELF64 (Linux)";
        case OMNI_BIN_PE64:     return "PE64/COFF (Windows)";
        case OMNI_BIN_MACH_O64: return "Mach-O 64 (macOS)";
        case OMNI_BIN_APK_ZIP:  return "APK/DEX (Android)";
        default:                return "UNKNOWN";
    }
}

bool omni_load_elf64_image(
    const uint8_t *buf,
    size_t size,
    uint64_t phys_arena_base,
    OmniAddressSpace *as,
    OmniPageTable *pt_pool,
    size_t pt_pool_count,
    OmniLoadedImage *out_img
) {
    if (!buf || !as || !out_img || size < 64u) return false;
    if (omni_detect_binary_kind(buf, size) != OMNI_BIN_ELF64) return false;

    memset(out_img, 0, sizeof(*out_img));
    out_img->kind = OMNI_BIN_ELF64;
    out_img->personality = PERSONALITY_LINUX;
    uint16_t e_type = read_u16_le(buf + 16u);
    out_img->pie_or_aslr_capable = (e_type == ET_DYN);
    out_img->entry_point = read_u64_le(buf + 24u);

    uint64_t phoff = read_u64_le(buf + 32u);
    uint16_t phentsize = read_u16_le(buf + 54u);
    uint16_t phnum = read_u16_le(buf + 56u);

    if (phentsize < 56u || phnum == 0u || phnum > OMNI_LOADER_MAX_SEGMENTS) return false;
    if (!range_in_bounds(size, phoff, (uint64_t)phentsize * (uint64_t)phnum)) return false;

    uint64_t pa_cursor = align_up_page(phys_arena_base);

    for (uint16_t i = 0; i < phnum; i++) {
        const uint8_t *ph = buf + phoff + (uint64_t)i * (uint64_t)phentsize;
        uint32_t p_type = read_u32_le(ph + 0u);
        uint32_t p_flags = read_u32_le(ph + 4u);
        uint64_t p_offset = read_u64_le(ph + 8u);
        uint64_t p_vaddr = read_u64_le(ph + 16u);
        uint64_t p_filesz = read_u64_le(ph + 32u);
        uint64_t p_memsz = read_u64_le(ph + 40u);

        if (p_type == PT_INTERP) {
            if (!range_in_bounds(size, p_offset, p_filesz) || p_filesz == 0u) return false;
            size_t copy_len = (p_filesz < OMNI_LOADER_MAX_INTERP - 1u)
                                  ? (size_t)p_filesz
                                  : (OMNI_LOADER_MAX_INTERP - 1u);
            memcpy(out_img->interpreter, buf + p_offset, copy_len);
            out_img->interpreter[copy_len] = '\0';
            out_img->has_interpreter = true;
            continue;
        }

        if (p_type != PT_LOAD || p_memsz == 0u) continue;
        if (!range_in_bounds(size, p_offset, p_filesz) || p_filesz > p_memsz) return false;
        if (!validate_user_segment_range(p_vaddr, p_memsz)) return false;
        if (segments_overlap(out_img, p_vaddr, p_memsz)) return false;

        bool can_w = (p_flags & PF_W) != 0u;
        bool can_x = (p_flags & PF_X) != 0u;
        if (can_w && can_x) return false;

        OmniMemProt prot = can_x ? OMNI_PROT_RX : (can_w ? OMNI_PROT_RW : OMNI_PROT_RO);
        uint64_t seg_pa = pa_cursor;
        if (!map_segment_pages(as, p_vaddr, seg_pa, p_memsz, prot, pt_pool, pt_pool_count)) {
            return false;
        }
        pa_cursor += align_up_page(p_memsz);

        if (!record_segment(out_img, p_vaddr, seg_pa, p_memsz, p_filesz, prot, "PT_LOAD")) {
            return false;
        }
    }

    if (out_img->segment_count == 0u || !entry_in_executable_segment(out_img, out_img->entry_point)) {
        return false;
    }
    out_img->wx_validated = true;
    return true;
}

bool omni_load_pe64_image(
    const uint8_t *buf,
    size_t size,
    uint64_t phys_arena_base,
    OmniAddressSpace *as,
    OmniPageTable *pt_pool,
    size_t pt_pool_count,
    OmniLoadedImage *out_img
) {
    if (!buf || !as || !out_img || size < 128u) return false;
    if (omni_detect_binary_kind(buf, size) != OMNI_BIN_PE64) return false;

    uint32_t pe_off = read_u32_le(buf + 0x3Cu);
    if (!range_in_bounds(size, pe_off, 4u + 20u + 112u)) return false;

    const uint8_t *coff_hdr = buf + pe_off + 4u;
    uint16_t num_sections = read_u16_le(coff_hdr + 2u);
    uint16_t opt_hdr_size = read_u16_le(coff_hdr + 16u);
    uint16_t characteristics = read_u16_le(coff_hdr + 18u);

    if (num_sections == 0u || num_sections > OMNI_LOADER_MAX_SEGMENTS) return false;

    const uint8_t *opt_hdr = coff_hdr + 20u;
    uint16_t magic = read_u16_le(opt_hdr + 0u);
    if (magic != 0x020Bu || opt_hdr_size < 112u) return false;

    uint32_t entry_rva = read_u32_le(opt_hdr + 16u);
    uint64_t image_base = read_u64_le(opt_hdr + 24u);
    uint16_t dll_chars = read_u16_le(opt_hdr + 70u);

    uint64_t sec_table_off = (uint64_t)pe_off + 4u + 20u + (uint64_t)opt_hdr_size;
    if (!range_in_bounds(size, sec_table_off, (uint64_t)num_sections * 40u)) return false;

    uint64_t entry_va = 0ULL;
    if (omni_add_overflow_u64(image_base, (uint64_t)entry_rva, &entry_va)) return false;
    if (!omni_is_canonical_user_addr(entry_va)) return false;

    memset(out_img, 0, sizeof(*out_img));
    out_img->kind = OMNI_BIN_PE64;
    out_img->personality = PERSONALITY_WINDOWS;
    out_img->entry_point = entry_va;
    out_img->relocations_required = (characteristics & 0x0001u) == 0u;
    out_img->pie_or_aslr_capable = (dll_chars & IMAGE_DLLCHAR_DYNAMIC_BASE) != 0u;

    uint64_t pa_cursor = align_up_page(phys_arena_base);

    for (uint16_t i = 0; i < num_sections; i++) {
        const uint8_t *sh = buf + sec_table_off + (uint64_t)i * 40u;
        uint32_t virtual_size = read_u32_le(sh + 8u);
        uint32_t virtual_addr = read_u32_le(sh + 12u);
        uint32_t raw_size = read_u32_le(sh + 16u);
        uint32_t raw_ptr = read_u32_le(sh + 20u);
        uint32_t sec_flags = read_u32_le(sh + 36u);

        uint64_t mem_sz = (virtual_size > 0u) ? (uint64_t)virtual_size : (uint64_t)raw_size;
        if (mem_sz == 0u) continue;
        if (!range_in_bounds(size, raw_ptr, raw_size)) return false;

        uint64_t sec_va = 0ULL;
        if (omni_add_overflow_u64(image_base, (uint64_t)virtual_addr, &sec_va)) return false;
        if (!validate_user_segment_range(sec_va, mem_sz)) return false;
        if (segments_overlap(out_img, sec_va, mem_sz)) return false;

        bool can_w = (sec_flags & IMAGE_SCN_MEM_WRITE) != 0u;
        bool can_x = (sec_flags & IMAGE_SCN_MEM_EXECUTE) != 0u;
        if (can_w && can_x) return false;

        OmniMemProt prot = can_x ? OMNI_PROT_RX : (can_w ? OMNI_PROT_RW : OMNI_PROT_RO);
        uint64_t sec_pa = pa_cursor;

        if (!map_segment_pages(as, sec_va, sec_pa, mem_sz, prot, pt_pool, pt_pool_count)) {
            return false;
        }
        pa_cursor += align_up_page(mem_sz);

        char sec_name[9];
        memcpy(sec_name, sh, 8u);
        sec_name[8] = '\0';
        if (!record_segment(out_img, sec_va, sec_pa, mem_sz, raw_size, prot, sec_name)) {
            return false;
        }
    }

    if (out_img->segment_count == 0u || !entry_in_executable_segment(out_img, out_img->entry_point)) {
        return false;
    }
    out_img->wx_validated = true;
    return true;
}

bool omni_load_macho64_image(
    const uint8_t *buf,
    size_t size,
    uint64_t phys_arena_base,
    OmniAddressSpace *as,
    OmniPageTable *pt_pool,
    size_t pt_pool_count,
    OmniLoadedImage *out_img
) {
    if (!buf || !as || !out_img || size < 32u) return false;
    if (omni_detect_binary_kind(buf, size) != OMNI_BIN_MACH_O64) return false;

    uint32_t ncmds = read_u32_le(buf + 16u);
    uint32_t sizeofcmds = read_u32_le(buf + 20u);
    uint32_t flags = read_u32_le(buf + 24u);

    if (ncmds == 0u || !range_in_bounds(size, 32u, sizeofcmds)) return false;

    memset(out_img, 0, sizeof(*out_img));
    out_img->kind = OMNI_BIN_MACH_O64;
    out_img->personality = PERSONALITY_MACOS;
    out_img->pie_or_aslr_capable = (flags & MH_PIE) != 0u;

    uint64_t cmd_off = 32u;
    uint64_t cmd_end = 32u + (uint64_t)sizeofcmds;
    uint64_t pa_cursor = align_up_page(phys_arena_base);
    uint64_t text_base = 0ULL;
    uint64_t entry_off = 0ULL;
    bool has_main = false;

    for (uint32_t i = 0; i < ncmds && cmd_off + 8u <= cmd_end; i++) {
        const uint8_t *lc = buf + cmd_off;
        uint32_t cmd = read_u32_le(lc + 0u);
        uint32_t cmdsize = read_u32_le(lc + 4u);
        if (cmdsize < 8u || !range_in_bounds((size_t)cmd_end, cmd_off, cmdsize)) return false;

        if (cmd == LC_SEGMENT_64 && cmdsize >= 72u) {
            char segname[17];
            memcpy(segname, lc + 8u, 16u);
            segname[16] = '\0';
            uint64_t vmaddr = read_u64_le(lc + 24u);
            uint64_t vmsize = read_u64_le(lc + 32u);
            uint64_t fileoff = read_u64_le(lc + 40u);
            uint64_t filesize = read_u64_le(lc + 48u);
            uint32_t initprot = read_u32_le(lc + 60u);

            if (vmsize > 0ULL && initprot != 0u) {
                if (!range_in_bounds(size, fileoff, filesize) || filesize > vmsize) return false;
                if (!validate_user_segment_range(vmaddr, vmsize)) return false;
                if (segments_overlap(out_img, vmaddr, vmsize)) return false;

                bool can_w = (initprot & VM_PROT_WRITE) != 0u;
                bool can_x = (initprot & VM_PROT_EXEC) != 0u;
                if (can_w && can_x) return false;

                OmniMemProt prot = can_x ? OMNI_PROT_RX : (can_w ? OMNI_PROT_RW : OMNI_PROT_RO);
                if (strcmp(segname, "__TEXT") == 0) {
                    text_base = vmaddr;
                }
                if (!map_segment_pages(as, vmaddr, pa_cursor, vmsize, prot, pt_pool, pt_pool_count)) {
                    return false;
                }
                if (!record_segment(out_img, vmaddr, pa_cursor, vmsize, filesize, prot, segname)) {
                    return false;
                }
                pa_cursor += align_up_page(vmsize);
            }
        } else if (cmd == LC_MAIN && cmdsize >= 24u) {
            entry_off = read_u64_le(lc + 8u);
            has_main = true;
        }
        cmd_off += cmdsize;
    }

    if (out_img->segment_count == 0u || !has_main || text_base == 0ULL) return false;
    if (omni_add_overflow_u64(text_base, entry_off, &out_img->entry_point)) return false;
    if (!entry_in_executable_segment(out_img, out_img->entry_point)) return false;

    out_img->wx_validated = true;
    return true;
}

bool omni_load_apk_image(
    const uint8_t *buf,
    size_t size,
    uint64_t phys_arena_base,
    OmniAddressSpace *as,
    OmniPageTable *pt_pool,
    size_t pt_pool_count,
    OmniLoadedImage *out_img
) {
    if (!buf || !as || !out_img || size < 30u) return false;
    if (omni_detect_binary_kind(buf, size) != OMNI_BIN_APK_ZIP) return false;

    /* Validate minimal ZIP Local File Header & ensure no path traversal in first entry name */
    uint16_t fname_len = read_u16_le(buf + 26u);
    uint16_t extra_len = read_u16_le(buf + 28u);
    if (fname_len == 0u || !range_in_bounds(size, 30u, (uint64_t)fname_len + (uint64_t)extra_len)) {
        return false;
    }
    for (uint16_t i = 0; i < fname_len; i++) {
        if (buf[30u + i] == '\0') return false;
        if (i + 1u < fname_len && buf[30u + i] == '.' && buf[30u + i + 1u] == '.') {
            return false; /* Zip-Slip traversal rejected */
        }
    }

    memset(out_img, 0, sizeof(*out_img));
    out_img->kind = OMNI_BIN_APK_ZIP;
    out_img->personality = PERSONALITY_ANDROID;
    out_img->pie_or_aslr_capable = true;
    out_img->entry_point = 0x70000000ULL;

    /* Map ART/Bionic runtime trampoline page as RX and app DEX/data sandbox as RO */
    uint64_t code_pa = align_up_page(phys_arena_base);
    uint64_t dex_pa  = code_pa + OMNIMMU_PAGE_SIZE;
    if (!map_segment_pages(as, 0x70000000ULL, code_pa, OMNIMMU_PAGE_SIZE, OMNI_PROT_RX, pt_pool, pt_pool_count) ||
        !map_segment_pages(as, 0x70010000ULL, dex_pa, OMNIMMU_PAGE_SIZE, OMNI_PROT_RO, pt_pool, pt_pool_count)) {
        return false;
    }
    record_segment(out_img, 0x70000000ULL, code_pa, OMNIMMU_PAGE_SIZE, 0u, OMNI_PROT_RX, "ART_RUNTIME");
    record_segment(out_img, 0x70010000ULL, dex_pa, OMNIMMU_PAGE_SIZE, size, OMNI_PROT_RO, "APK_DEX_RO");
    out_img->wx_validated = true;
    return true;
}

bool omni_load_universal_binary(
    const uint8_t *buf,
    size_t size,
    uint64_t phys_arena_base,
    OmniAddressSpace *as,
    OmniPageTable *pt_pool,
    size_t pt_pool_count,
    OmniLoadedImage *out_img
) {
    switch (omni_detect_binary_kind(buf, size)) {
        case OMNI_BIN_ELF64:
            return omni_load_elf64_image(buf, size, phys_arena_base, as, pt_pool, pt_pool_count, out_img);
        case OMNI_BIN_PE64:
            return omni_load_pe64_image(buf, size, phys_arena_base, as, pt_pool, pt_pool_count, out_img);
        case OMNI_BIN_MACH_O64:
            return omni_load_macho64_image(buf, size, phys_arena_base, as, pt_pool, pt_pool_count, out_img);
        case OMNI_BIN_APK_ZIP:
            return omni_load_apk_image(buf, size, phys_arena_base, as, pt_pool, pt_pool_count, out_img);
        default:
            return false;
    }
}
