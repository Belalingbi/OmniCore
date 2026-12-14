#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>
#include "omniboot_info.h"
#include "omni_x86_64_init.h"
#include "omni_tss_pf.h"
#include "omni_pmm.h"
#include "omni_paging_boot.h"
#include "omni_sha256.h"

extern char __omni_text_start[];
extern char __omni_text_end[];
extern char __omni_data_start[];
extern char __omni_data_end[];

#define KERNEL_PT_POOL_PAGES 128u
#define IDENTITY_MAP_BYTES   (16ULL * 1024ULL * 1024ULL)

static OmniPageTable g_kernel_pt_pool[KERNEL_PT_POOL_PAGES] __attribute__((aligned(4096)));
static OmniAddressSpace g_kernel_as;
static uint8_t g_ist1_stack[16384] __attribute__((aligned(16)));

void kernel_main(const OmniBootInfo *boot_info) {
    uart_init();
    omni_gdt_init();
    omni_idt_init();
    omni_tss_ist1_init(OMNI_SEL_TSS64, (uint64_t)(uintptr_t)(g_ist1_stack + sizeof(g_ist1_stack)));

    uart_puts("[OmniCore] GDT, IDT & TSS (IST1) 64-bit initialises, serie COM1 active.\n");

    if (!boot_info || boot_info->magic != OMNIBOOT_MAGIC) {
        uart_puts("[OmniCore] Erreur : OmniBootInfo invalide ou absent.\n");
        for (;;) {
            __asm__ volatile("cli; hlt");
        }
    }

    if ((boot_info->security_flags & OMNIBOOT_FLAG_SECURE_VERIFIED) == 0u) {
        uart_puts("[OmniCore] Alerte : image noyau non marquee verifiee par OmniBoot.\n");
    }

    uint64_t code_start = (uint64_t)(uintptr_t)__omni_text_start;
    uint64_t code_end   = (uint64_t)(uintptr_t)__omni_text_end;
    uint64_t data_start = (uint64_t)(uintptr_t)__omni_data_start;
    uint64_t data_end   = (uint64_t)(uintptr_t)__omni_data_end;

    if (code_end <= code_start) {
        code_start = boot_info->kernel_phys_base;
        code_end   = boot_info->kernel_phys_base + boot_info->kernel_size;
    }
    if (data_end <= data_start) {
        data_start = (uint64_t)(uintptr_t)g_kernel_pt_pool;
        data_end   = data_start + sizeof(g_kernel_pt_pool);
    }

    if (!omni_kernel_paging_init(
            &g_kernel_as,
            NULL,
            g_kernel_pt_pool,
            KERNEL_PT_POOL_PAGES,
            IDENTITY_MAP_BYTES,
            code_start,
            code_end,
            data_start,
            data_end)) {
        uart_puts("[OmniCore] Erreur critique : activation pagination W^X / NX impossible.\n");
        for (;;) {
            __asm__ volatile("cli; hlt");
        }
    }

    OmniCpuSecurityStatus sec_st;
    omni_cpu_security_init(&sec_st);

    uart_puts("[OmniCore] BootInfo valide. Noyau phys_base=");
    uart_put_hex64(boot_info->kernel_phys_base);
    uart_puts(" taille=");
    uart_put_hex64(boot_info->kernel_size);
    uart_puts("\n[OmniCore] Pagination 64-bit, W^X & EFER.NXE actives, CR3=");
    uart_put_hex64(g_kernel_as.cr3_phys);
    uart_puts(" WP=");
    uart_puts(sec_st.wp_enabled ? "1" : "0");
    uart_puts(" SMEP=");
    uart_puts(sec_st.smep_enabled ? "1" : "0");
    uart_puts(" SMAP=");
    uart_puts(sec_st.smap_enabled ? "1" : "0");
    uart_puts(" UMIP=");
    uart_puts(sec_st.umip_enabled ? "1" : "0");
    uart_puts("\n[OmniCore] Micro-noyau durci pret pour UDAL / UVFS / OmniGuard.\n");

    for (;;) {
        __asm__ volatile("hlt");
    }
}
