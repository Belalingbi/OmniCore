#include "omni_tss_pf.h"
#include "omni_freestanding.h"

extern uint64_t g_omni_gdt[7];
extern OmniDescriptorPtr g_omni_gdtr;

static OmniTss64 g_tss __attribute__((aligned(16)));

typedef struct __attribute__((packed)) {
    uint16_t limit_low;
    uint16_t base_low;
    uint8_t  base_mid;
    uint8_t  access;
    uint8_t  limit_high_flags;
    uint8_t  base_high;
    uint32_t base_upper;
    uint32_t reserved;
} OmniTssDesc64;

static void install_tss_in_unified_gdt(uint16_t tss_sel, const OmniTss64 *tss) {
    uint64_t base  = (uint64_t)(uintptr_t)tss;
    uint32_t limit = (uint32_t)(sizeof(*tss) - 1u);

    OmniTssDesc64 desc;
    memset(&desc, 0, sizeof(desc));
    desc.limit_low        = (uint16_t)(limit & 0xFFFFu);
    desc.base_low         = (uint16_t)(base & 0xFFFFu);
    desc.base_mid         = (uint8_t)((base >> 16) & 0xFFu);
    desc.access           = 0x89u;
    desc.limit_high_flags = (uint8_t)((limit >> 16) & 0x0Fu);
    desc.base_high        = (uint8_t)((base >> 24) & 0xFFu);
    desc.base_upper       = (uint32_t)((base >> 32) & 0xFFFFFFFFu);

    memcpy(&g_omni_gdt[5], &desc, sizeof(desc));
    g_omni_gdtr.limit = (uint16_t)(sizeof(g_omni_gdt) - 1u);
    g_omni_gdtr.base  = (uint64_t)(uintptr_t)g_omni_gdt;

    __asm__ volatile(
        "lgdt %0\n\t"
        "ltr %1\n\t"
        :
        : "m"(g_omni_gdtr), "r"(tss_sel)
        : "memory"
    );
}

bool omni_tss_ist1_init(uint16_t tss_sel, uint64_t ist1_stack_top) {
    if (ist1_stack_top == 0ULL) return false;
    memset(&g_tss, 0, sizeof(g_tss));
    g_tss.ist[0] = ist1_stack_top & ~0xFULL;
    g_tss.rsp0   = g_tss.ist[0];
    g_tss.iopb_offset = (uint16_t)sizeof(OmniTss64);

    install_tss_in_unified_gdt(tss_sel, &g_tss);
    return true;
}

bool omni_handle_page_fault(const OmniTrapFrame *frame, uint64_t fault_addr) {
    uint64_t err = frame ? frame->error_code : 0ULL;

    uart_puts("\n[OmniMMU #PF] Adresse=");
    uart_put_hex64(fault_addr);
    uart_puts(" RIP=");
    uart_put_hex64(frame ? frame->rip : 0ULL);
    uart_puts(" ERR=");
    uart_put_hex64(err);
    uart_puts(" -> ");

    if ((err & PF_ERR_IFETCH) != 0ULL && (err & PF_ERR_PRESENT) != 0ULL) {
        uart_puts("Violation NX / W^X");
    } else if ((err & PF_ERR_WRITE) != 0ULL && (err & PF_ERR_PRESENT) != 0ULL) {
        uart_puts("Ecriture sur page protegee (RO/WP)");
    } else if ((err & PF_ERR_PRESENT) == 0ULL) {
        uart_puts("Page non mappee");
    } else {
        uart_puts("Acces memoire non autorise");
    }

    uart_puts(((err & PF_ERR_USER) != 0ULL) ? " [Ring3/User]\n" : " [Ring0/Kernel]\n");
    return false;
}
