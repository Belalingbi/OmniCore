#include "omni_x86_64_init.h"
#include "omni_tss_pf.h"
#include "omni_syscall.h"
#include "omni_freestanding.h"

#define MSR_IA32_EFER 0xC0000080u
#define EFER_NXE_BIT  (1ULL << 11)

#define CR0_WP_BIT    (1ULL << 16)
#define CR4_UMIP_BIT  (1ULL << 11)
#define CR4_SMEP_BIT  (1ULL << 20)
#define CR4_SMAP_BIT  (1ULL << 21)

OmniSyscallContext *g_active_syscall_ctx = NULL;

static inline void outb(uint16_t port, uint8_t val) {
    __asm__ volatile("outb %0, %1" : : "a"(val), "Nd"(port));
}

static inline uint8_t inb(uint16_t port) {
    uint8_t ret;
    __asm__ volatile("inb %1, %0" : "=a"(ret) : "Nd"(port));
    return ret;
}

static inline uint64_t read_cr0(void) {
    uint64_t v; __asm__ volatile("mov %%cr0, %0" : "=r"(v)); return v;
}
static inline void write_cr0(uint64_t v) {
    __asm__ volatile("mov %0, %%cr0" : : "r"(v) : "memory");
}
static inline uint64_t read_cr2(void) {
    uint64_t v; __asm__ volatile("mov %%cr2, %0" : "=r"(v)); return v;
}
static inline uint64_t read_cr4(void) {
    uint64_t v; __asm__ volatile("mov %%cr4, %0" : "=r"(v)); return v;
}
static inline void write_cr4(uint64_t v) {
    __asm__ volatile("mov %0, %%cr4" : : "r"(v) : "memory");
}
static inline void cpuid(uint32_t leaf, uint32_t subleaf, uint32_t *eax, uint32_t *ebx, uint32_t *ecx, uint32_t *edx) {
    __asm__ volatile("cpuid" : "=a"(*eax), "=b"(*ebx), "=c"(*ecx), "=d"(*edx) : "a"(leaf), "c"(subleaf));
}

void uart_init(void) {
    outb(COM1_PORT_BASE + 1u, 0x00u);
    outb(COM1_PORT_BASE + 3u, 0x80u);
    outb(COM1_PORT_BASE + 0u, 0x03u);
    outb(COM1_PORT_BASE + 1u, 0x00u);
    outb(COM1_PORT_BASE + 3u, 0x03u);
    outb(COM1_PORT_BASE + 2u, 0xC7u);
    outb(COM1_PORT_BASE + 4u, 0x0Bu);
}

void uart_putc(char c) {
    if (c == '\n') {
        uart_putc('\r');
    }
    while ((inb(COM1_PORT_BASE + 5u) & 0x20u) == 0u) {
    }
    outb(COM1_PORT_BASE + 0u, (uint8_t)c);
}

void uart_puts(const char *s) {
    if (!s) return;
    while (*s != '\0') {
        uart_putc(*s++);
    }
}

void uart_put_hex64(uint64_t val) {
    static const char hex[] = "0123456789ABCDEF";
    uart_puts("0x");
    for (int shift = 60; shift >= 0; shift -= 4) {
        uart_putc(hex[(val >> shift) & 0xFu]);
    }
}

/* Unified 64-bit GDT:
 * 0x00: Null
 * 0x08: Kernel Code 64 (Ring 0)
 * 0x10: Kernel Data 64 (Ring 0)
 * 0x18: User Data 64   (Ring 3 -> selector 0x1B)
 * 0x20: User Code 64   (Ring 3 -> selector 0x23)
 * 0x28..0x30: TSS64 16-byte descriptor (initialized by omni_tss_ist1_init)
 */
uint64_t g_omni_gdt[7] __attribute__((aligned(16)));
OmniDescriptorPtr g_omni_gdtr;

static void reload_segments_64(uint16_t code_sel, uint16_t data_sel) {
    __asm__ volatile(
        "mov %0, %%ds\n\t"
        "mov %0, %%es\n\t"
        "mov %0, %%fs\n\t"
        "mov %0, %%gs\n\t"
        "mov %0, %%ss\n\t"
        "pushq %1\n\t"
        "leaq 1f(%%rip), %%rax\n\t"
        "pushq %%rax\n\t"
        "lretq\n\t"
        "1:\n\t"
        :
        : "r"(data_sel), "r"((uint64_t)code_sel)
        : "rax", "memory"
    );
}

void omni_gdt_init(void) {
    g_omni_gdt[0] = 0x0000000000000000ULL; /* Null */
    g_omni_gdt[1] = 0x00AF9A000000FFFFULL; /* Kernel Code 64, DPL=0 */
    g_omni_gdt[2] = 0x00CF92000000FFFFULL; /* Kernel Data 64, DPL=0 */
    g_omni_gdt[3] = 0x00CFF2000000FFFFULL; /* User Data 64, DPL=3 */
    g_omni_gdt[4] = 0x00AFFA000000FFFFULL; /* User Code 64, DPL=3 */
    g_omni_gdt[5] = 0x0000000000000000ULL; /* TSS64 low */
    g_omni_gdt[6] = 0x0000000000000000ULL; /* TSS64 high */

    g_omni_gdtr.limit = (uint16_t)(sizeof(g_omni_gdt) - 1u);
    g_omni_gdtr.base  = (uint64_t)(uintptr_t)g_omni_gdt;

    __asm__ volatile("lgdt %0" : : "m"(g_omni_gdtr) : "memory");
    reload_segments_64(OMNI_SEL_KERNEL_CODE, OMNI_SEL_KERNEL_DATA);
}

#define DEFINE_ISR_NOERR(vec)                                     \
    __attribute__((naked)) static void isr_stub_##vec(void) {     \
        __asm__ volatile(                                         \
            "pushq $0\n\t"                                        \
            "pushq $" #vec "\n\t"                                 \
            "jmp omni_isr_common\n\t"                             \
        );                                                        \
    }

#define DEFINE_ISR_ERR(vec)                                       \
    __attribute__((naked)) static void isr_stub_##vec(void) {     \
        __asm__ volatile(                                         \
            "pushq $" #vec "\n\t"                                 \
            "jmp omni_isr_common\n\t"                             \
        );                                                        \
    }

DEFINE_ISR_NOERR(0)   /* #DE Divide Error */
DEFINE_ISR_NOERR(6)   /* #UD Invalid Opcode */
DEFINE_ISR_ERR(8)     /* #DF Double Fault */
DEFINE_ISR_ERR(13)    /* #GP General Protection */
DEFINE_ISR_ERR(14)    /* #PF Page Fault */
DEFINE_ISR_NOERR(128) /* int 0x80 Syscall */

__attribute__((naked, used)) void omni_isr_common(void) {
    __asm__ volatile(
        "pushq %%rax\n\t"
        "pushq %%rcx\n\t"
        "pushq %%rdx\n\t"
        "pushq %%rbx\n\t"
        "pushq %%rbp\n\t"
        "pushq %%rsi\n\t"
        "pushq %%rdi\n\t"
        "pushq %%r8\n\t"
        "pushq %%r9\n\t"
        "pushq %%r10\n\t"
        "pushq %%r11\n\t"
        "pushq %%r12\n\t"
        "pushq %%r13\n\t"
        "pushq %%r14\n\t"
        "pushq %%r15\n\t"
        "movq %%rsp, %%rdi\n\t"
        "call omni_exception_dispatch\n\t"
        "popq %%r15\n\t"
        "popq %%r14\n\t"
        "popq %%r13\n\t"
        "popq %%r12\n\t"
        "popq %%r11\n\t"
        "popq %%r10\n\t"
        "popq %%r9\n\t"
        "popq %%r8\n\t"
        "popq %%rdi\n\t"
        "popq %%rsi\n\t"
        "popq %%rbp\n\t"
        "popq %%rbx\n\t"
        "popq %%rdx\n\t"
        "popq %%rcx\n\t"
        "popq %%rax\n\t"
        "addq $16, %%rsp\n\t"
        "iretq\n\t"
        :
        :
        : "memory"
    );
}

static OmniIdtGate64 g_idt[256];
static OmniDescriptorPtr g_idtr;

static void idt_set_gate(uint8_t vec, void (*isr)(void), uint8_t type_attr, uint8_t ist) {
    uint64_t addr = (uint64_t)(uintptr_t)isr;
    g_idt[vec].offset_low  = (uint16_t)(addr & 0xFFFFu);
    g_idt[vec].selector    = OMNI_SEL_KERNEL_CODE;
    g_idt[vec].ist         = ist & 0x07u;
    g_idt[vec].type_attr   = type_attr;
    g_idt[vec].offset_mid  = (uint16_t)((addr >> 16) & 0xFFFFu);
    g_idt[vec].offset_high = (uint32_t)((addr >> 32) & 0xFFFFFFFFu);
    g_idt[vec].zero        = 0u;
}

void omni_idt_set_ist(uint8_t vec, uint8_t ist_index) {
    g_idt[vec].ist = ist_index & 0x07u;
}

void omni_idt_init(void) {
    memset(g_idt, 0, sizeof(g_idt));

    idt_set_gate(0,   isr_stub_0,   0x8Eu, 0u);
    idt_set_gate(6,   isr_stub_6,   0x8Eu, 0u);
    idt_set_gate(8,   isr_stub_8,   0x8Eu, 1u); /* IST1 */
    idt_set_gate(13,  isr_stub_13,  0x8Eu, 0u);
    idt_set_gate(14,  isr_stub_14,  0x8Eu, 1u); /* IST1 */
    idt_set_gate(128, isr_stub_128, 0xEEu, 0u); /* DPL=3 syscall gate */

    g_idtr.limit = (uint16_t)(sizeof(g_idt) - 1u);
    g_idtr.base  = (uint64_t)(uintptr_t)g_idt;

    __asm__ volatile("lidt %0" : : "m"(g_idtr) : "memory");
}

void omni_cpu_security_init(OmniCpuSecurityStatus *out_status) {
    OmniCpuSecurityStatus st;
    memset(&st, 0, sizeof(st));

    /* Enforce Ring 0 Write-Protect (CR0.WP) so kernel cannot overwrite RO pages */
    uint64_t cr0 = read_cr0();
    cr0 |= CR0_WP_BIT;
    write_cr0(cr0);
    st.wp_enabled = true;

    /* Check CPUID leaf 7 for SMEP, SMAP, UMIP */
    uint32_t max_leaf = 0, ebx = 0, ecx = 0, edx = 0;
    cpuid(0u, 0u, &max_leaf, &ebx, &ecx, &edx);

    uint64_t cr4 = read_cr4();
    if (max_leaf >= 7u) {
        uint32_t eax7 = 0;
        cpuid(7u, 0u, &eax7, &ebx, &ecx, &edx);
        if ((ebx & (1u << 7)) != 0u) {
            cr4 |= CR4_SMEP_BIT;
            st.smep_enabled = true;
        }
        if ((ebx & (1u << 20)) != 0u) {
            cr4 |= CR4_SMAP_BIT;
            st.smap_enabled = true;
        }
        if ((ecx & (1u << 2)) != 0u) {
            cr4 |= CR4_UMIP_BIT;
            st.umip_enabled = true;
        }
        write_cr4(cr4);
    }

    uint32_t low = 0, high = 0;
    __asm__ volatile("rdmsr" : "=a"(low), "=d"(high) : "c"(MSR_IA32_EFER));
    uint64_t efer = ((uint64_t)high << 32) | (uint64_t)low;
    st.nxe_enabled = (efer & EFER_NXE_BIT) != 0ULL;

    if (out_status) {
        *out_status = st;
    }
}

void omni_exception_dispatch(OmniTrapFrame *frame) {
    if (frame && frame->vector == 128u) {
        OmniSyscallRegs sregs;
        sregs.rax = frame->rax;
        sregs.rdi = frame->rdi;
        sregs.rsi = frame->rsi;
        sregs.rdx = frame->rdx;
        omni_syscall_dispatch(g_active_syscall_ctx, &sregs);
        frame->rax = sregs.rax;
        /* Scrub scratch registers on syscall return to prevent kernel info-leaks */
        frame->rcx = 0ULL;
        frame->r11 = 0ULL;
        return;
    }

    if (frame && frame->vector == 14u) {
        uint64_t cr2_val = read_cr2();
        if (omni_handle_page_fault(frame, cr2_val)) {
            return;
        }
    }

    uart_puts("\n[OMNICORE PANIC] Exception CPU vecteur=");
    uart_put_hex64(frame ? frame->vector : 0xFFu);
    if (frame) {
        uart_puts(" err=");
        uart_put_hex64(frame->error_code);
        uart_puts(" rip=");
        uart_put_hex64(frame->rip);
    }
    uart_puts("\n");
    for (;;) {
        __asm__ volatile("cli; hlt");
    }
}

/* Stack-smashing protector callback for freestanding kernel builds */
void __stack_chk_fail(void) {
    uart_puts("\n[OMNICORE SECURITY PANIC] Stack buffer overflow detected (__stack_chk_fail)!\n");
    for (;;) {
        __asm__ volatile("cli; hlt");
    }
}
