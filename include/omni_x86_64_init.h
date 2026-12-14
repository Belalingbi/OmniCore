#ifndef OMNI_X86_64_INIT_H
#define OMNI_X86_64_INIT_H

#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>

#define COM1_PORT_BASE 0x3F8u

/* GDT Selectors (Ring 0 & Ring 3 + 16-byte TSS) */
#define OMNI_SEL_NULL        0x00u
#define OMNI_SEL_KERNEL_CODE 0x08u
#define OMNI_SEL_KERNEL_DATA 0x10u
#define OMNI_SEL_USER_DATA   0x1Bu /* 0x18 | RPL 3 */
#define OMNI_SEL_USER_CODE   0x23u /* 0x20 | RPL 3 */
#define OMNI_SEL_TSS64       0x28u /* Occupies GDT slots 5 and 6 */

typedef struct __attribute__((packed)) {
    uint16_t limit;
    uint64_t base;
} OmniDescriptorPtr;

typedef struct __attribute__((packed)) {
    uint16_t offset_low;
    uint16_t selector;
    uint8_t  ist;
    uint8_t  type_attr;
    uint16_t offset_mid;
    uint32_t offset_high;
    uint32_t zero;
} OmniIdtGate64;

typedef struct {
    uint64_t r15, r14, r13, r12, r11, r10, r9, r8;
    uint64_t rdi, rsi, rbp, rbx, rdx, rcx, rax;
    uint64_t vector;
    uint64_t error_code;
    uint64_t rip;
    uint64_t cs;
    uint64_t rflags;
    uint64_t rsp;
    uint64_t ss;
} OmniTrapFrame;

typedef struct {
    bool wp_enabled;
    bool nxe_enabled;
    bool smep_enabled;
    bool smap_enabled;
    bool umip_enabled;
} OmniCpuSecurityStatus;

void uart_init(void);
void uart_putc(char c);
void uart_puts(const char *s);
void uart_put_hex64(uint64_t val);

void omni_gdt_init(void);
void omni_idt_init(void);
void omni_idt_set_ist(uint8_t vec, uint8_t ist_index);
void omni_cpu_security_init(OmniCpuSecurityStatus *out_status);
void omni_exception_dispatch(OmniTrapFrame *frame);

#endif /* OMNI_X86_64_INIT_H */
