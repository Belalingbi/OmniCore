#ifndef OMNI_TSS_PF_H
#define OMNI_TSS_PF_H

#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>
#include "omni_x86_64_init.h"

#define PF_ERR_PRESENT   (1ULL << 0)
#define PF_ERR_WRITE     (1ULL << 1)
#define PF_ERR_USER      (1ULL << 2)
#define PF_ERR_RSVD_BIT  (1ULL << 3)
#define PF_ERR_IFETCH    (1ULL << 4)

typedef struct __attribute__((packed)) {
    uint32_t reserved0;
    uint64_t rsp0;
    uint64_t rsp1;
    uint64_t rsp2;
    uint64_t reserved1;
    uint64_t ist[7];
    uint64_t reserved2;
    uint16_t reserved3;
    uint16_t iopb_offset;
} OmniTss64;

bool omni_tss_ist1_init(uint16_t tss_sel, uint64_t ist1_stack_top);
bool omni_handle_page_fault(const OmniTrapFrame *frame, uint64_t fault_addr);

#endif /* OMNI_TSS_PF_H */
