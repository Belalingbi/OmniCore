#ifndef OMNI_SYSCALL_H
#define OMNI_SYSCALL_H

#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>
#include "seccomp_omni.h"
#include "omnimmu_paging.h"

typedef enum {
    OMNI_SYS_WRITE_LOG   = 1,
    OMNI_SYS_GET_PID     = 2,
    OMNI_SYS_GET_PERSONA = 3,
    OMNI_SYS_OPEN_PATH   = 4,
    OMNI_SYS_OPEN_SOCKET = 5,
    OMNI_SYS_MEM_ALLOC   = 6,
    OMNI_SYS_IPC_SEND    = 7
} OmniSysNum;

#define OMNI_ERR_ENOSYS  (-38LL)
#define OMNI_ERR_EPERM   (-1LL)
#define OMNI_ERR_EFAULT  (-14LL)
#define OMNI_ERR_EINVAL  (-22LL)

typedef struct {
    uint64_t rax;
    uint64_t rdi;
    uint64_t rsi;
    uint64_t rdx;
} OmniSyscallRegs;

typedef struct {
    int pid;
    OmniPersonality personality;
    OmniAddressSpace *addr_space;
    OmniSeccompProfile *seccomp;
    OmniSeccompAuditRing *audit;
    uint64_t syscalls_handled;
    uint64_t syscalls_blocked;
    uint64_t faults_prevented;
} OmniSyscallContext;

uint64_t omni_translate_syscall_nr(OmniPersonality persona, uint64_t raw_nr);
bool omni_copy_from_user(const OmniSyscallContext *ctx, void *dst, uint64_t user_va, size_t len);
bool omni_copy_user_cstr(const OmniSyscallContext *ctx, char *dst, size_t dst_cap, uint64_t user_va);
int64_t omni_syscall_dispatch(OmniSyscallContext *ctx, OmniSyscallRegs *regs);

#endif /* OMNI_SYSCALL_H */
