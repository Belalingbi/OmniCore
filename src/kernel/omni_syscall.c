#include "omni_syscall.h"
#include "omni_x86_64_init.h"
#include "omni_freestanding.h"

#if !defined(OMNI_KERNEL_BARE_METAL)
#include <stdio.h>
#endif

uint64_t omni_translate_syscall_nr(OmniPersonality persona, uint64_t raw_nr) {
    switch (persona) {
        case PERSONALITY_LINUX:
            if (raw_nr == 1ULL)   return OMNI_SYS_WRITE_LOG;
            if (raw_nr == 39ULL)  return OMNI_SYS_GET_PID;
            if (raw_nr == 257ULL) return OMNI_SYS_OPEN_PATH;   /* openat */
            if (raw_nr == 41ULL)  return OMNI_SYS_OPEN_SOCKET; /* socket */
            if (raw_nr == 9ULL)   return OMNI_SYS_MEM_ALLOC;   /* mmap */
            return raw_nr;

        case PERSONALITY_MACOS:
            if (raw_nr == 4ULL)   return OMNI_SYS_WRITE_LOG;
            if (raw_nr == 20ULL)  return OMNI_SYS_GET_PID;
            if (raw_nr == 5ULL)   return OMNI_SYS_OPEN_PATH;
            if (raw_nr == 97ULL)  return OMNI_SYS_OPEN_SOCKET;
            if (raw_nr == 197ULL) return OMNI_SYS_MEM_ALLOC;
            return raw_nr;

        case PERSONALITY_WINDOWS:
            if (raw_nr == 0x55ULL) return OMNI_SYS_OPEN_PATH;   /* NtCreateFile */
            if (raw_nr == 0x18ULL) return OMNI_SYS_MEM_ALLOC;   /* NtAllocateVirtualMemory */
            return raw_nr;

        case PERSONALITY_ANDROID:
            if (raw_nr == 64ULL)  return OMNI_SYS_WRITE_LOG;   /* Bionic write */
            if (raw_nr == 172ULL) return OMNI_SYS_GET_PID;     /* Bionic getpid */
            if (raw_nr == 56ULL)  return OMNI_SYS_OPEN_PATH;   /* Bionic openat */
            if (raw_nr == 198ULL) return OMNI_SYS_OPEN_SOCKET; /* Bionic socket */
            return raw_nr;

        default:
            return raw_nr;
    }
}

bool omni_copy_from_user(const OmniSyscallContext *ctx, void *dst, uint64_t user_va, size_t len) {
    if (!ctx || !dst || len == 0u || user_va == 0ULL) return false;
    uint64_t end_va = 0ULL;
    if (omni_add_overflow_u64(user_va, (uint64_t)len, &end_va)) return false;

    /* Reject any kernel-space pointer passed from Ring 3 (prevents Ring 0 arbitrary read) */
    if (!omni_is_canonical_user_addr(user_va) || !omni_is_canonical_user_addr(end_va - 1ULL)) {
        return false;
    }

    if (ctx->addr_space != NULL) {
        if (!omnimmu_verify_user_range(ctx->addr_space, user_va, len, false)) {
            return false;
        }
    }

    memcpy(dst, (const void *)(uintptr_t)user_va, len);
    return true;
}

bool omni_copy_user_cstr(const OmniSyscallContext *ctx, char *dst, size_t dst_cap, uint64_t user_va) {
    if (!ctx || !dst || dst_cap == 0u || user_va == 0ULL) return false;
    if (!omni_is_canonical_user_addr(user_va)) return false;

    const char *src = (const char *)(uintptr_t)user_va;
    size_t i = 0u;
    for (; i + 1u < dst_cap; i++) {
        uint64_t cur_va = user_va + (uint64_t)i;
        if (!omni_is_canonical_user_addr(cur_va)) {
            dst[0] = '\0';
            return false;
        }
        if (ctx->addr_space != NULL &&
            (i == 0u || (cur_va & (OMNIMMU_PAGE_SIZE - 1ULL)) == 0ULL)) {
            if (!omnimmu_verify_user_range(ctx->addr_space, cur_va, 1u, false)) {
                dst[0] = '\0';
                return false;
            }
        }
        char c = src[i];
        dst[i] = c;
        if (c == '\0') {
            return true;
        }
    }
    dst[dst_cap - 1u] = '\0';
    return false; /* Unterminated string exceeding cap */
}

static void emit_syscall_log(const char *msg, size_t len) {
    if (!msg || len == 0u) return;
    size_t bounded = (len < 128u) ? len : 127u;
    char tmp[128];
    memcpy(tmp, msg, bounded);
    tmp[bounded] = '\0';
#if defined(OMNI_KERNEL_BARE_METAL)
    uart_puts("[SYSCALL_LOG] ");
    uart_puts(tmp);
    uart_puts("\n");
#else
    printf("[SYSCALL_LOG] %s\n", tmp);
#endif
}

int64_t omni_syscall_dispatch(OmniSyscallContext *ctx, OmniSyscallRegs *regs) {
    if (!ctx || !regs) {
        return OMNI_ERR_EINVAL;
    }

    if (ctx->seccomp && ctx->seccomp->isolated) {
        ctx->syscalls_blocked++;
        regs->rax = (uint64_t)OMNI_ERR_EPERM;
        return OMNI_ERR_EPERM;
    }

    uint64_t sys_nr = omni_translate_syscall_nr(ctx->personality, regs->rax);
    int64_t ret = OMNI_ERR_ENOSYS;

    switch (sys_nr) {
        case OMNI_SYS_GET_PID:
            ret = (int64_t)ctx->pid;
            break;

        case OMNI_SYS_GET_PERSONA:
            ret = (int64_t)ctx->personality;
            break;

        case OMNI_SYS_WRITE_LOG: {
            size_t len = (size_t)regs->rsi;
            if (len == 0u || len > 128u) {
                ret = OMNI_ERR_EINVAL;
                break;
            }
            if (ctx->seccomp) {
                OmniSeccompDecision dec = seccomp_evaluate(
                    ctx->seccomp, ctx->audit, SYSCALL_CAT_CONSOLE_LOG, regs->rdi, (uint64_t)len);
                seccomp_apply_decision(ctx->seccomp, dec);
                if (dec != SECCOMP_DECISION_ALLOW) {
                    ctx->syscalls_blocked++;
                    ret = OMNI_ERR_EPERM;
                    break;
                }
            }
            char safe_buf[128];
            if (!omni_copy_from_user(ctx, safe_buf, regs->rdi, len)) {
                ctx->faults_prevented++;
                ret = OMNI_ERR_EFAULT;
                break;
            }
            emit_syscall_log(safe_buf, len);
            ret = (int64_t)len;
            break;
        }

        case OMNI_SYS_OPEN_PATH: {
            char safe_path[SECCOMP_MAX_PATH_LEN];
            if (!omni_copy_user_cstr(ctx, safe_path, sizeof(safe_path), regs->rdi)) {
                ctx->faults_prevented++;
                ret = OMNI_ERR_EFAULT;
                break;
            }
            if (ctx->seccomp) {
                OmniSeccompDecision dec = seccomp_evaluate(
                    ctx->seccomp, ctx->audit, SYSCALL_CAT_FILE_OPEN, (uint64_t)(uintptr_t)safe_path, regs->rsi);
                seccomp_apply_decision(ctx->seccomp, dec);
                if (dec != SECCOMP_DECISION_ALLOW) {
                    ctx->syscalls_blocked++;
                    ret = OMNI_ERR_EPERM;
                    break;
                }
            }
            ret = 100LL;
            break;
        }

        case OMNI_SYS_OPEN_SOCKET: {
            if (ctx->seccomp) {
                OmniSeccompDecision dec = seccomp_evaluate(
                    ctx->seccomp, ctx->audit, SYSCALL_CAT_NET_SOCKET, regs->rdi, regs->rsi);
                seccomp_apply_decision(ctx->seccomp, dec);
                if (dec != SECCOMP_DECISION_ALLOW) {
                    ctx->syscalls_blocked++;
                    ret = OMNI_ERR_EPERM;
                    break;
                }
            }
            ret = 200LL;
            break;
        }

        case OMNI_SYS_MEM_ALLOC: {
            if (ctx->seccomp) {
                OmniSeccompDecision dec = seccomp_evaluate(
                    ctx->seccomp, ctx->audit, SYSCALL_CAT_MEM_MAP, regs->rdi, regs->rsi);
                seccomp_apply_decision(ctx->seccomp, dec);
                if (dec != SECCOMP_DECISION_ALLOW) {
                    ctx->syscalls_blocked++;
                    ret = OMNI_ERR_EPERM;
                    break;
                }
            }
            ret = 0x400000LL;
            break;
        }

        case OMNI_SYS_IPC_SEND: {
            if (ctx->seccomp) {
                OmniSeccompDecision dec = seccomp_evaluate(
                    ctx->seccomp, ctx->audit, SYSCALL_CAT_IPC_SEND, regs->rdi, regs->rsi);
                seccomp_apply_decision(ctx->seccomp, dec);
                if (dec != SECCOMP_DECISION_ALLOW) {
                    ctx->syscalls_blocked++;
                    ret = OMNI_ERR_EPERM;
                    break;
                }
            }
            ret = 0LL;
            break;
        }

        default:
            ret = OMNI_ERR_ENOSYS;
            break;
    }

    ctx->syscalls_handled++;
    regs->rax = (uint64_t)ret;
    return ret;
}
