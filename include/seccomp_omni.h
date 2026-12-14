#ifndef SECCOMP_OMNI_H
#define SECCOMP_OMNI_H

#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>
#include "omni_types.h"
#include "omni_sha256.h"

#define SECCOMP_MAX_VOLUMES     8
#define SECCOMP_MAX_PATH_LEN    OMNI_MAX_PATH_LEN
#define SECCOMP_MAX_AUDIT       128
#define SECCOMP_HASH_HEX_LEN    OMNI_HASH_HEX_LEN

typedef enum {
    SYSCALL_CAT_FILE_OPEN = 1,
    SYSCALL_CAT_FILE_WRITE,
    SYSCALL_CAT_CONSOLE_LOG,
    SYSCALL_CAT_MEM_MAP,
    SYSCALL_CAT_NET_SOCKET,
    SYSCALL_CAT_IPC_SEND,
    SYSCALL_CAT_RAW_DRIVER_IO
} OmniSyscallCategory;

typedef enum {
    MEM_FLAG_READ  = 1u << 0,
    MEM_FLAG_WRITE = 1u << 1,
    MEM_FLAG_EXEC  = 1u << 2
} OmniMemFlags;

typedef enum {
    VIOLATION_DENY_ERR = 0,
    VIOLATION_KILL_ISOLATE
} OmniViolationMode;

typedef enum {
    SECCOMP_DECISION_ALLOW = 0,
    SECCOMP_DECISION_DENY_ERR,
    SECCOMP_DECISION_KILL_ISOLATE
} OmniSeccompDecision;

typedef struct {
    int pid;
    char process_name[64];
    OmniPersonality personality;
    bool network_access;
    bool allow_jit;
    bool wx_enforced;
    OmniViolationMode on_violation;
    char allowed_volumes[SECCOMP_MAX_VOLUMES][SECCOMP_MAX_PATH_LEN];
    size_t allowed_volume_count;
    uint64_t allowed_syscalls;
    uint64_t denied_syscalls;
    uint64_t violations;
    uint64_t max_syscalls_per_window; /* Anti-DoS rate limit (0 = unlimited) */
    uint64_t window_syscall_count;
    bool isolated;
} OmniSeccompProfile;

typedef struct {
    uint64_t seq;
    int pid;
    OmniPersonality personality;
    OmniSyscallCategory category;
    OmniSeccompDecision decision;
    char detail[160];
    char prev_hash[SECCOMP_HASH_HEX_LEN];
    char entry_hash[SECCOMP_HASH_HEX_LEN];
} OmniSeccompAuditEntry;

typedef struct {
    OmniSeccompAuditEntry entries[SECCOMP_MAX_AUDIT];
    size_t count;
    char last_hash[SECCOMP_HASH_HEX_LEN];
    bool hmac_sealed;
    uint8_t hmac_key[32];
} OmniSeccompAuditRing;

void seccomp_audit_init(OmniSeccompAuditRing *audit, const uint8_t *optional_hmac_key, size_t key_len);

void seccomp_profile_init(
    OmniSeccompProfile *prof,
    int pid,
    const char *name,
    OmniPersonality personality,
    bool network_access,
    bool allow_jit,
    bool wx_enforced,
    OmniViolationMode on_violation
);

bool seccomp_add_allowed_volume(OmniSeccompProfile *prof, const char *volume_prefix);

OmniSeccompDecision seccomp_evaluate(
    OmniSeccompProfile *prof,
    OmniSeccompAuditRing *audit,
    OmniSyscallCategory category,
    uint64_t arg1,
    uint64_t arg2
);

void seccomp_apply_decision(OmniSeccompProfile *prof, OmniSeccompDecision decision);
bool seccomp_verify_audit_chain(const OmniSeccompAuditRing *audit);

#endif /* SECCOMP_OMNI_H */
