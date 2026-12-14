#include "seccomp_omni.h"
#include "omni_freestanding.h"

#if !defined(OMNI_KERNEL_BARE_METAL) && !defined(OMNI_FREESTANDING)
#include <stdio.h>
#else
static void k_str_copy(char *dst, size_t cap, const char *src) {
    if (!dst || cap == 0u) return;
    if (!src) src = "";
    size_t i = 0u;
    while (i + 1u < cap && src[i] != '\0') { dst[i] = src[i]; i++; }
    dst[i] = '\0';
}
static size_t k_append_u64(char *dst, size_t cap, size_t pos, uint64_t val) {
    char tmp[24];
    size_t n = 0u;
    if (val == 0ULL) { tmp[n++] = '0'; }
    else { while (val > 0ULL && n < sizeof(tmp)) { tmp[n++] = (char)('0' + (val % 10ULL)); val /= 10ULL; } }
    while (n > 0u && pos + 1u < cap) { dst[pos++] = tmp[--n]; }
    return pos;
}
static size_t k_append_i64(char *dst, size_t cap, size_t pos, int64_t val) {
    if (val < 0) {
        if (pos + 1u < cap) dst[pos++] = '-';
        return k_append_u64(dst, cap, pos, (uint64_t)(-val));
    }
    return k_append_u64(dst, cap, pos, (uint64_t)val);
}
static size_t k_append_str(char *dst, size_t cap, size_t pos, const char *s) {
    if (!s) s = "";
    while (*s && pos + 1u < cap) { dst[pos++] = *s++; }
    return pos;
}
static void k_format_canonical(
    char *out, size_t cap,
    uint64_t seq, int pid, int persona, int cat, int dec,
    const char *detail, const char *prev_hash
) {
    size_t pos = 0u;
    pos = k_append_u64(out, cap, pos, seq);
    pos = k_append_str(out, cap, pos, "|");
    pos = k_append_i64(out, cap, pos, (int64_t)pid);
    pos = k_append_str(out, cap, pos, "|");
    pos = k_append_i64(out, cap, pos, (int64_t)persona);
    pos = k_append_str(out, cap, pos, "|");
    pos = k_append_i64(out, cap, pos, (int64_t)cat);
    pos = k_append_str(out, cap, pos, "|");
    pos = k_append_i64(out, cap, pos, (int64_t)dec);
    pos = k_append_str(out, cap, pos, "|");
    pos = k_append_str(out, cap, pos, detail);
    pos = k_append_str(out, cap, pos, "|");
    pos = k_append_str(out, cap, pos, prev_hash);
    if (cap > 0u) out[pos < cap ? pos : cap - 1u] = '\0';
}
#endif

static void compute_audit_hash(
    const OmniSeccompAuditRing *audit,
    const char *canonical,
    char out_hex[SECCOMP_HASH_HEX_LEN]
) {
    size_t len = canonical ? strlen(canonical) : 0u;
    if (audit && audit->hmac_sealed) {
        omni_hmac_sha256_hex(audit->hmac_key, sizeof(audit->hmac_key),
                             (const uint8_t *)canonical, len, out_hex);
    } else {
        omni_sha256_hex((const uint8_t *)canonical, len, out_hex);
    }
}

static bool has_unsafe_path_chars_or_traversal(const char *path) {
    if (!path || path[0] == '\0') return true;

    for (size_t i = 0; path[i] != '\0'; i++) {
        unsigned char c = (unsigned char)path[i];
        if (c < 0x20u || c == 0x7Fu) {
            return true; /* Control characters rejected */
        }
    }

    if (strstr(path, "\\\\?\\") != NULL || strstr(path, "\\\\.\\") != NULL) {
        return true; /* Raw Win32 device namespace rejected */
    }

    const char *p = path;
    while (*p != '\0') {
        if (p[0] == '.' && p[1] == '.') {
            bool left_ok  = (p == path) || (p[-1] == '/') || (p[-1] == '\\');
            bool right_ok = (p[2] == '\0') || (p[2] == '/') || (p[2] == '\\');
            if (left_ok && right_ok) {
                return true;
            }
        }
        p++;
    }
    return false;
}

static bool path_matches_prefix_boundary(const char *path, const char *prefix) {
    if (!path || !prefix) return false;
    size_t plen = strlen(prefix);
    if (plen == 0u) return false;
    if (strncmp(path, prefix, plen) != 0) return false;
    /* Prevent prefix-confusion bypass: "/Volumes/Shared" must NOT match "/Volumes/SharedEvil" */
    if (prefix[plen - 1u] == '/') return true;
    return (path[plen] == '/' || path[plen] == '\0');
}

static bool path_is_within_sandbox(const OmniSeccompProfile *prof, const char *path) {
    if (!prof || has_unsafe_path_chars_or_traversal(path)) {
        return false;
    }
    for (size_t i = 0; i < prof->allowed_volume_count; i++) {
        if (path_matches_prefix_boundary(path, prof->allowed_volumes[i])) {
            return true;
        }
    }
    return false;
}

static void record_audit(
    OmniSeccompAuditRing *audit,
    const OmniSeccompProfile *prof,
    OmniSyscallCategory category,
    OmniSeccompDecision decision,
    const char *detail
) {
    if (!audit || !prof || audit->count >= SECCOMP_MAX_AUDIT) {
        return;
    }

    if (audit->count == 0u) {
        memset(audit->last_hash, '0', SECCOMP_HASH_HEX_LEN - 1u);
        audit->last_hash[SECCOMP_HASH_HEX_LEN - 1u] = '\0';
    }

    OmniSeccompAuditEntry *e = &audit->entries[audit->count];
    memset(e, 0, sizeof(*e));
    e->seq = (uint64_t)(audit->count + 1u);
    e->pid = prof->pid;
    e->personality = prof->personality;
    e->category = category;
    e->decision = decision;
#if !defined(OMNI_KERNEL_BARE_METAL) && !defined(OMNI_FREESTANDING)
    snprintf(e->detail, sizeof(e->detail), "%s", detail ? detail : "");
    snprintf(e->prev_hash, sizeof(e->prev_hash), "%s", audit->last_hash);

    char canonical[512];
    snprintf(canonical, sizeof(canonical), "%llu|%d|%d|%d|%d|%s|%s",
             (unsigned long long)e->seq,
             e->pid,
             (int)e->personality,
             (int)e->category,
             (int)e->decision,
             e->detail,
             e->prev_hash);

    compute_audit_hash(audit, canonical, e->entry_hash);
    snprintf(audit->last_hash, sizeof(audit->last_hash), "%s", e->entry_hash);
#else
    k_str_copy(e->detail, sizeof(e->detail), detail ? detail : "");
    k_str_copy(e->prev_hash, sizeof(e->prev_hash), audit->last_hash);

    char canonical[512];
    k_format_canonical(canonical, sizeof(canonical),
                       e->seq, e->pid, (int)e->personality, (int)e->category, (int)e->decision,
                       e->detail, e->prev_hash);

    compute_audit_hash(audit, canonical, e->entry_hash);
    k_str_copy(audit->last_hash, sizeof(audit->last_hash), e->entry_hash);
#endif
    audit->count++;
}

void seccomp_audit_init(OmniSeccompAuditRing *audit, const uint8_t *optional_hmac_key, size_t key_len) {
    if (!audit) return;
    memset(audit, 0, sizeof(*audit));
    memset(audit->last_hash, '0', SECCOMP_HASH_HEX_LEN - 1u);
    audit->last_hash[SECCOMP_HASH_HEX_LEN - 1u] = '\0';
    if (optional_hmac_key && key_len > 0u) {
        size_t copy_len = (key_len < sizeof(audit->hmac_key)) ? key_len : sizeof(audit->hmac_key);
        memcpy(audit->hmac_key, optional_hmac_key, copy_len);
        audit->hmac_sealed = true;
    }
}

void seccomp_profile_init(
    OmniSeccompProfile *prof,
    int pid,
    const char *name,
    OmniPersonality personality,
    bool network_access,
    bool allow_jit,
    bool wx_enforced,
    OmniViolationMode on_violation
) {
    if (!prof) return;
    memset(prof, 0, sizeof(*prof));
    prof->pid = pid;
#if !defined(OMNI_KERNEL_BARE_METAL) && !defined(OMNI_FREESTANDING)
    snprintf(prof->process_name, sizeof(prof->process_name), "%s", name ? name : "unknown");
#else
    k_str_copy(prof->process_name, sizeof(prof->process_name), name ? name : "unknown");
#endif
    prof->personality = personality;
    prof->network_access = network_access;
    prof->allow_jit = allow_jit;
    prof->wx_enforced = wx_enforced;
    prof->on_violation = on_violation;
    prof->max_syscalls_per_window = 0ULL;
    prof->isolated = false;
}

bool seccomp_add_allowed_volume(OmniSeccompProfile *prof, const char *volume_prefix) {
    if (!prof || has_unsafe_path_chars_or_traversal(volume_prefix)) return false;
    if (volume_prefix[0] != '/') return false;
    if (prof->allowed_volume_count >= SECCOMP_MAX_VOLUMES) return false;

#if !defined(OMNI_KERNEL_BARE_METAL) && !defined(OMNI_FREESTANDING)
    snprintf(prof->allowed_volumes[prof->allowed_volume_count],
             SECCOMP_MAX_PATH_LEN, "%s", volume_prefix);
#else
    k_str_copy(prof->allowed_volumes[prof->allowed_volume_count],
               SECCOMP_MAX_PATH_LEN, volume_prefix);
#endif
    prof->allowed_volume_count++;
    return true;
}

OmniSeccompDecision seccomp_evaluate(
    OmniSeccompProfile *prof,
    OmniSeccompAuditRing *audit,
    OmniSyscallCategory category,
    uint64_t arg1,
    uint64_t arg2
) {
    if (!prof) {
        return SECCOMP_DECISION_KILL_ISOLATE;
    }
    if (prof->isolated) {
        return SECCOMP_DECISION_KILL_ISOLATE;
    }

    prof->window_syscall_count++;
    if (prof->max_syscalls_per_window > 0ULL &&
        prof->window_syscall_count > prof->max_syscalls_per_window) {
        prof->denied_syscalls++;
        prof->violations++;
        record_audit(audit, prof, category, SECCOMP_DECISION_KILL_ISOLATE,
                     "Syscall flood / DoS rate limit exceeded");
        return SECCOMP_DECISION_KILL_ISOLATE;
    }

    OmniSeccompDecision dec = SECCOMP_DECISION_ALLOW;
    char detail[160];
#if !defined(OMNI_KERNEL_BARE_METAL) && !defined(OMNI_FREESTANDING)
    snprintf(detail, sizeof(detail), "ok");
#else
    k_str_copy(detail, sizeof(detail), "ok");
#endif

    switch (category) {
        case SYSCALL_CAT_RAW_DRIVER_IO:
            dec = SECCOMP_DECISION_KILL_ISOLATE;
#if !defined(OMNI_KERNEL_BARE_METAL) && !defined(OMNI_FREESTANDING)
            snprintf(detail, sizeof(detail), "RAW_DRIVER_IO forbidden for %s", prof->process_name);
#else
            k_str_copy(detail, sizeof(detail), "RAW_DRIVER_IO forbidden");
#endif
            break;

        case SYSCALL_CAT_CONSOLE_LOG:
            if (arg1 == 0ULL || arg2 == 0ULL || arg2 > 4096ULL) {
                dec = SECCOMP_DECISION_DENY_ERR;
#if !defined(OMNI_KERNEL_BARE_METAL) && !defined(OMNI_FREESTANDING)
                snprintf(detail, sizeof(detail), "Invalid console log buffer/len");
#else
                k_str_copy(detail, sizeof(detail), "Invalid console log buffer/len");
#endif
            }
            break;

        case SYSCALL_CAT_MEM_MAP: {
            bool w = (arg2 & MEM_FLAG_WRITE) != 0;
            bool x = (arg2 & MEM_FLAG_EXEC) != 0;
            if (prof->wx_enforced && w && x && !prof->allow_jit) {
                dec = (prof->on_violation == VIOLATION_KILL_ISOLATE)
                          ? SECCOMP_DECISION_KILL_ISOLATE
                          : SECCOMP_DECISION_DENY_ERR;
#if !defined(OMNI_KERNEL_BARE_METAL) && !defined(OMNI_FREESTANDING)
                snprintf(detail, sizeof(detail), "W^X violation (RWX requested, size=%llu)",
                         (unsigned long long)arg1);
#else
                k_str_copy(detail, sizeof(detail), "W^X violation");
#endif
            }
            break;
        }

        case SYSCALL_CAT_NET_SOCKET:
            if (!prof->network_access) {
                dec = (prof->on_violation == VIOLATION_KILL_ISOLATE)
                          ? SECCOMP_DECISION_KILL_ISOLATE
                          : SECCOMP_DECISION_DENY_ERR;
#if !defined(OMNI_KERNEL_BARE_METAL) && !defined(OMNI_FREESTANDING)
                snprintf(detail, sizeof(detail), "Network access denied by sandbox policy");
#else
                k_str_copy(detail, sizeof(detail), "Network access denied");
#endif
            }
            break;

        case SYSCALL_CAT_FILE_OPEN:
        case SYSCALL_CAT_FILE_WRITE: {
            const char *path = (const char *)(uintptr_t)arg1;
            if (!path_is_within_sandbox(prof, path)) {
                dec = (prof->on_violation == VIOLATION_KILL_ISOLATE)
                          ? SECCOMP_DECISION_KILL_ISOLATE
                          : SECCOMP_DECISION_DENY_ERR;
#if !defined(OMNI_KERNEL_BARE_METAL) && !defined(OMNI_FREESTANDING)
                snprintf(detail, sizeof(detail), "Path outside sandbox or traversal: %s",
                         path ? path : "(null)");
#else
                k_str_copy(detail, sizeof(detail), "Path outside sandbox");
#endif
            }
            break;
        }

        case SYSCALL_CAT_IPC_SEND:
            if (arg2 == 0ULL || arg2 > 65536ULL) {
                dec = SECCOMP_DECISION_DENY_ERR;
#if !defined(OMNI_KERNEL_BARE_METAL) && !defined(OMNI_FREESTANDING)
                snprintf(detail, sizeof(detail), "Invalid IPC payload size: %llu",
                         (unsigned long long)arg2);
#else
                k_str_copy(detail, sizeof(detail), "Invalid IPC payload size");
#endif
            }
            break;

        default:
            dec = SECCOMP_DECISION_KILL_ISOLATE;
#if !defined(OMNI_KERNEL_BARE_METAL) && !defined(OMNI_FREESTANDING)
            snprintf(detail, sizeof(detail), "Unknown syscall category %d", (int)category);
#else
            k_str_copy(detail, sizeof(detail), "Unknown syscall category");
#endif
            break;
    }

    if (dec == SECCOMP_DECISION_ALLOW) {
        prof->allowed_syscalls++;
    } else {
        prof->denied_syscalls++;
        prof->violations++;
    }

    record_audit(audit, prof, category, dec, detail);
    return dec;
}

void seccomp_apply_decision(OmniSeccompProfile *prof, OmniSeccompDecision decision) {
    if (!prof) return;
    if (decision == SECCOMP_DECISION_KILL_ISOLATE) {
        prof->isolated = true;
    }
}

bool seccomp_verify_audit_chain(const OmniSeccompAuditRing *audit) {
    if (!audit) return false;
    char expected_prev[SECCOMP_HASH_HEX_LEN];
    memset(expected_prev, '0', SECCOMP_HASH_HEX_LEN - 1u);
    expected_prev[SECCOMP_HASH_HEX_LEN - 1u] = '\0';

    for (size_t i = 0; i < audit->count; i++) {
        const OmniSeccompAuditEntry *e = &audit->entries[i];
        if (!omni_ct_hex_equal(e->prev_hash, expected_prev, OMNI_SHA256_HEX_LEN)) {
            return false;
        }
        char canonical[512];
        char computed[SECCOMP_HASH_HEX_LEN];
#if !defined(OMNI_KERNEL_BARE_METAL) && !defined(OMNI_FREESTANDING)
        snprintf(canonical, sizeof(canonical), "%llu|%d|%d|%d|%d|%s|%s",
                 (unsigned long long)e->seq,
                 e->pid,
                 (int)e->personality,
                 (int)e->category,
                 (int)e->decision,
                 e->detail,
                 e->prev_hash);
#else
        k_format_canonical(canonical, sizeof(canonical),
                           e->seq, e->pid, (int)e->personality, (int)e->category, (int)e->decision,
                           e->detail, e->prev_hash);
#endif
        compute_audit_hash(audit, canonical, computed);
        if (!omni_ct_hex_equal(computed, e->entry_hash, OMNI_SHA256_HEX_LEN)) {
            return false;
        }
#if !defined(OMNI_KERNEL_BARE_METAL) && !defined(OMNI_FREESTANDING)
        snprintf(expected_prev, sizeof(expected_prev), "%s", e->entry_hash);
#else
        k_str_copy(expected_prev, sizeof(expected_prev), e->entry_hash);
#endif
    }
    return true;
}
