#include "omni_abi_runtime.h"
#include <stdio.h>
#include <string.h>

static uint32_t alloc_abi_handle(OmniAbiProcess *proc, OmniAbiResourceKind kind, const char *target, uint32_t rights) {
    if (!proc || proc->handle_count >= OMNI_ABI_MAX_HANDLES) return 0u;
    uint32_t base = (proc->personality == PERSONALITY_WINDOWS) ? 0x1000u :
                    (proc->personality == PERSONALITY_MACOS)   ? 0x2000u :
                    (proc->personality == PERSONALITY_ANDROID) ? 0x3000u : 3u;
    uint32_t hid = base + (uint32_t)(proc->handle_count * ((proc->personality == PERSONALITY_WINDOWS) ? 4u : 1u));
    OmniAbiHandle *h = &proc->handles[proc->handle_count++];
    memset(h, 0, sizeof(*h));
    h->handle_id = hid;
    h->kind = kind;
    snprintf(h->target, sizeof(h->target), "%s", target ? target : "anon");
    h->rights = rights;
    h->open = true;
    return hid;
}

static const OmniAbiHandle *find_abi_handle(const OmniAbiProcess *proc, uint32_t handle_id, OmniAbiResourceKind kind) {
    if (!proc) return NULL;
    for (size_t i = 0; i < proc->handle_count; i++) {
        const OmniAbiHandle *h = &proc->handles[i];
        if (h->open && h->handle_id == handle_id && h->kind == kind) {
            return h;
        }
    }
    return NULL;
}

bool omni_abi_process_init(
    OmniAbiProcess *proc,
    int pid,
    const char *name,
    const OmniLoadedImage *img,
    OmniAddressSpace *as,
    OmniPageTable *pt_pool,
    size_t pt_pool_count,
    const char *allowed_volume,
    bool network_access,
    bool allow_jit
) {
    if (!proc || !img || !as || !pt_pool || pid <= 0) return false;
    memset(proc, 0, sizeof(*proc));
    proc->pid = pid;
    proc->personality = img->personality;
    proc->image = *img;
    proc->addr_space = as;
    proc->pt_pool = pt_pool;
    proc->pt_pool_count = pt_pool_count;
    proc->next_mmap_va = 0x60000000ULL;
    proc->next_pa_cursor = 0x20000000ULL + ((uint64_t)pid * 0x100000ULL);

    seccomp_profile_init(&proc->seccomp, pid, name, img->personality,
                         network_access, allow_jit, true, VIOLATION_KILL_ISOLATE);
    if (allowed_volume && allowed_volume[0] != '\0') {
        seccomp_add_allowed_volume(&proc->seccomp, allowed_volume);
    }

    proc->uvfs_sb.pid = pid;
    proc->uvfs_sb.persona = img->personality;
    if (allowed_volume && allowed_volume[0] != '\0') {
        snprintf(proc->uvfs_sb.allowed_volumes[0], UVFS_MAX_PATH_LEN, "%s", allowed_volume);
        proc->uvfs_sb.allowed_count = 1u;
    }

    omnifw_policy_init(&proc->firewall, pid, img->personality, network_access, false, 1024ULL * 1024ULL);

    if (img->personality == PERSONALITY_LINUX) {
        alloc_abi_handle(proc, ABI_RES_FD, "/dev/stdin", UVFS_ACCESS_READ);
        alloc_abi_handle(proc, ABI_RES_FD, "/dev/stdout", UVFS_ACCESS_WRITE);
        alloc_abi_handle(proc, ABI_RES_FD, "/dev/stderr", UVFS_ACCESS_WRITE);
    }
    return true;
}

int64_t omni_abi_linux_openat(OmniAbiProcess *proc, UvfsManager *uvfs, OmniSeccompAuditRing *audit, const char *path, uint32_t access_mask) {
    if (!proc || proc->personality != PERSONALITY_LINUX || proc->seccomp.isolated || !uvfs || !path) {
        if (proc) proc->abi_calls_denied++;
        return -1;
    }

    char canonical[UVFS_MAX_PATH_LEN];
    UvfsFsType fstype = UVFS_FS_VIRTUAL;
    if (!uvfs_normalize_path(uvfs, PERSONALITY_LINUX, path, canonical, &fstype)) {
        proc->abi_calls_denied++;
        return -1;
    }

    OmniSeccompDecision dec = seccomp_evaluate(&proc->seccomp, audit, SYSCALL_CAT_FILE_OPEN,
                                              (uint64_t)(uintptr_t)canonical, access_mask);
    seccomp_apply_decision(&proc->seccomp, dec);
    if (dec != SECCOMP_DECISION_ALLOW) {
        proc->abi_calls_denied++;
        return -1;
    }

    UvfsVNode node;
    if (!uvfs_open_file(uvfs, &proc->uvfs_sb, path, access_mask, &node)) {
        proc->abi_calls_denied++;
        return -1;
    }

    uint32_t fd = alloc_abi_handle(proc, ABI_RES_FD, node.canonical_path, access_mask);
    if (fd == 0u) {
        proc->abi_calls_denied++;
        return -1;
    }
    proc->abi_calls_ok++;
    return (int64_t)fd;
}

uint64_t omni_abi_linux_mmap(OmniAbiProcess *proc, OmniSeccompAuditRing *audit, size_t size_bytes, uint32_t prot_flags) {
    if (!proc || proc->seccomp.isolated || size_bytes == 0u || (size_bytes % OMNI_PAGE_SIZE) != 0u) {
        if (proc) proc->abi_calls_denied++;
        return 0ULL;
    }

    OmniSeccompDecision dec = seccomp_evaluate(&proc->seccomp, audit, SYSCALL_CAT_MEM_MAP,
                                              (uint64_t)size_bytes, (uint64_t)prot_flags);
    seccomp_apply_decision(&proc->seccomp, dec);
    if (dec != SECCOMP_DECISION_ALLOW) {
        proc->abi_calls_denied++;
        return 0ULL;
    }

    bool w = (prot_flags & MEM_FLAG_WRITE) != 0u;
    bool x = (prot_flags & MEM_FLAG_EXEC) != 0u;
    if (w && x) {
        proc->abi_calls_denied++;
        return 0ULL;
    }
    OmniMemProt mmu_prot = x ? OMNI_PROT_RX : (w ? OMNI_PROT_RW : OMNI_PROT_RO);

    uint64_t base_va = proc->next_mmap_va;
    size_t pages = size_bytes / OMNI_PAGE_SIZE;
    for (size_t i = 0; i < pages; i++) {
        uint64_t va = base_va + (uint64_t)i * OMNI_PAGE_SIZE;
        uint64_t pa = proc->next_pa_cursor;
        if (!omnimmu_map_page(proc->addr_space, va, pa, mmu_prot, true, proc->pt_pool, proc->pt_pool_count)) {
            proc->abi_calls_denied++;
            return 0ULL;
        }
        proc->next_pa_cursor += OMNI_PAGE_SIZE;
    }
    proc->next_mmap_va += (uint64_t)size_bytes + OMNI_PAGE_SIZE; /* Guard page between mappings */
    proc->abi_calls_ok++;
    return base_va;
}

uint32_t omni_abi_win_create_file(OmniAbiProcess *proc, UvfsManager *uvfs, OmniSeccompAuditRing *audit, const char *win_path, uint32_t access_mask) {
    if (!proc || proc->personality != PERSONALITY_WINDOWS || proc->seccomp.isolated || !uvfs || !win_path) {
        if (proc) proc->abi_calls_denied++;
        return 0u;
    }

    char canonical[UVFS_MAX_PATH_LEN];
    UvfsFsType fstype = UVFS_FS_VIRTUAL;
    if (!uvfs_normalize_path(uvfs, PERSONALITY_WINDOWS, win_path, canonical, &fstype)) {
        proc->abi_calls_denied++;
        return 0u;
    }

    OmniSeccompDecision dec = seccomp_evaluate(&proc->seccomp, audit, SYSCALL_CAT_FILE_OPEN,
                                              (uint64_t)(uintptr_t)canonical, access_mask);
    seccomp_apply_decision(&proc->seccomp, dec);
    if (dec != SECCOMP_DECISION_ALLOW) {
        proc->abi_calls_denied++;
        return 0u;
    }

    UvfsVNode node;
    if (!uvfs_open_file(uvfs, &proc->uvfs_sb, win_path, access_mask, &node)) {
        proc->abi_calls_denied++;
        return 0u;
    }

    uint32_t h = alloc_abi_handle(proc, ABI_RES_WIN_HANDLE, node.canonical_path, access_mask);
    if (h == 0u) {
        proc->abi_calls_denied++;
        return 0u;
    }
    proc->abi_calls_ok++;
    return h;
}

bool omni_abi_win_reg_set(OmniAbiProcess *proc, UvfsManager *uvfs, const char *key, const char *val) {
    if (!proc || proc->personality != PERSONALITY_WINDOWS || proc->seccomp.isolated || !uvfs) {
        if (proc) proc->abi_calls_denied++;
        return false;
    }
    if (!uvfs_vreg_set(uvfs, proc->pid, key, val, false)) {
        proc->abi_calls_denied++;
        return false;
    }
    proc->abi_calls_ok++;
    return true;
}

bool omni_abi_win_reg_get(OmniAbiProcess *proc, UvfsManager *uvfs, int target_pid, const char *key, char out_val[128]) {
    if (!proc || proc->personality != PERSONALITY_WINDOWS || proc->seccomp.isolated || !uvfs) {
        if (proc) proc->abi_calls_denied++;
        return false;
    }
    if (!uvfs_vreg_get(uvfs, proc->pid, target_pid, key, out_val)) {
        proc->abi_calls_denied++;
        return false;
    }
    proc->abi_calls_ok++;
    return true;
}

uint32_t omni_abi_mach_port_allocate(OmniAbiProcess *proc, const char *service_name) {
    if (!proc || proc->personality != PERSONALITY_MACOS || proc->seccomp.isolated) {
        if (proc) proc->abi_calls_denied++;
        return 0u;
    }
    uint32_t port = alloc_abi_handle(proc, ABI_RES_MACH_PORT, service_name, 0x3u);
    if (port == 0u) {
        proc->abi_calls_denied++;
        return 0u;
    }
    proc->abi_calls_ok++;
    return port;
}

bool omni_abi_mach_msg_send(OmniAbiProcess *proc, OmniSeccompAuditRing *audit, uint32_t port, size_t msg_bytes) {
    if (!proc || proc->personality != PERSONALITY_MACOS || proc->seccomp.isolated) {
        if (proc) proc->abi_calls_denied++;
        return false;
    }
    if (!find_abi_handle(proc, port, ABI_RES_MACH_PORT)) {
        proc->abi_calls_denied++;
        return false;
    }
    OmniSeccompDecision dec = seccomp_evaluate(&proc->seccomp, audit, SYSCALL_CAT_IPC_SEND,
                                              (uint64_t)port, (uint64_t)msg_bytes);
    seccomp_apply_decision(&proc->seccomp, dec);
    if (dec != SECCOMP_DECISION_ALLOW) {
        proc->abi_calls_denied++;
        return false;
    }
    proc->abi_calls_ok++;
    return true;
}

uint32_t omni_abi_binder_open_channel(OmniAbiProcess *proc, const char *service_name) {
    if (!proc || proc->personality != PERSONALITY_ANDROID || proc->seccomp.isolated) {
        if (proc) proc->abi_calls_denied++;
        return 0u;
    }
    uint32_t h = alloc_abi_handle(proc, ABI_RES_BINDER_NODE, service_name, 0x3u);
    if (h == 0u) {
        proc->abi_calls_denied++;
        return 0u;
    }
    proc->abi_calls_ok++;
    return h;
}

bool omni_abi_binder_transact(OmniAbiProcess *proc, OmniSeccompAuditRing *audit, uint32_t binder_handle, uint32_t code, size_t payload_bytes) {
    (void)code;
    if (!proc || proc->personality != PERSONALITY_ANDROID || proc->seccomp.isolated) {
        if (proc) proc->abi_calls_denied++;
        return false;
    }
    if (!find_abi_handle(proc, binder_handle, ABI_RES_BINDER_NODE)) {
        proc->abi_calls_denied++;
        return false;
    }
    OmniSeccompDecision dec = seccomp_evaluate(&proc->seccomp, audit, SYSCALL_CAT_IPC_SEND,
                                              (uint64_t)binder_handle, (uint64_t)payload_bytes);
    seccomp_apply_decision(&proc->seccomp, dec);
    if (dec != SECCOMP_DECISION_ALLOW) {
        proc->abi_calls_denied++;
        return false;
    }
    proc->abi_calls_ok++;
    return true;
}
