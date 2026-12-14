#ifndef OMNI_ABI_RUNTIME_H
#define OMNI_ABI_RUNTIME_H

#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>
#include "omni_types.h"
#include "omnimmu_paging.h"
#include "seccomp_omni.h"
#include "uvfs_manager.h"
#include "omni_firewall.h"
#include "omni_bin_loader.h"

#define OMNI_ABI_MAX_HANDLES 32u
#define OMNI_ABI_MAX_PORTS   16u

typedef enum {
    ABI_RES_NONE = 0,
    ABI_RES_FD,
    ABI_RES_WIN_HANDLE,
    ABI_RES_MACH_PORT,
    ABI_RES_BINDER_NODE,
    ABI_RES_SOCKET
} OmniAbiResourceKind;

typedef struct {
    uint32_t handle_id;
    OmniAbiResourceKind kind;
    char target[128];
    uint32_t rights;
    bool open;
} OmniAbiHandle;

typedef struct {
    int pid;
    OmniPersonality personality;
    OmniLoadedImage image;
    OmniAddressSpace *addr_space;
    OmniPageTable *pt_pool;
    size_t pt_pool_count;
    OmniSeccompProfile seccomp;
    UvfsSandboxContext uvfs_sb;
    OmniNetAppPolicy firewall;
    OmniAbiHandle handles[OMNI_ABI_MAX_HANDLES];
    size_t handle_count;
    uint64_t next_mmap_va;
    uint64_t next_pa_cursor;
    uint64_t abi_calls_ok;
    uint64_t abi_calls_denied;
} OmniAbiProcess;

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
);

/* Linux POSIX / ELF64 ABI calls */
int64_t omni_abi_linux_openat(OmniAbiProcess *proc, UvfsManager *uvfs, OmniSeccompAuditRing *audit, const char *path, uint32_t access_mask);
uint64_t omni_abi_linux_mmap(OmniAbiProcess *proc, OmniSeccompAuditRing *audit, size_t size_bytes, uint32_t prot_flags);

/* Windows NT / Win32 ABI calls */
uint32_t omni_abi_win_create_file(OmniAbiProcess *proc, UvfsManager *uvfs, OmniSeccompAuditRing *audit, const char *win_path, uint32_t access_mask);
bool omni_abi_win_reg_set(OmniAbiProcess *proc, UvfsManager *uvfs, const char *key, const char *val);
bool omni_abi_win_reg_get(OmniAbiProcess *proc, UvfsManager *uvfs, int target_pid, const char *key, char out_val[128]);

/* macOS XNU / Mach-O ABI calls */
uint32_t omni_abi_mach_port_allocate(OmniAbiProcess *proc, const char *service_name);
bool omni_abi_mach_msg_send(OmniAbiProcess *proc, OmniSeccompAuditRing *audit, uint32_t port, size_t msg_bytes);

/* Android ART / Bionic / Binder ABI calls */
uint32_t omni_abi_binder_open_channel(OmniAbiProcess *proc, const char *service_name);
bool omni_abi_binder_transact(OmniAbiProcess *proc, OmniSeccompAuditRing *audit, uint32_t binder_handle, uint32_t code, size_t payload_bytes);

#endif /* OMNI_ABI_RUNTIME_H */
