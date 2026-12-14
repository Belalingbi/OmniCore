#ifndef UVFS_MANAGER_H
#define UVFS_MANAGER_H

#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>
#include "omni_types.h"

#define UVFS_MAX_MOUNTS         16
#define UVFS_MAX_FILES          64
#define UVFS_MAX_REG_KEYS       64
#define UVFS_MAX_PATH_LEN       OMNI_MAX_PATH_LEN
#define UVFS_MAX_SANDBOX_VOLS   8

typedef enum {
    UVFS_FS_EXT4 = 1,
    UVFS_FS_NTFS,
    UVFS_FS_APFS,
    UVFS_FS_VIRTUAL
} UvfsFsType;

typedef enum {
    UVFS_ACCESS_READ  = 1u << 0,
    UVFS_ACCESS_WRITE = 1u << 1
} UvfsAccessMode;

typedef struct {
    char mount_point[UVFS_MAX_PATH_LEN];
    UvfsFsType fs_type;
    bool case_sensitive;
    bool read_only;
} UvfsMountEntry;

typedef struct {
    char canonical_path[UVFS_MAX_PATH_LEN];
    UvfsFsType fs_type;
    uint32_t posix_mode;
    uint64_t size_bytes;
    bool is_ads_stream;
    bool in_use;
} UvfsVNode;

typedef struct {
    int owner_pid;
    char key_path[128];
    char value[128];
    bool read_only;
} UvfsRegistryEntry;

typedef struct {
    int pid;
    OmniPersonality persona;
    char allowed_volumes[UVFS_MAX_SANDBOX_VOLS][UVFS_MAX_PATH_LEN];
    size_t allowed_count;
} UvfsSandboxContext;

typedef struct {
    UvfsMountEntry mounts[UVFS_MAX_MOUNTS];
    size_t mount_count;
    UvfsVNode files[UVFS_MAX_FILES];
    size_t file_count;
    UvfsRegistryEntry reg_keys[UVFS_MAX_REG_KEYS];
    size_t reg_count;
    uint64_t rejected_traversal;
    uint64_t rejected_sandbox;
    uint64_t rejected_reg_isolation;
} UvfsManager;

void uvfs_init(UvfsManager *mgr);
bool uvfs_is_path_within_prefix(const char *canonical_path, const char *prefix);

bool uvfs_mount(
    UvfsManager *mgr,
    const char *mount_point,
    UvfsFsType fs_type,
    bool case_sensitive,
    bool read_only
);

bool uvfs_normalize_path(
    const UvfsManager *mgr,
    OmniPersonality persona,
    const char *raw_path,
    char out_canonical[UVFS_MAX_PATH_LEN],
    UvfsFsType *out_fs_type
);

bool uvfs_register_file(
    UvfsManager *mgr,
    const char *canonical_path,
    uint32_t posix_mode,
    uint64_t size_bytes
);

bool uvfs_open_file(
    UvfsManager *mgr,
    UvfsSandboxContext *sandbox,
    const char *raw_path,
    uint32_t access_mask,
    UvfsVNode *out_node
);

/* Virtual Windows Registry with per-PID hive isolation */
bool uvfs_vreg_set(
    UvfsManager *mgr,
    int pid,
    const char *key_path,
    const char *value,
    bool read_only
);
bool uvfs_vreg_get(
    UvfsManager *mgr,
    int requester_pid,
    int target_pid,
    const char *key_path,
    char out_val[128]
);

#endif /* UVFS_MANAGER_H */
