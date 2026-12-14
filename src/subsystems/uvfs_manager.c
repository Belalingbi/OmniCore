#include "uvfs_manager.h"
#include <stdio.h>
#include <string.h>
#include <ctype.h>

static int ci_strcmp(const char *a, const char *b) {
    while (*a && *b) {
        int ca = tolower((unsigned char)*a);
        int cb = tolower((unsigned char)*b);
        if (ca != cb) return ca - cb;
        a++;
        b++;
    }
    return tolower((unsigned char)*a) - tolower((unsigned char)*b);
}

static bool has_unsafe_chars_or_traversal(const char *path) {
    if (!path || path[0] == '\0') return true;
    for (size_t i = 0; path[i] != '\0'; i++) {
        unsigned char c = (unsigned char)path[i];
        if (c < 0x20u || c == 0x7Fu) return true;
    }
    if (strstr(path, "\\\\?\\") != NULL || strstr(path, "\\\\.\\") != NULL) {
        return true;
    }
    const char *p = path;
    while (*p != '\0') {
        if (p[0] == '.' && p[1] == '.') {
            bool start_ok = (p == path) || (p[-1] == '/') || (p[-1] == '\\');
            bool end_ok   = (p[2] == '\0') || (p[2] == '/') || (p[2] == '\\');
            if (start_ok && end_ok) {
                return true;
            }
        }
        p++;
    }
    return false;
}

static void sanitize_slashes(const char *src, char *dst, size_t dst_size) {
    size_t j = 0u;
    bool prev_slash = false;

    for (size_t i = 0u; src[i] != '\0' && j + 1u < dst_size; i++) {
        char c = src[i];
        if (c == '\\') c = '/';
        if (c == '/') {
            if (prev_slash) continue;
            prev_slash = true;
        } else {
            prev_slash = false;
        }
        dst[j++] = c;
    }
    dst[j] = '\0';
}

bool uvfs_is_path_within_prefix(const char *canonical_path, const char *prefix) {
    if (!canonical_path || !prefix || prefix[0] == '\0') return false;
    size_t plen = strlen(prefix);
    if (strncmp(canonical_path, prefix, plen) != 0) return false;
    if (prefix[plen - 1u] == '/') return true;
    return (canonical_path[plen] == '/' || canonical_path[plen] == '\0');
}

static const UvfsMountEntry *find_best_mount(const UvfsManager *mgr, const char *path) {
    const UvfsMountEntry *best = NULL;
    size_t best_len = 0u;

    for (size_t i = 0; i < mgr->mount_count; i++) {
        const UvfsMountEntry *m = &mgr->mounts[i];
        size_t mlen = strlen(m->mount_point);
        if (uvfs_is_path_within_prefix(path, m->mount_point) && mlen > best_len) {
            best = m;
            best_len = mlen;
        }
    }
    return best;
}

static bool sandbox_allows_path(const UvfsSandboxContext *sb, const char *canonical) {
    if (!sb || !canonical || canonical[0] == '\0') return false;
    for (size_t i = 0; i < sb->allowed_count; i++) {
        if (uvfs_is_path_within_prefix(canonical, sb->allowed_volumes[i])) {
            return true;
        }
    }
    return false;
}

void uvfs_init(UvfsManager *mgr) {
    if (!mgr) return;
    memset(mgr, 0, sizeof(*mgr));
}

bool uvfs_mount(
    UvfsManager *mgr,
    const char *mount_point,
    UvfsFsType fs_type,
    bool case_sensitive,
    bool read_only
) {
    if (!mgr || !mount_point || mount_point[0] != '/') return false;
    if (has_unsafe_chars_or_traversal(mount_point)) return false;
    if (mgr->mount_count >= UVFS_MAX_MOUNTS) return false;

    UvfsMountEntry *m = &mgr->mounts[mgr->mount_count++];
    memset(m, 0, sizeof(*m));
    snprintf(m->mount_point, sizeof(m->mount_point), "%s", mount_point);
    m->fs_type = fs_type;
    m->case_sensitive = case_sensitive;
    m->read_only = read_only;
    return true;
}

bool uvfs_normalize_path(
    const UvfsManager *mgr,
    OmniPersonality persona,
    const char *raw_path,
    char out_canonical[UVFS_MAX_PATH_LEN],
    UvfsFsType *out_fs_type
) {
    if (!mgr || !raw_path || !out_canonical || raw_path[0] == '\0') return false;
    if (has_unsafe_chars_or_traversal(raw_path)) return false;

    char expanded[UVFS_MAX_PATH_LEN];
    if (persona == PERSONALITY_WINDOWS &&
        isalpha((unsigned char)raw_path[0]) &&
        raw_path[1] == ':' &&
        (raw_path[2] == '\\' || raw_path[2] == '/')) {
        char drive_upper = (char)toupper((unsigned char)raw_path[0]);
        snprintf(expanded, sizeof(expanded), "/Volumes/Drive_%c%s", drive_upper, raw_path + 2);
    } else if (persona == PERSONALITY_MACOS && raw_path[0] != '/') {
        snprintf(expanded, sizeof(expanded), "/Volumes/MacData/%s", raw_path);
    } else if (persona == PERSONALITY_ANDROID && raw_path[0] != '/') {
        snprintf(expanded, sizeof(expanded), "/Volumes/AndroidData/%s", raw_path);
    } else {
        snprintf(expanded, sizeof(expanded), "%s", raw_path);
    }

    sanitize_slashes(expanded, out_canonical, UVFS_MAX_PATH_LEN);
    if (has_unsafe_chars_or_traversal(out_canonical) || out_canonical[0] != '/') {
        return false;
    }

    const UvfsMountEntry *m = find_best_mount(mgr, out_canonical);
    if (out_fs_type) {
        *out_fs_type = m ? m->fs_type : UVFS_FS_VIRTUAL;
    }
    return true;
}

bool uvfs_register_file(
    UvfsManager *mgr,
    const char *canonical_path,
    uint32_t posix_mode,
    uint64_t size_bytes
) {
    if (!mgr || !canonical_path || canonical_path[0] != '/') return false;
    if (has_unsafe_chars_or_traversal(canonical_path)) return false;
    if (mgr->file_count >= UVFS_MAX_FILES) return false;

    UvfsVNode *node = &mgr->files[mgr->file_count++];
    memset(node, 0, sizeof(*node));
    snprintf(node->canonical_path, sizeof(node->canonical_path), "%s", canonical_path);

    const UvfsMountEntry *m = find_best_mount(mgr, canonical_path);
    node->fs_type = m ? m->fs_type : UVFS_FS_VIRTUAL;
    node->posix_mode = posix_mode;
    node->size_bytes = size_bytes;
    node->is_ads_stream = (strchr(canonical_path, ':') != NULL);
    node->in_use = true;
    return true;
}

bool uvfs_open_file(
    UvfsManager *mgr,
    UvfsSandboxContext *sandbox,
    const char *raw_path,
    uint32_t access_mask,
    UvfsVNode *out_node
) {
    if (!mgr || !sandbox || !raw_path) return false;

    if (has_unsafe_chars_or_traversal(raw_path)) {
        mgr->rejected_traversal++;
        return false;
    }

    char canonical[UVFS_MAX_PATH_LEN];
    UvfsFsType fstype = UVFS_FS_VIRTUAL;
    if (!uvfs_normalize_path(mgr, sandbox->persona, raw_path, canonical, &fstype)) {
        mgr->rejected_traversal++;
        return false;
    }

    if (!sandbox_allows_path(sandbox, canonical)) {
        mgr->rejected_sandbox++;
        return false;
    }

    const UvfsMountEntry *m = find_best_mount(mgr, canonical);
    if (m && m->read_only && ((access_mask & UVFS_ACCESS_WRITE) != 0u)) {
        return false;
    }

    for (size_t i = 0; i < mgr->file_count; i++) {
        const UvfsVNode *v = &mgr->files[i];
        if (!v->in_use) continue;
        bool match = (m && !m->case_sensitive)
                         ? (ci_strcmp(v->canonical_path, canonical) == 0)
                         : (strcmp(v->canonical_path, canonical) == 0);
        if (match) {
            if (out_node) {
                *out_node = *v;
            }
            return true;
        }
    }

    return false;
}

bool uvfs_vreg_set(
    UvfsManager *mgr,
    int pid,
    const char *key_path,
    const char *value,
    bool read_only
) {
    if (!mgr || !key_path || !value || key_path[0] == '\0') return false;
    for (size_t i = 0; i < mgr->reg_count; i++) {
        UvfsRegistryEntry *e = &mgr->reg_keys[i];
        if (e->owner_pid == pid && strcmp(e->key_path, key_path) == 0) {
            if (e->read_only) return false;
            snprintf(e->value, sizeof(e->value), "%s", value);
            e->read_only = read_only;
            return true;
        }
    }
    if (mgr->reg_count >= UVFS_MAX_REG_KEYS) return false;
    UvfsRegistryEntry *e = &mgr->reg_keys[mgr->reg_count++];
    e->owner_pid = pid;
    snprintf(e->key_path, sizeof(e->key_path), "%s", key_path);
    snprintf(e->value, sizeof(e->value), "%s", value);
    e->read_only = read_only;
    return true;
}

bool uvfs_vreg_get(
    UvfsManager *mgr,
    int requester_pid,
    int target_pid,
    const char *key_path,
    char out_val[128]
) {
    if (!mgr || !key_path || !out_val) return false;
    /* Strict per-PID hive isolation: PID A cannot read PID B's private registry keys */
    if (target_pid != 0 && requester_pid != target_pid) {
        mgr->rejected_reg_isolation++;
        return false;
    }
    for (size_t i = 0; i < mgr->reg_count; i++) {
        const UvfsRegistryEntry *e = &mgr->reg_keys[i];
        if (e->owner_pid == target_pid && strcmp(e->key_path, key_path) == 0) {
            snprintf(out_val, 128u, "%s", e->value);
            return true;
        }
    }
    return false;
}
