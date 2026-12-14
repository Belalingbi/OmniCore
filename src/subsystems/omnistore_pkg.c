#include "omnistore_pkg.h"
#include <stdio.h>
#include <string.h>
#include <ctype.h>

static bool has_traversal(const char *path) {
    if (!path || path[0] == '\0') return true;
    for (size_t i = 0; path[i] != '\0'; i++) {
        unsigned char c = (unsigned char)path[i];
        if (c < 0x20u || c == 0x7Fu) return true;
    }
    const char *p = path;
    while (*p != '\0') {
        if (p[0] == '.' && p[1] == '.') {
            bool left_ok  = (p == path) || (p[-1] == '/') || (p[-1] == '\\');
            bool right_ok = (p[2] == '\0') || (p[2] == '/') || (p[2] == '\\');
            if (left_ok && right_ok) return true;
        }
        p++;
    }
    return false;
}

static bool is_safe_app_id(const char *app_id) {
    if (!app_id || app_id[0] == '\0') return false;
    if (strstr(app_id, "..") != NULL) return false;
    for (size_t i = 0; app_id[i] != '\0'; i++) {
        unsigned char c = (unsigned char)app_id[i];
        if (!(isalnum(c) || c == '.' || c == '_' || c == '-')) {
            return false;
        }
    }
    return true;
}

static const OmniTrustedKey *find_key(const OmniKeyRing *ring, const char *key_id) {
    if (!ring || !key_id || key_id[0] == '\0') return NULL;
    for (size_t i = 0; i < ring->count; i++) {
        if (ring->keys[i].active && strcmp(ring->keys[i].key_id, key_id) == 0) {
            return &ring->keys[i];
        }
    }
    return NULL;
}

static void build_canonical_manifest_msg(
    const OmniPackageSpec *spec,
    char *out_buf,
    size_t cap
) {
    snprintf(out_buf, cap, "%s|%s|%d|%u|%u|%s|%s|%d|%d|%d",
             spec->app_id,
             spec->entry_point,
             (int)spec->personality,
             spec->package_version,
             spec->min_allowed_version,
             spec->payload_digest_hex,
             spec->signer_key_id,
             spec->network_access ? 1 : 0,
             spec->wx_enforced ? 1 : 0,
             (int)spec->on_violation);
}

void omnistore_keyring_init(OmniKeyRing *ring) {
    if (!ring) return;
    memset(ring, 0, sizeof(*ring));
}

bool omnistore_keyring_add(OmniKeyRing *ring, const char *key_id, const uint8_t secret[32], bool revoked) {
    if (!ring || !key_id || key_id[0] == '\0' || !secret) return false;
    if (ring->count >= OMNISTORE_MAX_KEYRING) return false;
    OmniTrustedKey *k = &ring->keys[ring->count++];
    snprintf(k->key_id, sizeof(k->key_id), "%s", key_id);
    memcpy(k->hmac_secret, secret, 32u);
    k->active = true;
    k->revoked = revoked;
    return true;
}

bool omnistore_keyring_revoke(OmniKeyRing *ring, const char *key_id) {
    if (!ring || !key_id) return false;
    for (size_t i = 0; i < ring->count; i++) {
        if (ring->keys[i].active && strcmp(ring->keys[i].key_id, key_id) == 0) {
            ring->keys[i].revoked = true;
            return true;
        }
    }
    return false;
}

bool omnistore_sign_spec(const OmniKeyRing *ring, OmniPackageSpec *spec, const uint8_t *payload, size_t payload_size) {
    if (!ring || !spec) return false;
    const OmniTrustedKey *k = find_key(ring, spec->signer_key_id);
    if (!k) return false;

    omni_sha256_hex(payload, payload_size, spec->payload_digest_hex);
    char msg[512];
    build_canonical_manifest_msg(spec, msg, sizeof(msg));
    omni_hmac_sha256_hex(k->hmac_secret, 32u, (const uint8_t *)msg, strlen(msg), spec->manifest_hmac_hex);
    return true;
}

const char *omnistore_status_str(OmniStoreStatus st) {
    switch (st) {
        case OMNISTORE_ERR_NONE:             return "OK";
        case OMNISTORE_ERR_INVALID_MANIFEST: return "INVALID_MANIFEST";
        case OMNISTORE_ERR_UNTRUSTED_KEY:    return "UNTRUSTED_KEY";
        case OMNISTORE_ERR_BAD_SIGNATURE:    return "BAD_SIGNATURE";
        case OMNISTORE_ERR_KEY_REVOKED:      return "KEY_REVOKED";
        case OMNISTORE_ERR_ROLLBACK_BLOCKED: return "ROLLBACK_BLOCKED";
        case OMNISTORE_ERR_DIGEST_MISMATCH:  return "DIGEST_MISMATCH";
        case OMNISTORE_ERR_SANDBOX_POLICY:   return "SANDBOX_POLICY";
        default:                             return "UNKNOWN";
    }
}

OmniStoreStatus omnistore_verify_and_stage(
    const OmniKeyRing *ring,
    const OmniPackageSpec *spec,
    const uint8_t *payload_data,
    size_t payload_size,
    OmniDeployedApp *out_app
) {
    if (!ring || !spec || !out_app) {
        return OMNISTORE_ERR_INVALID_MANIFEST;
    }
    if (!is_safe_app_id(spec->app_id) ||
        spec->entry_point[0] == '\0' ||
        spec->signer_key_id[0] == '\0') {
        return OMNISTORE_ERR_INVALID_MANIFEST;
    }
    if (has_traversal(spec->entry_point) || spec->entry_point[0] == '/') {
        return OMNISTORE_ERR_SANDBOX_POLICY;
    }
    if (spec->allowed_volume_count == 0u || spec->allowed_volume_count > OMNISTORE_MAX_VOLUMES) {
        return OMNISTORE_ERR_SANDBOX_POLICY;
    }
    for (size_t i = 0; i < spec->allowed_volume_count; i++) {
        const char *vol = spec->allowed_volumes[i];
        if (vol[0] != '/' || has_traversal(vol)) {
            return OMNISTORE_ERR_SANDBOX_POLICY;
        }
    }

    const OmniTrustedKey *key = find_key(ring, spec->signer_key_id);
    if (!key) {
        return OMNISTORE_ERR_UNTRUSTED_KEY;
    }
    if (key->revoked) {
        return OMNISTORE_ERR_KEY_REVOKED;
    }

    /* Cryptographic HMAC-SHA256 verification of the manifest */
    char msg[512];
    char expected_hmac[OMNISTORE_HASH_HEX_LEN];
    build_canonical_manifest_msg(spec, msg, sizeof(msg));
    omni_hmac_sha256_hex(key->hmac_secret, 32u, (const uint8_t *)msg, strlen(msg), expected_hmac);
    bool sig_ok = omni_ct_hex_equal(expected_hmac, spec->manifest_hmac_hex, OMNI_SHA256_HEX_LEN);
    omni_secure_zero(expected_hmac, sizeof(expected_hmac));
    if (!sig_ok) {
        return OMNISTORE_ERR_BAD_SIGNATURE;
    }

    /* Anti-rollback check */
    if (spec->package_version < spec->min_allowed_version) {
        return OMNISTORE_ERR_ROLLBACK_BLOCKED;
    }

    /* Payload SHA-256 verification */
    char computed_hex[OMNISTORE_HASH_HEX_LEN];
    omni_sha256_hex(payload_data, payload_size, computed_hex);
    if (!omni_ct_hex_equal(computed_hex, spec->payload_digest_hex, OMNI_SHA256_HEX_LEN)) {
        return OMNISTORE_ERR_DIGEST_MISMATCH;
    }

    memset(out_app, 0, sizeof(*out_app));
    snprintf(out_app->app_id, sizeof(out_app->app_id), "%s", spec->app_id);
    snprintf(out_app->resolved_entry_path, sizeof(out_app->resolved_entry_path),
             "/OmniStore/Apps/%s/%s", spec->app_id, spec->entry_point);
    out_app->personality = spec->personality;
    out_app->allowed_volume_count = spec->allowed_volume_count;
    for (size_t i = 0; i < spec->allowed_volume_count; i++) {
        snprintf(out_app->allowed_volumes[i], OMNISTORE_MAX_PATH_LEN, "%s", spec->allowed_volumes[i]);
    }
    out_app->network_access = spec->network_access;
    out_app->raw_sockets_allowed = spec->raw_sockets_allowed;
    out_app->registry_isolation = spec->registry_isolation;
    out_app->allow_jit = spec->allow_jit;
    out_app->wx_enforced = spec->wx_enforced;
    out_app->wakelock_max_ms = spec->wakelock_max_ms;
    out_app->bluetooth_hid_allowed = spec->bluetooth_hid_allowed;
    out_app->on_violation = spec->on_violation;
    out_app->active = true;

    return OMNISTORE_ERR_NONE;
}
