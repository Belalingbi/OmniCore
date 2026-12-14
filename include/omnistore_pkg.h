#ifndef OMNISTORE_PKG_H
#define OMNISTORE_PKG_H

#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>
#include "omni_types.h"
#include "omni_sha256.h"

#define OMNISTORE_MAX_VOLUMES   8
#define OMNISTORE_MAX_PATH_LEN  OMNI_MAX_PATH_LEN
#define OMNISTORE_HASH_HEX_LEN  OMNI_HASH_HEX_LEN
#define OMNISTORE_MAX_KEYRING   8

typedef enum {
    OMNISTORE_VIOLATION_DENY_ERR = 0,
    OMNISTORE_VIOLATION_KILL_ISOLATE
} OmniStoreViolationAction;

typedef enum {
    OMNISTORE_ERR_NONE = 0,
    OMNISTORE_ERR_INVALID_MANIFEST,
    OMNISTORE_ERR_UNTRUSTED_KEY,
    OMNISTORE_ERR_BAD_SIGNATURE,
    OMNISTORE_ERR_KEY_REVOKED,
    OMNISTORE_ERR_ROLLBACK_BLOCKED,
    OMNISTORE_ERR_DIGEST_MISMATCH,
    OMNISTORE_ERR_SANDBOX_POLICY
} OmniStoreStatus;

typedef struct {
    char key_id[32];
    uint8_t hmac_secret[32];
    bool active;
    bool revoked;
} OmniTrustedKey;

typedef struct {
    OmniTrustedKey keys[OMNISTORE_MAX_KEYRING];
    size_t count;
} OmniKeyRing;

typedef struct {
    char app_id[64];
    char entry_point[128];
    OmniPersonality personality;
    uint32_t package_version;
    uint32_t min_allowed_version;

    char allowed_volumes[OMNISTORE_MAX_VOLUMES][OMNISTORE_MAX_PATH_LEN];
    size_t allowed_volume_count;
    bool network_access;
    bool raw_sockets_allowed;
    bool registry_isolation;
    bool allow_jit;
    bool wx_enforced;
    uint32_t wakelock_max_ms;
    bool bluetooth_hid_allowed;
    OmniStoreViolationAction on_violation;

    char payload_digest_hex[OMNISTORE_HASH_HEX_LEN];
    char signer_key_id[32];
    char manifest_hmac_hex[OMNISTORE_HASH_HEX_LEN];
} OmniPackageSpec;

typedef struct {
    char app_id[64];
    char resolved_entry_path[OMNISTORE_MAX_PATH_LEN];
    OmniPersonality personality;
    char allowed_volumes[OMNISTORE_MAX_VOLUMES][OMNISTORE_MAX_PATH_LEN];
    size_t allowed_volume_count;
    bool network_access;
    bool raw_sockets_allowed;
    bool registry_isolation;
    bool allow_jit;
    bool wx_enforced;
    uint32_t wakelock_max_ms;
    bool bluetooth_hid_allowed;
    OmniStoreViolationAction on_violation;
    bool active;
} OmniDeployedApp;

void omnistore_keyring_init(OmniKeyRing *ring);
bool omnistore_keyring_add(OmniKeyRing *ring, const char *key_id, const uint8_t secret[32], bool revoked);
bool omnistore_keyring_revoke(OmniKeyRing *ring, const char *key_id);

bool omnistore_sign_spec(const OmniKeyRing *ring, OmniPackageSpec *spec, const uint8_t *payload, size_t payload_size);

const char *omnistore_status_str(OmniStoreStatus st);

OmniStoreStatus omnistore_verify_and_stage(
    const OmniKeyRing *ring,
    const OmniPackageSpec *spec,
    const uint8_t *payload_data,
    size_t payload_size,
    OmniDeployedApp *out_app
);

#endif /* OMNISTORE_PKG_H */
