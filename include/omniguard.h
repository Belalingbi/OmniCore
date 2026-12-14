#ifndef OMNIGUARD_H
#define OMNIGUARD_H

#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>
#include "omni_types.h"
#include "omni_sha256.h"

#define OMNIGUARD_MAX_AUDIT_LOGS 128u

typedef enum {
    OMNI_SEV_INFO = 0,
    OMNI_SEV_WARN,
    OMNI_SEV_HIGH,
    OMNI_SEV_CRITICAL
} OmniAuditSeverity;

typedef struct {
    uint64_t seq;
    OmniAuditSeverity severity;
    int pid;
    OmniPersonality personality;
    char subsystem[32];
    char event_code[48];
    char action_taken[32];
    char message[160];
    char prev_hash[OMNI_HASH_HEX_LEN];
    char entry_hash[OMNI_HASH_HEX_LEN];
} OmniGuardAuditEntry;

typedef struct {
    OmniGuardAuditEntry entries[OMNI_MAX_PATH_LEN]; /* bounded ring */
    size_t count;
    char last_hash[OMNI_HASH_HEX_LEN];
    bool hmac_enabled;
    uint8_t hmac_key[32];
} OmniGuardAuditLog;

void omniguard_init(OmniGuardAuditLog *log, const uint8_t *hmac_key, size_t key_len);

void omniguard_log_event(
    OmniGuardAuditLog *log,
    OmniAuditSeverity severity,
    int pid,
    OmniPersonality personality,
    const char *subsystem,
    const char *event_code,
    const char *action_taken,
    const char *message
);

bool omniguard_verify_audit_chain(const OmniGuardAuditLog *log);

bool omniguard_verify_signed_artifact(
    OmniGuardAuditLog *log,
    const char *artifact_name,
    const uint8_t *payload_data,
    size_t payload_len,
    const char *expected_sha256_hex,
    const uint8_t *hmac_key,
    size_t hmac_key_len,
    const char *expected_hmac_hex,
    bool dev_mode_enabled,
    int pid,
    OmniPersonality personality
);

#endif /* OMNIGUARD_H */
