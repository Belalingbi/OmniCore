#include "omniguard.h"
#include <stdio.h>
#include <string.h>

static void compute_log_hash(const OmniGuardAuditLog *log, const char *canonical, char out_hex[OMNI_HASH_HEX_LEN]) {
    size_t len = canonical ? strlen(canonical) : 0u;
    if (log && log->hmac_enabled) {
        omni_hmac_sha256_hex(log->hmac_key, sizeof(log->hmac_key),
                             (const uint8_t *)canonical, len, out_hex);
    } else {
        omni_sha256_hex((const uint8_t *)canonical, len, out_hex);
    }
}

void omniguard_init(OmniGuardAuditLog *log, const uint8_t *hmac_key, size_t key_len) {
    if (!log) return;
    memset(log, 0, sizeof(*log));
    memset(log->last_hash, '0', OMNI_HASH_HEX_LEN - 1u);
    log->last_hash[OMNI_HASH_HEX_LEN - 1u] = '\0';
    if (hmac_key && key_len > 0u) {
        size_t cpy = (key_len < sizeof(log->hmac_key)) ? key_len : sizeof(log->hmac_key);
        memcpy(log->hmac_key, hmac_key, cpy);
        log->hmac_enabled = true;
    }
}

void omniguard_log_event(
    OmniGuardAuditLog *log,
    OmniAuditSeverity severity,
    int pid,
    OmniPersonality personality,
    const char *subsystem,
    const char *event_code,
    const char *action_taken,
    const char *message
) {
    if (!log || log->count >= OMNIGUARD_MAX_AUDIT_LOGS) {
        return;
    }

    OmniGuardAuditEntry *entry = &log->entries[log->count];
    memset(entry, 0, sizeof(*entry));
    entry->seq = (uint64_t)(log->count + 1u);
    entry->severity = severity;
    entry->pid = pid;
    entry->personality = personality;
    snprintf(entry->subsystem, sizeof(entry->subsystem), "%s", subsystem ? subsystem : "OMNIGUARD");
    snprintf(entry->event_code, sizeof(entry->event_code), "%s", event_code ? event_code : "UNKNOWN");
    snprintf(entry->action_taken, sizeof(entry->action_taken), "%s", action_taken ? action_taken : "NONE");
    snprintf(entry->message, sizeof(entry->message), "%s", message ? message : "");
    snprintf(entry->prev_hash, sizeof(entry->prev_hash), "%s", log->last_hash);

    char canonical[512];
    snprintf(canonical, sizeof(canonical), "%llu|%d|%d|%d|%s|%s|%s|%s|%s",
             (unsigned long long)entry->seq,
             (int)entry->severity,
             entry->pid,
             (int)entry->personality,
             entry->subsystem,
             entry->event_code,
             entry->action_taken,
             entry->message,
             entry->prev_hash);

    compute_log_hash(log, canonical, entry->entry_hash);
    snprintf(log->last_hash, sizeof(log->last_hash), "%s", entry->entry_hash);
    log->count++;
}

bool omniguard_verify_audit_chain(const OmniGuardAuditLog *log) {
    if (!log) return false;
    char expected_prev[OMNI_HASH_HEX_LEN];
    memset(expected_prev, '0', OMNI_HASH_HEX_LEN - 1u);
    expected_prev[OMNI_HASH_HEX_LEN - 1u] = '\0';

    for (size_t i = 0; i < log->count; i++) {
        const OmniGuardAuditEntry *e = &log->entries[i];
        if (!omni_ct_hex_equal(e->prev_hash, expected_prev, OMNI_SHA256_HEX_LEN)) {
            return false;
        }
        char canonical[512];
        char computed[OMNI_HASH_HEX_LEN];
        snprintf(canonical, sizeof(canonical), "%llu|%d|%d|%d|%s|%s|%s|%s|%s",
                 (unsigned long long)e->seq,
                 (int)e->severity,
                 e->pid,
                 (int)e->personality,
                 e->subsystem,
                 e->event_code,
                 e->action_taken,
                 e->message,
                 e->prev_hash);
        compute_log_hash(log, canonical, computed);
        if (!omni_ct_hex_equal(computed, e->entry_hash, OMNI_SHA256_HEX_LEN)) {
            return false;
        }
        snprintf(expected_prev, sizeof(expected_prev), "%s", e->entry_hash);
    }
    return true;
}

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
) {
    char actual_sha256[OMNI_HASH_HEX_LEN];
    omni_sha256_hex(payload_data, payload_len, actual_sha256);

    bool digest_ok = expected_sha256_hex &&
                     omni_ct_hex_equal(actual_sha256, expected_sha256_hex, OMNI_SHA256_HEX_LEN);

    bool hmac_ok = false;
    if (hmac_key && hmac_key_len > 0u && expected_hmac_hex) {
        char actual_hmac[OMNI_HASH_HEX_LEN];
        omni_hmac_sha256_hex(hmac_key, hmac_key_len, payload_data, payload_len, actual_hmac);
        hmac_ok = omni_ct_hex_equal(actual_hmac, expected_hmac_hex, OMNI_SHA256_HEX_LEN);
        omni_secure_zero(actual_hmac, sizeof(actual_hmac));
    }

    if (digest_ok && hmac_ok) {
        omniguard_log_event(log, OMNI_SEV_INFO, pid, personality, "OMNISTORE_BOOT",
                            "ARTIFACT_VERIFIED", "ALLOW", artifact_name);
        return true;
    }

    if (dev_mode_enabled) {
        omniguard_log_event(log, OMNI_SEV_WARN, pid, personality, "OMNISTORE_BOOT",
                            "UNSIGNED_ARTIFACT_DEV_MODE", "ALLOW_WITH_WARNING", artifact_name);
        return true;
    }

    omniguard_log_event(log, OMNI_SEV_CRITICAL, pid, personality, "OMNISTORE_BOOT",
                        "SIGNATURE_OR_DIGEST_INVALID", "REJECT", artifact_name);
    return false;
}
