#include "omni_subsystems_ext.h"
#include "omni_sha256.h"
#include <stdio.h>
#include <string.h>

bool omni_runtime_route_ipc(OmniPersonaRuntimeState *rt, const char *channel_kind, size_t msg_bytes) {
    if (!rt || !channel_kind || msg_bytes == 0u || msg_bytes > 65536u) return false;
    if (rt->jit_needed && !rt->wx_safe) return false;
    rt->ipc_messages_routed++;
    return true;
}

bool omni_jit_compile_block(OmniPersonaRuntimeState *rt, uint64_t guest_pc, size_t block_bytes) {
    if (!rt || block_bytes == 0u || block_bytes > 4096u) return false;
    if (!rt->wx_safe) {
        rt->rejected_jit_blocks++;
        return false;
    }
    (void)guest_pc;
    rt->jit_cached_blocks++;
    return true;
}

void omni_audio_init(OmniAudioPipeline *aud) {
    if (!aud) return;
    memset(aud, 0, sizeof(*aud));
}

bool omni_audio_push_zero_copy(OmniAudioPipeline *aud, OmniAudioClientApi api, uint32_t bytes) {
    (void)api;
    if (!aud || bytes == 0u || bytes > 16384u) return false;
    OmniAudioRingSlot *slot = &aud->slots[aud->write_idx % OMNI_AUDIO_RING_SLOTS];
    if (slot->ready) {
        aud->underruns++;
        return false;
    }
    slot->sample_seq = aud->rt_mix_cycles + aud->write_idx + 1u;
    slot->byte_len = bytes;
    slot->ready = true;
    aud->write_idx = (aud->write_idx + 1u) % OMNI_AUDIO_RING_SLOTS;
    return true;
}

uint32_t omni_audio_rt_mix_tick(OmniAudioPipeline *aud) {
    if (!aud) return 0u;
    uint32_t mixed_slots = 0u;
    while (aud->slots[aud->read_idx % OMNI_AUDIO_RING_SLOTS].ready) {
        aud->slots[aud->read_idx % OMNI_AUDIO_RING_SLOTS].ready = false;
        aud->read_idx = (aud->read_idx + 1u) % OMNI_AUDIO_RING_SLOTS;
        mixed_slots++;
    }
    aud->rt_mix_cycles++;
    return mixed_slots;
}

void omni_power_init(OmniPowerController *pwr, uint32_t wakelock_max_ms) {
    if (!pwr) return;
    memset(pwr, 0, sizeof(*pwr));
    pwr->wakelock_max_ms = wakelock_max_ms;
}

bool omni_power_request_wakelock(OmniPowerController *pwr, int pid, uint32_t requested_ms) {
    (void)pid;
    if (!pwr) return false;
    if (requested_ms == 0u || requested_ms > pwr->wakelock_max_ms) {
        pwr->rejected_wakelocks++;
        return false;
    }
    pwr->granted_wakelocks++;
    return true;
}

void omni_blue_init(OmniBlueManager *bt) {
    if (!bt) return;
    memset(bt, 0, sizeof(*bt));
}

bool omni_blue_pair_global(OmniBlueManager *bt, const char *mac, uint32_t profiles, const uint8_t key[16]) {
    if (!bt || !mac || !key || bt->count >= OMNI_MAX_BT_DEVICES || profiles == 0u) return false;
    OmniBlueDevice *d = &bt->devices[bt->count++];
    memset(d, 0, sizeof(*d));
    snprintf(d->mac_addr, sizeof(d->mac_addr), "%s", mac);
    /* Store SHA-256 vault commitment of link key instead of raw plaintext key */
    omni_sha256_bytes(key, 16u, d->link_key_hash);
    d->supported_profiles = profiles;
    d->paired_globally = true;
    return true;
}

bool omni_blue_route_profile(
    const OmniBlueManager *bt,
    const char *mac,
    OmniPersonality persona,
    uint32_t profile_flag,
    bool app_bt_hid_allowed
) {
    (void)persona;
    if (!bt || !mac) return false;
    if ((profile_flag & BT_PROFILE_HID) != 0u && !app_bt_hid_allowed) return false;
    for (size_t i = 0; i < bt->count; i++) {
        if (strcmp(bt->devices[i].mac_addr, mac) == 0 && bt->devices[i].paired_globally) {
            return (bt->devices[i].supported_profiles & profile_flag) == profile_flag;
        }
    }
    return false;
}
