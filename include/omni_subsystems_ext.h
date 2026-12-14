#ifndef OMNI_SUBSYSTEMS_EXT_H
#define OMNI_SUBSYSTEMS_EXT_H

#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>
#include "omni_types.h"

#define OMNI_AUDIO_RING_SLOTS 16u
#define OMNI_MAX_BT_DEVICES   16u

typedef enum {
    AUDIO_API_WASAPI = 1,
    AUDIO_API_COREAUDIO,
    AUDIO_API_ALSA,
    AUDIO_API_OBOE
} OmniAudioClientApi;

typedef enum {
    BT_PROFILE_HID  = 1u << 0,
    BT_PROFILE_A2DP = 1u << 1,
    BT_PROFILE_GATT = 1u << 2
} OmniBluetoothProfileMask;

typedef struct {
    int pid;
    OmniPersonality personality;
    bool jit_needed;
    uint32_t jit_cached_blocks;
    bool wx_safe;
    uint64_t ipc_messages_routed;
    uint64_t rejected_jit_blocks;
} OmniPersonaRuntimeState;

typedef struct {
    uint64_t sample_seq;
    uint32_t byte_len;
    bool ready;
} OmniAudioRingSlot;

typedef struct {
    OmniAudioRingSlot slots[OMNI_AUDIO_RING_SLOTS];
    size_t write_idx;
    size_t read_idx;
    uint64_t rt_mix_cycles;
    uint64_t underruns;
} OmniAudioPipeline;

typedef struct {
    uint32_t wakelock_max_ms;
    uint64_t rejected_wakelocks;
    uint64_t granted_wakelocks;
} OmniPowerController;

typedef struct {
    char mac_addr[18];
    uint8_t link_key_hash[32];
    uint32_t supported_profiles;
    bool paired_globally;
} OmniBlueDevice;

typedef struct {
    OmniBlueDevice devices[OMNI_MAX_BT_DEVICES];
    size_t count;
} OmniBlueManager;

bool omni_runtime_route_ipc(OmniPersonaRuntimeState *rt, const char *channel_kind, size_t msg_bytes);
bool omni_jit_compile_block(OmniPersonaRuntimeState *rt, uint64_t guest_pc, size_t block_bytes);

void omni_audio_init(OmniAudioPipeline *aud);
bool omni_audio_push_zero_copy(OmniAudioPipeline *aud, OmniAudioClientApi api, uint32_t bytes);
uint32_t omni_audio_rt_mix_tick(OmniAudioPipeline *aud);

void omni_power_init(OmniPowerController *pwr, uint32_t wakelock_max_ms);
bool omni_power_request_wakelock(OmniPowerController *pwr, int pid, uint32_t requested_ms);

void omni_blue_init(OmniBlueManager *bt);
bool omni_blue_pair_global(OmniBlueManager *bt, const char *mac, uint32_t profiles, const uint8_t key[16]);
bool omni_blue_route_profile(
    const OmniBlueManager *bt,
    const char *mac,
    OmniPersonality persona,
    uint32_t profile_flag,
    bool app_bt_hid_allowed
);

#endif /* OMNI_SUBSYSTEMS_EXT_H */
