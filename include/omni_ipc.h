#ifndef OMNI_IPC_H
#define OMNI_IPC_H

#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>
#include "omnimmu_paging.h"
#include "seccomp_omni.h"

#define OMNI_IPC_MAX_CHANNELS 16u
#define OMNI_IPC_QUEUE_CAP    32u

typedef struct {
    uint32_t channel_id;
    uint32_t sender_tid;
    uint32_t receiver_tid;
    OmniPersonality sender_persona;
    OmniPersonality receiver_persona;
    uint64_t src_va;
    uint64_t dst_va;
    uint64_t phys_base;
    size_t size_bytes;
    OmniMemProt dst_prot;
    uint64_t tag;
    uint64_t payload_len;
    bool delivered;
} OmniIpcMessage;

typedef struct {
    uint32_t channel_id;
    uint32_t owner_tid;
    uint32_t peer_tid;
    OmniPersonality owner_persona;
    OmniPersonality peer_persona;
    uint64_t shared_phys_base;
    size_t region_size;
    OmniMemProt peer_prot;
    bool cross_personality_authorized;
    uint64_t capability_token;
    OmniIpcMessage queue[OMNI_IPC_QUEUE_CAP];
    size_t head;
    size_t tail;
    size_t count;
    bool active;
} OmniIpcChannel;

typedef struct {
    OmniIpcChannel channels[OMNI_IPC_MAX_CHANNELS];
    size_t channel_count;
    bool allow_cross_personality_by_default; /* Default false (Zero-Trust inter-OS isolation) */
    uint64_t total_sent;
    uint64_t total_received;
    uint64_t rejected_transfers;
    uint64_t cross_persona_blocks;
} OmniIpcBroker;

void omni_ipc_init(OmniIpcBroker *broker);

int omni_ipc_create_channel(
    OmniIpcBroker *broker,
    uint32_t channel_id,
    uint32_t owner_tid,
    uint32_t peer_tid,
    OmniPersonality owner_persona,
    OmniPersonality peer_persona,
    bool cross_persona_explicit_grant,
    uint64_t capability_token,
    OmniAddressSpace *owner_as,
    uint64_t owner_va,
    OmniAddressSpace *peer_as,
    uint64_t peer_va,
    size_t size_bytes,
    OmniMemProt peer_prot,
    OmniPageTable *pt_pool,
    size_t pt_pool_count
);

bool omni_ipc_send_zero_copy(
    OmniIpcBroker *broker,
    uint32_t channel_id,
    uint32_t sender_tid,
    uint64_t capability_token,
    uint64_t offset_in_region,
    uint64_t payload_len,
    uint64_t tag
);

bool omni_ipc_recv(
    OmniIpcBroker *broker,
    uint32_t channel_id,
    uint32_t receiver_tid,
    uint64_t capability_token,
    OmniIpcMessage *out_msg
);

#endif /* OMNI_IPC_H */
