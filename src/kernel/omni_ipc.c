#include "omni_ipc.h"
#include "omni_freestanding.h"

static bool is_aligned_4k(uint64_t addr) {
    return (addr & (OMNIMMU_PAGE_SIZE - 1ULL)) == 0ULL;
}

static OmniIpcChannel *find_channel(OmniIpcBroker *broker, uint32_t channel_id) {
    if (!broker) return NULL;
    for (size_t i = 0; i < broker->channel_count; i++) {
        if (broker->channels[i].active && broker->channels[i].channel_id == channel_id) {
            return &broker->channels[i];
        }
    }
    return NULL;
}

void omni_ipc_init(OmniIpcBroker *broker) {
    if (!broker) return;
    memset(broker, 0, sizeof(*broker));
    broker->allow_cross_personality_by_default = false;
}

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
) {
    if (!broker || !owner_as || !peer_as || size_bytes == 0u || capability_token == 0ULL) {
        if (broker) broker->rejected_transfers++;
        return -1;
    }
    if (!is_aligned_4k(owner_va) || !is_aligned_4k(peer_va)) {
        broker->rejected_transfers++;
        return -1;
    }
    if ((size_bytes % (size_t)OMNIMMU_PAGE_SIZE) != 0u) {
        broker->rejected_transfers++;
        return -1;
    }
    if (broker->channel_count >= OMNI_IPC_MAX_CHANNELS) {
        broker->rejected_transfers++;
        return -1;
    }
    if (find_channel(broker, channel_id) != NULL) {
        broker->rejected_transfers++;
        return -1;
    }

    /* Security Hardening 1: Never allow executable shared IPC memory (prevents code injection) */
    if ((peer_prot & OMNI_PROT_RX) != 0 || peer_prot == OMNI_PROT_NONE) {
        broker->rejected_transfers++;
        return -1;
    }

    /* Security Hardening 2: Block cross-personality pivot unless explicitly authorized */
    if (owner_persona != peer_persona &&
        !broker->allow_cross_personality_by_default &&
        !cross_persona_explicit_grant) {
        broker->cross_persona_blocks++;
        broker->rejected_transfers++;
        return -1;
    }

    uint64_t first_pa = 0ULL;
    if (!omnimmu_translate(owner_as, owner_va, &first_pa, NULL)) {
        broker->rejected_transfers++;
        return -1;
    }

    if (!omnimmu_map_shared_zero_copy(
            owner_as,
            owner_va,
            peer_as,
            peer_va,
            size_bytes,
            peer_prot,
            true,
            pt_pool,
            pt_pool_count)) {
        broker->rejected_transfers++;
        return -1;
    }

    size_t idx = broker->channel_count++;
    OmniIpcChannel *ch = &broker->channels[idx];
    memset(ch, 0, sizeof(*ch));
    ch->channel_id = channel_id;
    ch->owner_tid = owner_tid;
    ch->peer_tid = peer_tid;
    ch->owner_persona = owner_persona;
    ch->peer_persona = peer_persona;
    ch->shared_phys_base = first_pa & PTE_PHYS_ADDR_MASK;
    ch->region_size = size_bytes;
    ch->peer_prot = peer_prot;
    ch->cross_personality_authorized = (owner_persona == peer_persona) || cross_persona_explicit_grant;
    ch->capability_token = capability_token;
    ch->active = true;
    return (int)idx;
}

bool omni_ipc_send_zero_copy(
    OmniIpcBroker *broker,
    uint32_t channel_id,
    uint32_t sender_tid,
    uint64_t capability_token,
    uint64_t offset_in_region,
    uint64_t payload_len,
    uint64_t tag
) {
    OmniIpcChannel *ch = find_channel(broker, channel_id);
    if (!ch || sender_tid != ch->owner_tid || ch->capability_token != capability_token) {
        if (broker) broker->rejected_transfers++;
        return false;
    }
    if (ch->count >= OMNI_IPC_QUEUE_CAP) {
        broker->rejected_transfers++;
        return false;
    }
    if (offset_in_region > ch->region_size ||
        payload_len == 0ULL ||
        payload_len > (ch->region_size - offset_in_region)) {
        broker->rejected_transfers++;
        return false;
    }

    OmniIpcMessage *msg = &ch->queue[ch->tail];
    memset(msg, 0, sizeof(*msg));
    msg->channel_id = ch->channel_id;
    msg->sender_tid = ch->owner_tid;
    msg->receiver_tid = ch->peer_tid;
    msg->sender_persona = ch->owner_persona;
    msg->receiver_persona = ch->peer_persona;
    msg->src_va = offset_in_region;
    msg->dst_va = offset_in_region;
    msg->phys_base = ch->shared_phys_base;
    msg->size_bytes = ch->region_size;
    msg->dst_prot = ch->peer_prot;
    msg->tag = tag;
    msg->payload_len = payload_len;
    msg->delivered = false;

    ch->tail = (ch->tail + 1u) % OMNI_IPC_QUEUE_CAP;
    ch->count++;
    broker->total_sent++;
    return true;
}

bool omni_ipc_recv(
    OmniIpcBroker *broker,
    uint32_t channel_id,
    uint32_t receiver_tid,
    uint64_t capability_token,
    OmniIpcMessage *out_msg
) {
    OmniIpcChannel *ch = find_channel(broker, channel_id);
    if (!ch || receiver_tid != ch->peer_tid || ch->capability_token != capability_token || !out_msg) {
        if (broker) broker->rejected_transfers++;
        return false;
    }
    if (ch->count == 0u) {
        return false;
    }

    OmniIpcMessage *msg = &ch->queue[ch->head];
    msg->delivered = true;
    *out_msg = *msg;
    omni_secure_zero(msg, sizeof(*msg));

    ch->head = (ch->head + 1u) % OMNI_IPC_QUEUE_CAP;
    ch->count--;
    broker->total_received++;
    return true;
}
