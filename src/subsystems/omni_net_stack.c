#include "omni_net_stack.h"
#include <string.h>

static uint16_t htons_u16(uint16_t v) {
    return (uint16_t)((v >> 8) | (v << 8));
}

static uint32_t htonl_u32(uint32_t v) {
    return ((v & 0x000000FFu) << 24) |
           ((v & 0x0000FF00u) << 8)  |
           ((v & 0x00FF0000u) >> 8)  |
           ((v & 0xFF000000u) >> 24);
}

static int mock_nic_init(void) { return 0; }
static int mock_nic_tx(const void *data, size_t size) {
    return (data && size > 0u && size <= OMNINET_MAX_MTU) ? 0 : -1;
}

uint16_t omninet_ipv4_checksum(const void *data, size_t len) {
    const uint8_t *b = (const uint8_t *)data;
    uint32_t sum = 0u;
    for (size_t i = 0; i + 1u < len; i += 2u) {
        sum += ((uint32_t)b[i] << 8) | (uint32_t)b[i + 1u];
    }
    if ((len & 1u) != 0u) {
        sum += ((uint32_t)b[len - 1u] << 8);
    }
    while ((sum >> 16) != 0u) {
        sum = (sum & 0xFFFFu) + (sum >> 16);
    }
    return (uint16_t)(~sum & 0xFFFFu);
}

void omninet_init(OmniNetStack *net, UDALManager *udal, uint64_t nic_dma_base, uint64_t nic_dma_size) {
    if (!net) return;
    memset(net, 0, sizeof(*net));
    net->nic_dma_tx_base = nic_dma_base;
    if (udal) {
        net->nic_driver_id = udal_register_isolated_driver(
            udal, "OmniNet-VirtIO-PCIe", UDAL_CLASS_NETWORK,
            (UDALPcieBdf){0, 3u, 0u}, nic_dma_base, nic_dma_size,
            mock_nic_init, mock_nic_tx);
    } else {
        net->nic_driver_id = -1;
    }
}

int omninet_socket_create(
    OmniNetStack *net,
    OmniNetAppPolicy *fw,
    OmniNetProto proto,
    uint32_t local_ip,
    uint16_t local_port
) {
    if (!net || !fw || net->socket_count >= OMNINET_MAX_SOCKETS) return -1;
    if (!fw->network_access) {
        fw->blocked_connections++;
        net->packets_blocked++;
        return -1;
    }

    int fd = 300 + (int)net->socket_count;
    OmniSocket *s = &net->sockets[net->socket_count++];
    memset(s, 0, sizeof(*s));
    s->sock_fd = fd;
    s->owner_pid = fw->pid;
    s->owner_persona = fw->personality;
    s->proto = proto;
    s->local_ip = local_ip;
    s->local_port = local_port;
    s->tcp_state = OMNINET_TCP_CLOSED;
    s->active = true;
    return fd;
}

bool omninet_connect_and_send(
    OmniNetStack *net,
    UDALManager *udal,
    OmniNetAppPolicy *fw,
    int sock_fd,
    const char *dst_host,
    uint32_t dst_ip,
    uint16_t dst_port,
    const uint8_t *payload,
    size_t payload_len,
    uint8_t out_frame[OMNINET_MAX_MTU],
    size_t *out_frame_len
) {
    if (!net || !fw || !payload || payload_len == 0u || !out_frame || !out_frame_len) return false;

    OmniSocket *sock = NULL;
    for (size_t i = 0; i < net->socket_count; i++) {
        if (net->sockets[i].active && net->sockets[i].sock_fd == sock_fd) {
            sock = &net->sockets[i];
            break;
        }
    }
    if (!sock || sock->owner_pid != fw->pid) {
        net->packets_blocked++;
        return false;
    }

    if (!omnifw_evaluate_egress(fw, dst_host, dst_port, false, (uint64_t)payload_len)) {
        net->packets_blocked++;
        return false;
    }

    size_t hdrs = sizeof(OmniIpv4Header) + sizeof(OmniUdpHeader);
    if (payload_len > (OMNINET_MAX_MTU - hdrs)) {
        net->packets_blocked++;
        return false;
    }

    OmniIpv4Header ip;
    memset(&ip, 0, sizeof(ip));
    ip.ver_ihl = 0x45u;
    ip.ttl = 64u;
    ip.protocol = (uint8_t)sock->proto;
    ip.total_len_be = htons_u16((uint16_t)(hdrs + payload_len));
    ip.src_ip_be = htonl_u32(sock->local_ip);
    ip.dst_ip_be = htonl_u32(dst_ip);
    uint16_t csum = omninet_ipv4_checksum(&ip, sizeof(ip));
    ip.header_checksum_be = htons_u16(csum);

    OmniUdpHeader l4;
    memset(&l4, 0, sizeof(l4));
    l4.src_port_be = htons_u16(sock->local_port);
    l4.dst_port_be = htons_u16(dst_port);
    l4.length_be = htons_u16((uint16_t)(sizeof(l4) + payload_len));

    size_t total_len = hdrs + payload_len;
    memcpy(out_frame, &ip, sizeof(ip));
    memcpy(out_frame + sizeof(ip), &l4, sizeof(l4));
    memcpy(out_frame + hdrs, payload, payload_len);
    *out_frame_len = total_len;

    if (udal && net->nic_driver_id >= 0) {
        if (!udal_validate_and_io(udal, net->nic_driver_id, net->nic_dma_tx_base, out_frame, total_len)) {
            net->packets_blocked++;
            return false;
        }
    }

    sock->remote_ip = dst_ip;
    sock->remote_port = dst_port;
    if (sock->proto == OMNINET_PROTO_TCP) {
        sock->tcp_state = OMNINET_TCP_ESTABLISHED;
    }
    net->packets_tx++;
    return true;
}
