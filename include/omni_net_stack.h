#ifndef OMNI_NET_STACK_H
#define OMNI_NET_STACK_H

#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>
#include "omni_types.h"
#include "omni_firewall.h"
#include "udal_iommu.h"

#define OMNINET_MAX_SOCKETS 16u
#define OMNINET_MAX_MTU     1500u

typedef enum {
    OMNINET_PROTO_UDP = 17,
    OMNINET_PROTO_TCP = 6
} OmniNetProto;

typedef enum {
    OMNINET_TCP_CLOSED = 0,
    OMNINET_TCP_SYN_SENT,
    OMNINET_TCP_ESTABLISHED
} OmniTcpState;

typedef struct __attribute__((packed)) {
    uint8_t  ver_ihl;
    uint8_t  tos;
    uint16_t total_len_be;
    uint16_t id_be;
    uint16_t flags_frag_be;
    uint8_t  ttl;
    uint8_t  protocol;
    uint16_t header_checksum_be;
    uint32_t src_ip_be;
    uint32_t dst_ip_be;
} OmniIpv4Header;

typedef struct __attribute__((packed)) {
    uint16_t src_port_be;
    uint16_t dst_port_be;
    uint16_t length_be;
    uint16_t checksum_be;
} OmniUdpHeader;

typedef struct {
    int sock_fd;
    int owner_pid;
    OmniPersonality owner_persona;
    OmniNetProto proto;
    uint32_t local_ip;
    uint16_t local_port;
    uint32_t remote_ip;
    uint16_t remote_port;
    OmniTcpState tcp_state;
    bool active;
} OmniSocket;

typedef struct {
    OmniSocket sockets[OMNINET_MAX_SOCKETS];
    size_t socket_count;
    int nic_driver_id;
    uint64_t nic_dma_tx_base;
    uint64_t packets_tx;
    uint64_t packets_blocked;
} OmniNetStack;

uint16_t omninet_ipv4_checksum(const void *data, size_t len);

void omninet_init(OmniNetStack *net, UDALManager *udal, uint64_t nic_dma_base, uint64_t nic_dma_size);

int omninet_socket_create(
    OmniNetStack *net,
    OmniNetAppPolicy *fw,
    OmniNetProto proto,
    uint32_t local_ip,
    uint16_t local_port
);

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
);

#endif /* OMNI_NET_STACK_H */
