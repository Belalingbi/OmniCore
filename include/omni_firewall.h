#ifndef OMNI_FIREWALL_H
#define OMNI_FIREWALL_H

#include <stdint.h>
#include <stdbool.h>
#include <stddef.h>
#include "omni_types.h"

#define OMNIFW_MAX_ALLOWED_PORTS 8u
#define OMNIFW_MAX_BLOCKED_HOSTS 8u

typedef struct {
    int pid;
    OmniPersonality personality;
    bool network_access;
    bool raw_sockets_allowed;
    uint16_t allowed_ports[OMNIFW_MAX_ALLOWED_PORTS];
    size_t allowed_port_count;
    uint64_t max_bytes_per_window;
    uint64_t bytes_sent_in_window;
    uint64_t allowed_connections;
    uint64_t blocked_connections;
} OmniNetAppPolicy;

void omnifw_policy_init(
    OmniNetAppPolicy *pol,
    int pid,
    OmniPersonality personality,
    bool network_access,
    bool raw_sockets_allowed,
    uint64_t max_bytes_per_window
);
bool omnifw_allow_port(OmniNetAppPolicy *pol, uint16_t port);
bool omnifw_evaluate_egress(
    OmniNetAppPolicy *pol,
    const char *dest_host,
    uint16_t dest_port,
    bool is_raw_socket,
    uint64_t payload_bytes
);

#endif /* OMNI_FIREWALL_H */
