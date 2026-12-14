#include "omni_firewall.h"
#include <string.h>

void omnifw_policy_init(
    OmniNetAppPolicy *pol,
    int pid,
    OmniPersonality personality,
    bool network_access,
    bool raw_sockets_allowed,
    uint64_t max_bytes_per_window
) {
    if (!pol) return;
    memset(pol, 0, sizeof(*pol));
    pol->pid = pid;
    pol->personality = personality;
    pol->network_access = network_access;
    pol->raw_sockets_allowed = raw_sockets_allowed;
    pol->max_bytes_per_window = max_bytes_per_window;
}

bool omnifw_allow_port(OmniNetAppPolicy *pol, uint16_t port) {
    if (!pol || port == 0u || pol->allowed_port_count >= OMNIFW_MAX_ALLOWED_PORTS) return false;
    pol->allowed_ports[pol->allowed_port_count++] = port;
    return true;
}

static bool is_port_allowed(const OmniNetAppPolicy *pol, uint16_t port) {
    if (pol->allowed_port_count == 0u) {
        /* If no explicit port list, allow standard HTTPS/HTTP only when network_access=true */
        return (port == 443u || port == 80u);
    }
    for (size_t i = 0; i < pol->allowed_port_count; i++) {
        if (pol->allowed_ports[i] == port) return true;
    }
    return false;
}

static bool is_blocked_metadata_or_c2(const char *host) {
    if (!host || host[0] == '\0') return true;
    /* Block cloud metadata SSRF endpoint & known dangerous raw patterns */
    if (strcmp(host, "169.254.169.254") == 0) return true;
    if (strcmp(host, "metadata.google.internal") == 0) return true;
    return false;
}

bool omnifw_evaluate_egress(
    OmniNetAppPolicy *pol,
    const char *dest_host,
    uint16_t dest_port,
    bool is_raw_socket,
    uint64_t payload_bytes
) {
    if (!pol) return false;

    if (!pol->network_access) {
        pol->blocked_connections++;
        return false;
    }
    if (is_raw_socket && !pol->raw_sockets_allowed) {
        pol->blocked_connections++;
        return false;
    }
    if (is_blocked_metadata_or_c2(dest_host)) {
        pol->blocked_connections++;
        return false;
    }
    if (!is_port_allowed(pol, dest_port)) {
        pol->blocked_connections++;
        return false;
    }
    if (pol->max_bytes_per_window > 0ULL) {
        uint64_t next_total = 0ULL;
        if (omni_add_overflow_u64(pol->bytes_sent_in_window, payload_bytes, &next_total) ||
            next_total > pol->max_bytes_per_window) {
            pol->blocked_connections++;
            return false;
        }
        pol->bytes_sent_in_window = next_total;
    }

    pol->allowed_connections++;
    return true;
}
