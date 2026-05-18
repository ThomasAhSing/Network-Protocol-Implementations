#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "ip.h"
#include "config.h"
#include "tcp.h"
#include "udp.h"
#include "util.h"
#include "log.h"

#define MAX_INTERFACES 8

typedef struct {
    uint32_t network;
    int prefix_len;
    int interface;
} ForwardEntry;

typedef struct {
    uint8_t protocol;
    uint16_t external_port;
    uint32_t internal_ip_net;
    uint16_t internal_port;
} PortForwardRule;

typedef struct {
    uint32_t internal_ip_net;
    uint16_t internal_port;
    uint32_t remote_ip_net;
    uint16_t remote_port;
    uint8_t protocol;
    uint16_t nat_port;
} NatEntry;

typedef struct RouterState {
    uint32_t interface_mask;
    int external_iface;
    uint32_t external_ip_net;
    int external_mark_count;

    ForwardEntry *forward;
    size_t forward_n;
    size_t forward_cap;

    PortForwardRule *pf;
    size_t pf_n;
    size_t pf_cap;

    NatEntry *nat;
    size_t nat_n;
    size_t nat_cap;
} RouterState;

static RouterState *g_router = NULL;

static RouterState *router_state_alloc(void) {
    RouterState *s = calloc(1, sizeof(RouterState));
    if (s == NULL) {
        return NULL;
    }
    s->external_iface = -1;
    s->forward_cap = 16;
    s->forward = malloc(s->forward_cap * sizeof(ForwardEntry));
    s->pf_cap = 8;
    s->pf = malloc(s->pf_cap * sizeof(PortForwardRule));
    s->nat_cap = 32;
    s->nat = malloc(s->nat_cap * sizeof(NatEntry));
    if (s->forward == NULL || s->pf == NULL || s->nat == NULL) {
        free(s->forward);
        free(s->pf);
        free(s->nat);
        free(s);
        return NULL;
    }
    return s;
}

static void router_state_free(RouterState *s) {
    if (s == NULL) {
        return;
    }
    free(s->forward);
    free(s->pf);
    free(s->nat);
    free(s);
}

static void forward_ensure_cap(RouterState *s) {
    if (s->forward_n < s->forward_cap) {
        return;
    }
    size_t ncap = s->forward_cap * 2;
    ForwardEntry *nf = realloc(s->forward, ncap * sizeof(ForwardEntry));
    if (nf == NULL) {
        fprintf(stderr, "Out of memory (forwarding table)\n");
        exit(1);
    }
    s->forward = nf;
    s->forward_cap = ncap;
}

static void pf_ensure_cap(RouterState *s) {
    if (s->pf_n < s->pf_cap) {
        return;
    }
    size_t ncap = s->pf_cap * 2;
    PortForwardRule *np = realloc(s->pf, ncap * sizeof(PortForwardRule));
    if (np == NULL) {
        fprintf(stderr, "Out of memory (port forwarding rules)\n");
        exit(1);
    }
    s->pf = np;
    s->pf_cap = ncap;
}

static void nat_ensure_cap(RouterState *s) {
    if (s->nat_n < s->nat_cap) {
        return;
    }
    size_t ncap = s->nat_cap * 2;
    NatEntry *nn = realloc(s->nat, ncap * sizeof(NatEntry));
    if (nn == NULL) {
        fprintf(stderr, "Out of memory (NAT table)\n");
        exit(1);
    }
    s->nat = nn;
    s->nat_cap = ncap;
}

static int forward_lookup(const RouterState *s, uint32_t dst_net) {
    uint32_t dst = ntohl(dst_net);
    int best_iface = -1;
    int best_len = -1;
    for (size_t i = 0; i < s->forward_n; i++) {
        const ForwardEntry *e = &s->forward[i];
        uint32_t net = ntohl(e->network);
        uint32_t mask;
        if (e->prefix_len <= 0) {
            mask = 0;
        } else if (e->prefix_len >= 32) {
            mask = 0xFFFFFFFFU;
        } else {
            mask = 0xFFFFFFFFU << (32 - e->prefix_len);
        }
        if ((dst & mask) == (net & mask)) {
            if (e->prefix_len > best_len) {
                best_len = e->prefix_len;
                best_iface = e->interface;
            }
        }
    }
    return best_iface;
}

static int nat_port_in_use(const RouterState *s, uint8_t protocol, uint16_t port) {
    for (size_t i = 0; i < s->nat_n; i++) {
        if (s->nat[i].protocol == protocol && s->nat[i].nat_port == port) {
            return 1;
        }
    }
    for (size_t i = 0; i < s->pf_n; i++) {
        if (s->pf[i].protocol == protocol && s->pf[i].external_port == port) {
            return 1;
        }
    }
    return 0;
}

static uint16_t nat_allocate_port(RouterState *s, uint8_t protocol) {
    for (unsigned p = 1024; p <= 65535; p++) {
        if (!nat_port_in_use(s, protocol, (uint16_t)p)) {
            return (uint16_t)p;
        }
    }
    fprintf(stderr, "No free NAT port available for protocol %u\n", (unsigned)protocol);
    exit(1);
}

static NatEntry *nat_lookup_outbound(RouterState *s, uint32_t internal_ip_net,
                                     uint16_t internal_port, uint32_t remote_ip_net,
                                     uint16_t remote_port, uint8_t protocol) {
    for (size_t i = 0; i < s->nat_n; i++) {
        NatEntry *e = &s->nat[i];
        if (e->protocol == protocol && e->internal_ip_net == internal_ip_net
            && e->internal_port == internal_port && e->remote_ip_net == remote_ip_net
            && e->remote_port == remote_port) {
            return e;
        }
    }
    return NULL;
}

static NatEntry *nat_lookup_inbound(RouterState *s, uint8_t protocol,
                                    uint16_t nat_port, uint32_t remote_ip_net,
                                    uint16_t remote_port) {
    for (size_t i = 0; i < s->nat_n; i++) {
        NatEntry *e = &s->nat[i];
        if (e->protocol == protocol && e->nat_port == nat_port
            && e->remote_ip_net == remote_ip_net && e->remote_port == remote_port) {
            return e;
        }
    }
    return NULL;
}

static PortForwardRule *pf_match(RouterState *s, uint8_t protocol,
                                 uint16_t external_port) {
    for (size_t i = 0; i < s->pf_n; i++) {
        PortForwardRule *r = &s->pf[i];
        if (r->protocol == protocol && r->external_port == external_port) {
            return r;
        }
    }
    return NULL;
}

static void nat_append(RouterState *s, const NatEntry *e) {
    nat_ensure_cap(s);
    s->nat[s->nat_n++] = *e;
}

static void recompute_ip_checksum(ipheader *hdr) {
    hdr->checksum = 0;
    hdr->checksum = ipchecksum(hdr, sizeof(ipheader), NULL, 0);
}

static int verify_tcp_checksum(ipheader *ip, tcpheader *tcp, int tcp_total_len) {
    uint16_t old = tcp->sum;
    tcp->sum = 0;
    uint16_t calc = tcpchecksum(ip->srcipaddr, ip->dstipaddr, tcp, tcp_total_len);
    tcp->sum = old;
    return calc == old;
}

static void recompute_tcp_checksum(ipheader *ip, tcpheader *tcp, int tcp_total_len) {
    tcp->sum = 0;
    tcp->sum = tcpchecksum(ip->srcipaddr, ip->dstipaddr, tcp, tcp_total_len);
}

/*
 * Add an interface to your router.
 */
void addInterface(int interface) {
    assert(g_router != NULL);
    if (interface < 0 || interface >= MAX_INTERFACES) {
        fprintf(stderr, "Invalid interface index %d\n", interface);
        exit(1);
    }
    g_router->interface_mask |= (1u << (unsigned)interface);
}

/*
 * Mark the given interface (which must have been previously added) as the
 * external interface and assign it the given ip address.
 */
void markInterfaceExternal(int interface, uint32_t ip) {
    assert(g_router != NULL);
    g_router->external_mark_count++;
    if (g_router->external_mark_count > 1) {
        fprintf(stderr, "Error: more than one external interface configured\n");
        exit(1);
    }
    if ((g_router->interface_mask & (1u << (unsigned)interface)) == 0) {
        fprintf(stderr, "External interface %d was not added\n", interface);
        exit(1);
    }
    g_router->external_iface = interface;
    g_router->external_ip_net = ip;
}

/*
 * Add a forwarding entry to your forwarding table.  The network address is
 * given by the network and netlength arguments.  Datagrams destined for
 * this network are to be sent out on the indicated interface.
 */
void addForwardEntry(uint32_t network, int netlength, int interface) {
    assert(g_router != NULL);
    forward_ensure_cap(g_router);
    g_router->forward[g_router->forward_n].network = network;
    g_router->forward[g_router->forward_n].prefix_len = netlength;
    g_router->forward[g_router->forward_n].interface = interface;
    g_router->forward_n++;
}

/*
 * Add a port-forwarding rule to your NAT table.  Incoming datagrams using
 * the given protocol that are destined for the given natport on the
 * external interface are to be forwarded to the given internalip and
 * internal port given by the network and netlength arguments.
 */
void addPortForwardingRule(int protocol, int natport,
                           uint32_t internalip, int internalport) {
    assert(g_router != NULL);
    pf_ensure_cap(g_router);
    PortForwardRule *r = &g_router->pf[g_router->pf_n];
    r->protocol = (uint8_t)protocol;
    r->external_port = (uint16_t)natport;
    r->internal_ip_net = internalip;
    r->internal_port = (uint16_t)internalport;
    g_router->pf_n++;
}

static void handle_datagram(int fd, RouterState *s, packet *pkt, int in_iface) {
    if (pkt->len < (int)sizeof(ipheader)) {
        return;
    }

    ipheader *ip = pkt->hdr;

    if (ip->verslen != 0x45) {
        return;
    }

    unsigned total_len = ntohs(ip->length);
    if (total_len != (unsigned)pkt->len || total_len < sizeof(ipheader)) {
        return;
    }

    if (ipchecksum(ip, sizeof(ipheader), NULL, 0) != 0) {
        return;
    }

    int ip_payload_len = (int)total_len - (int)sizeof(ipheader);

    if (ip->protocol == PROT_TCP) {
        if (ip_payload_len < (int)sizeof(tcpheader)) {
            return;
        }
        tcpheader *tcp = (tcpheader *)(pkt->data + sizeof(ipheader));
        if (!verify_tcp_checksum(ip, tcp, ip_payload_len)) {
            return;
        }
    } else if (ip->protocol == PROT_UDP) {
        if (ip_payload_len < (int)sizeof(udpheader)) {
            return;
        }
        udpheader *udp = (udpheader *)(pkt->data + sizeof(ipheader));
        unsigned ulen = ntohs(udp->len);
        if (ulen != (unsigned)ip_payload_len) {
            return;
        }
    }

    if (ip->ttl <= 1) {
        return;
    }
    ip->ttl--;

    int out_iface = forward_lookup(s, ip->dstipaddr);
    if (out_iface < 0) {
        return;
    }

    int nat_on = s->external_iface >= 0;
    int crosses = nat_on
        && ((in_iface == s->external_iface) != (out_iface == s->external_iface));

    if (crosses) {
        if (ip->protocol != PROT_TCP && ip->protocol != PROT_UDP) {
            return;
        }
        if (in_iface == s->external_iface && ip->dstipaddr != s->external_ip_net) {
            return;
        }
    }

    if (crosses && ip->protocol == PROT_TCP) {
        tcpheader *tcp = (tcpheader *)(pkt->data + sizeof(ipheader));
        uint16_t sport = ntohs(tcp->sport);
        uint16_t dport = ntohs(tcp->dport);

        if (in_iface != s->external_iface) {
            /* Internal -> external */
            NatEntry *e = nat_lookup_outbound(s, ip->srcipaddr, sport, ip->dstipaddr,
                                              dport, PROT_TCP);
            if (e == NULL) {
                uint16_t np = nat_allocate_port(s, PROT_TCP);
                NatEntry ne = {
                    .internal_ip_net = ip->srcipaddr,
                    .internal_port = sport,
                    .remote_ip_net = ip->dstipaddr,
                    .remote_port = dport,
                    .protocol = PROT_TCP,
                    .nat_port = np,
                };
                nat_append(s, &ne);
                e = &s->nat[s->nat_n - 1];
            }
            ip->srcipaddr = s->external_ip_net;
            tcp->sport = htons(e->nat_port);
            recompute_ip_checksum(ip);
            recompute_tcp_checksum(ip, tcp, ip_payload_len);
        } else {
            /* External -> internal */
            NatEntry *e = nat_lookup_inbound(s, PROT_TCP, dport, ip->srcipaddr, sport);
            if (e != NULL) {
                ip->dstipaddr = e->internal_ip_net;
                tcp->dport = htons(e->internal_port);
            } else {
                PortForwardRule *r = pf_match(s, PROT_TCP, dport);
                if (r == NULL) {
                    return;
                }
                NatEntry ne = {
                    .internal_ip_net = r->internal_ip_net,
                    .internal_port = r->internal_port,
                    .remote_ip_net = ip->srcipaddr,
                    .remote_port = sport,
                    .protocol = PROT_TCP,
                    .nat_port = dport,
                };
                nat_append(s, &ne);
                ip->dstipaddr = r->internal_ip_net;
                tcp->dport = htons(r->internal_port);
            }
            recompute_ip_checksum(ip);
            recompute_tcp_checksum(ip, tcp, ip_payload_len);
        }
    } else if (crosses && ip->protocol == PROT_UDP) {
        udpheader *udp = (udpheader *)(pkt->data + sizeof(ipheader));
        uint16_t sport = ntohs(udp->sport);
        uint16_t dport = ntohs(udp->dport);

        if (in_iface != s->external_iface) {
            NatEntry *e = nat_lookup_outbound(s, ip->srcipaddr, sport, ip->dstipaddr,
                                              dport, PROT_UDP);
            if (e == NULL) {
                uint16_t np = nat_allocate_port(s, PROT_UDP);
                NatEntry ne = {
                    .internal_ip_net = ip->srcipaddr,
                    .internal_port = sport,
                    .remote_ip_net = ip->dstipaddr,
                    .remote_port = dport,
                    .protocol = PROT_UDP,
                    .nat_port = np,
                };
                nat_append(s, &ne);
                e = &s->nat[s->nat_n - 1];
            }
            ip->srcipaddr = s->external_ip_net;
            udp->sport = htons(e->nat_port);
            udp->sum = 0;
            recompute_ip_checksum(ip);
        } else {
            NatEntry *e = nat_lookup_inbound(s, PROT_UDP, dport, ip->srcipaddr, sport);
            if (e != NULL) {
                ip->dstipaddr = e->internal_ip_net;
                udp->dport = htons(e->internal_port);
            } else {
                PortForwardRule *r = pf_match(s, PROT_UDP, dport);
                if (r == NULL) {
                    return;
                }
                NatEntry ne = {
                    .internal_ip_net = r->internal_ip_net,
                    .internal_port = r->internal_port,
                    .remote_ip_net = ip->srcipaddr,
                    .remote_port = sport,
                    .protocol = PROT_UDP,
                    .nat_port = dport,
                };
                nat_append(s, &ne);
                ip->dstipaddr = r->internal_ip_net;
                udp->dport = htons(r->internal_port);
            }
            udp->sum = 0;
            recompute_ip_checksum(ip);
        }
    } else {
        /* No NAT rewrite; still need a valid IP checksum after TTL change. */
        recompute_ip_checksum(ip);
    }

    sendpkt(fd, out_iface, pkt);
}

void run() {
    assert(g_router != NULL);
    int port = getDefaultPort();
    int fd = udp_open(port);
    if (fd < 0) {
        logLog("failure", "udp_open failed");
        return;
    }

    packet pkt;
    int interface;

    for (;;) {
        int n = readpkt(fd, &pkt, &interface);
        if (n == UTIL_READ_PERMANENT_FAILURE) {
            break;
        }
        if (n <= 0) {
            continue;
        }
        handle_datagram(fd, g_router, &pkt, interface);
    }

    if (close(fd) < 0) {
        logPerror("close");
    }
}

int main(int argc, char **argv) {
    logConfig("router", "packet,error,failure");

    g_router = router_state_alloc();
    if (g_router == NULL) {
        fprintf(stderr, "Failed to allocate router state\n");
        return 1;
    }

    char *configFileName = "router.config";
    if (argc > 1) {
        configFileName = argv[1];
    }
    configLoad(configFileName, addInterface, markInterfaceExternal,
               addForwardEntry, addPortForwardingRule);
    run();
    router_state_free(g_router);
    g_router = NULL;
    return 0;
}
