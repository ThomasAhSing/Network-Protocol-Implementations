#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <arpa/inet.h>
#include <unistd.h>

#include "ip.h"
#include "config.h"
#include "util.h"
#include "log.h"

typedef struct {
    uint32_t network;   // Network address 
    uint32_t mask;      // Subnet mask 
    int netlength;      // Prefix length 
    int interface;      // Outgoing interface
} ForwardEntry;

// RouterState holds the forwarding table and interfaces
typedef struct {
    ForwardEntry *table;
    int table_size;
    int table_capacity;
    int interfaces[8]; 
    int num_interfaces;
} RouterState;

static RouterState* get_router_state() {
    static RouterState state = {NULL, 0, 0, {0}, 0};
    return &state;
}

/*
 * Add a forwarding entry to your forwarding table.  The network address is
 * given by the network and netlength arguments.  Datagrams destined for
 * this network are to be sent out on the indicated interface.
 */
void addForwardEntry(uint32_t network, int netlength, int interface) {
    RouterState *s = get_router_state();

    // Ensure there is enough space in the forwarding table
    if (s->table_size >= s->table_capacity) {
        s->table_capacity = (s->table_capacity == 0) ? 10 : s->table_capacity * 2;
        s->table = realloc(s->table, sizeof(ForwardEntry) * s->table_capacity);
        assert(s->table != NULL);
    }

    uint32_t network_host = ntohl(network); 
    // Calculate the subnet mask based on the netlength
    uint32_t mask_host;
    if (netlength == 0) {
        mask_host = 0;
    } else {
        mask_host = htonl(~((1U << (32 - netlength)) - 1)); 

    }
    
    // Store the forwarding entry in the table
    s->table[s->table_size].network = network_host & mask_host;
    s->table[s->table_size].mask = mask_host;
    s->table[s->table_size].netlength = netlength;
    s->table[s->table_size].interface = interface;
    s->table_size++;
}

/*
 * Add an interface to your router. 
 */
void addInterface(int interface) {
    RouterState *s = get_router_state();
    // Ensure we don't exceed the maximum number of interfaces
    if (s->num_interfaces < 8) {
        s->interfaces[s->num_interfaces++] = interface;
        logLog("init", "Added interface: %d", interface);
    }
}

void run() {
    RouterState *s = get_router_state();
    // Open UDP socket on the default port
    int port = getDefaultPort();
    int fd = udp_open(port);
    if (fd < 0) return;

    packet pkt;
    int in_interface;

    // Main loop to receive and process packets
    while (1) {
        int bytes_received = readpkt(fd, &pkt, &in_interface);
        if (bytes_received <= 0) break;

        ipheader *hdr = (ipheader *)pkt.data;

        // Verify the checksum of the received packet
        unsigned short received_cksum = hdr->checksum;
        hdr->checksum = 0;
        if (received_cksum != ipchecksum(hdr, sizeof(ipheader))) {
            logLog("error", "Checksum failure. Dropping.");
            continue;
        }

        if (hdr->ttl <= 1) {
            logLog("packet", "TTL reached 0. Dropping.");
            continue;
        }
        hdr->ttl -= 1;

        int best_interface = -1;
        int max_len = -1;
        uint32_t dst_host = ntohl(hdr->dstipaddr);

        // Perform longest prefix match to find the best forwarding entry
        for (int i = 0; i < s->table_size; i++) {
            uint32_t net_host = s->table[i].network;
            uint32_t mask_host = s->table[i].mask;

            if ((dst_host & mask_host) == net_host) {
                if (s->table[i].netlength > max_len) {
                    max_len = s->table[i].netlength;
                    best_interface = s->table[i].interface;
                }
            }
        }

        // If a valid forwarding entry is found and it's not the incoming interface, forward the packet
        if (best_interface != -1 && best_interface != in_interface) {
            hdr->checksum = 0;
            hdr->checksum = ipchecksum(hdr, sizeof(ipheader));
            sendpkt(fd, best_interface, &pkt);
        }
    }

    close(fd);
    // Free the forwarding table
    if (s->table) {
        free(s->table);
        s->table = NULL;
    }
}

int main(int argc, char **argv) {
    logConfig("router", "packet,error,failure,init");

    char *configFileName = "router.config";
    if (argc > 1) {
        configFileName = argv[1];
    }
    
    configLoad(configFileName, addForwardEntry, addInterface);
    run();
    
    return 0;
}