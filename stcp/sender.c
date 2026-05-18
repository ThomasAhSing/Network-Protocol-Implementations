/************************************************************************
 * Adapted from a course at Boston University for use in CPSC 317 at UBC
 *
 *
 * The interfaces for the STCP sender (you get to implement them), and a
 * simple application-level routine to drive the sender.
 *
 * This routine reads the data to be transferred over the connection
 * from a file specified and invokes the STCP send functionality to
 * deliver the packets as an ordered sequence of datagrams.
 *
 * Version 2.0
 *
 *
 *************************************************************************/


#include <assert.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
#include <sys/types.h>
#include <sys/uio.h>
#include <sys/file.h>
#include <sys/time.h>
#include <time.h>
#include <string.h>
#include <netinet/in.h>

#include "stcp.h"
#include "packet_list.h"

#define STCP_SUCCESS 1
#define STCP_ERROR -1

#define SYN_FLAG 0x02
#define ACK_FLAG 0x10
#define FIN_FLAG 0x01

typedef struct {
    int fd;
    unsigned int nextSeq;
    unsigned int lastAckReceived;
    unsigned short windowSize;
    int dupAckCount;
    pktlist *unackedPackets;

} stcp_send_ctrl_blk;
/* ADD ANY EXTRA FUNCTIONS HERE */

/*
 * Send STCP. This routine is to send all the data (len bytes).  If more
 * than MSS bytes are to be sent, the routine breaks the data into multiple
 * packets. It will keep sending data until the send window is full or all
 * the data has been sent. At which point it reads data from the network to,
 * hopefully, get the ACKs that open the window. You will need to be careful
 * about timing your packets and dealing with the last piece of data.
 *
 * Your sender program will spend almost all of its time in either this
 * function or in tcp_close().  All input processing (you can use the
 * function readWithTimeout() defined in stcp.c to receive segments) is done
 * as a side effect of the work of this function (and stcp_close()).
 *
 * The function returns STCP_SUCCESS on success, or STCP_ERROR on error.
 */
int stcp_send(stcp_send_ctrl_blk *stcp_CB, unsigned char* data, int length) {

    int sent = 0;
    unsigned char recv_buf[STCP_MTU];
    struct timeval last_action_time;
    gettimeofday(&last_action_time, NULL);

    while (sent < length || stcp_CB->unackedPackets != NULL) {
        // fill the window with as many segments as possible, but don't wait for ACKs until we've sent everything or filled the window
        unsigned int in_flight = minus32(stcp_CB->nextSeq, stcp_CB->lastAckReceived);
        
        while (sent < length && in_flight < stcp_CB->windowSize) {
            int to_send = length - sent;
            if (to_send > (int)(stcp_CB->windowSize - in_flight)) 
                to_send = stcp_CB->windowSize - in_flight;
            if (to_send > STCP_MSS) 
                to_send = STCP_MSS;

            if (to_send <= 0) break;
            // create packet and add to unacked list
            packet pkt;
            createSegment(&pkt, ACK_FLAG, 0, htonl(stcp_CB->nextSeq), 0, data + sent, to_send);
            pkt.hdr->checksum = ipchecksum(pkt.data, pkt.len);
            send(stcp_CB->fd, pkt.data, pkt.len, 0);

            addPacket(&stcp_CB->unackedPackets, stcp_CB->nextSeq, &pkt);
            stcp_CB->nextSeq = plus32(stcp_CB->nextSeq, to_send);
            
            sent += to_send;
            in_flight = minus32(stcp_CB->nextSeq, stcp_CB->lastAckReceived);
        }

        // ack processing If window is full, wait otherwise just poll
        int wait_ms = (in_flight >= stcp_CB->windowSize && sent < length) ? 1 : 0;
        int res = readWithTimeout(stcp_CB->fd, recv_buf, wait_ms);

        if (res > 0) {
            tcpheader *hdr = (tcpheader *)recv_buf;
            if (ipchecksum(recv_buf, res) == 0 && (hdr->flags & ACK_FLAG)) {
                unsigned int ackNo = ntohl(hdr->ackNo);
                stcp_CB->windowSize = ntohs(hdr->windowSize);
                // If ACK acknowledges new data, update lastAckReceived and remove acknowledged packets from the list
                if (greater32(ackNo, stcp_CB->lastAckReceived)) {
                    stcp_CB->lastAckReceived = ackNo;
                    stcp_CB->dupAckCount = 0;
                    gettimeofday(&last_action_time, NULL); 
                    
                    while (stcp_CB->unackedPackets) {
                        unsigned int pktLen = stcp_CB->unackedPackets->packet.len - sizeof(tcpheader);
                        unsigned int endSeq = plus32(stcp_CB->unackedPackets->seqNo, (pktLen == 0 ? 1 : pktLen));
                        if (!greater32(endSeq, ackNo)) {
                            pktlist *tmp = stcp_CB->unackedPackets;
                            stcp_CB->unackedPackets = tmp->next;
                            tmp->next = NULL;
                            freePacket(tmp);
                        } else break;
                    }
                    // If ACK is duplicate, increment dupAckCount and if reaches 3, retransmit earliest unacked packet
                } else if (ackNo == stcp_CB->lastAckReceived && stcp_CB->unackedPackets) {
                    stcp_CB->dupAckCount++;
                    if (stcp_CB->dupAckCount == 3) {
                        // retransmit earliest unacked packet
                        stcp_CB->unackedPackets->packet.hdr->checksum = 0;
                        stcp_CB->unackedPackets->packet.hdr->checksum = ipchecksum(stcp_CB->unackedPackets->packet.data, stcp_CB->unackedPackets->packet.len);
                        send(stcp_CB->fd, stcp_CB->unackedPackets->packet.data, stcp_CB->unackedPackets->packet.len, 0);
                    }
                }
            }
        }

        // timeout processing
        if (stcp_CB->unackedPackets) {
            struct timeval tv_now;
            gettimeofday(&tv_now, NULL);
            if (tv_now.tv_sec - last_action_time.tv_sec >= 1) {
                stcp_CB->unackedPackets->packet.hdr->checksum = 0;
                stcp_CB->unackedPackets->packet.hdr->checksum = ipchecksum(stcp_CB->unackedPackets->packet.data, stcp_CB->unackedPackets->packet.len);
                send(stcp_CB->fd, stcp_CB->unackedPackets->packet.data, stcp_CB->unackedPackets->packet.len, 0);
                gettimeofday(&last_action_time, NULL); 
            }
        }
    }
    return STCP_SUCCESS;
}



/*
 * Open the sender side of the STCP connection. Returns the pointer to
 * a newly allocated control block containing the basic information
 * about the connection. Returns NULL if an error happened.
 *
 * If you use udp_open() it will use connect() on the UDP socket
 * then all packets then sent and received on the given file
 * descriptor go to and are received from the specified host. Reads
 * and writes are still completed in a datagram unit size, but the
 * application does not have to do the multiplexing and
 * demultiplexing. This greatly simplifies things but restricts the
 * number of "connections" to the number of file descriptors and isn't
 * very good for a pure request response protocol like DNS where there
 * is no long term relationship between the client and server.
 */
stcp_send_ctrl_blk * stcp_open(char *destination, int sendersPort,
                             int receiversPort) {
    // Create UDP socket and connect to the destination
    int fd = udp_open(destination, receiversPort, sendersPort);
    if (fd < 0) return NULL;

    stcp_send_ctrl_blk *cb = malloc(sizeof(stcp_send_ctrl_blk));
    cb->fd = fd;
    srand(time(NULL));
    cb->nextSeq = rand();
    cb->lastAckReceived = cb->nextSeq;
    cb->windowSize = 0;
    cb->dupAckCount = 0;
    cb->unackedPackets = NULL;
    // Send SYN segment to initiate connection
    packet syn_pkt;
    createSegment(&syn_pkt, SYN_FLAG, 0, htonl(cb->nextSeq), 0, NULL, 0);
    syn_pkt.hdr->checksum = ipchecksum(syn_pkt.data, syn_pkt.len);
    send(cb->fd, syn_pkt.data, syn_pkt.len, 0);
    addPacket(&cb->unackedPackets, cb->nextSeq, &syn_pkt);
    cb->nextSeq = plus32(cb->nextSeq, 1);
    // Wait for SYN-ACK response and process it to complete connection setup
    unsigned char recv_buf[STCP_MTU];
    while (cb->unackedPackets != NULL) {
        int res = readWithTimeout(cb->fd, recv_buf, 1000);
        if (res > 0) {
            tcpheader *hdr = (tcpheader *)recv_buf;
            if (ipchecksum(recv_buf, res) == 0 && (hdr->flags & ACK_FLAG) && (hdr->flags & SYN_FLAG)) {
                cb->windowSize = ntohs(hdr->windowSize);
                cb->lastAckReceived = ntohl(hdr->ackNo);
                pktlist *tmp = findPacket(&cb->unackedPackets, cb->unackedPackets->seqNo, 1);
                if (tmp) freePacket(tmp);
                break;
            }
        } else {
            send(cb->fd, syn_pkt.data, syn_pkt.len, 0);
        }
    }

    return cb;
}


/*
 * Make sure all the outstanding data has been transmitted and
 * acknowledged, and then initiate closing the connection. This
 * function is also responsible for freeing and closing all necessary
 * structures that were not previously freed, including the control
 * block itself.
 *
 * Returns STCP_SUCCESS on success or STCP_ERROR on error.
 */
int stcp_close(stcp_send_ctrl_blk *cb) {
    unsigned char recv_buf[STCP_MTU];
    packet fin_pkt;
    
    // Ensure all remaining data in linked list is ACKed
    while (cb->unackedPackets != NULL) {
        int res = readWithTimeout(cb->fd, recv_buf, 1000);
        if (res > 0) {
            tcpheader *hdr = (tcpheader *)recv_buf;
            // If ACK received, remove acknowledged packets from the list
            if (ipchecksum(recv_buf, res) == 0 && (hdr->flags & ACK_FLAG)) {
                unsigned int ackNo = ntohl(hdr->ackNo);
                while (cb->unackedPackets) {
                    unsigned int pktLen = cb->unackedPackets->packet.len - sizeof(tcpheader);
                    // If packet is acknowledged, remove from list otherwise stop since packets in order
                    unsigned int endSeq = plus32(cb->unackedPackets->seqNo, (pktLen == 0 ? 1 : pktLen));
                    
                    if (!greater32(endSeq, ackNo)) {
                        pktlist *tmp = cb->unackedPackets;
                        cb->unackedPackets = tmp->next;
                        tmp->next = NULL;
                        freePacket(tmp);
                    } else {
                        break;
                    }
                }
            }
        }
    }

    // Send FIN segment to initiate termination
    createSegment(&fin_pkt, FIN_FLAG, 0, htonl(cb->nextSeq), 0, NULL, 0);
    fin_pkt.hdr->checksum = ipchecksum(fin_pkt.data, fin_pkt.len);
    send(cb->fd, fin_pkt.data, fin_pkt.len, 0);
    addPacket(&cb->unackedPackets, cb->nextSeq, &fin_pkt);

    // Wait for ACK of FIN and remove from list
    while (cb->unackedPackets != NULL) {
        int res = readWithTimeout(cb->fd, recv_buf, 1000);
        if (res > 0) {
            tcpheader *hdr = (tcpheader *)recv_buf;
            if (ipchecksum(recv_buf, res) == 0 && (hdr->flags & ACK_FLAG)) {
                pktlist *tmp = findPacket(&cb->unackedPackets, cb->unackedPackets->seqNo, 1);
                if (tmp) freePacket(tmp);
            }
        } else {
            // Retransmit FIN on timeout
            send(cb->fd, fin_pkt.data, fin_pkt.len, 0);
        }
    }

    // Cleanup
    close(cb->fd);
    free(cb);
    return STCP_SUCCESS;
}

/*
 * Return a port number based on the uid of the caller.  This will
 * with reasonably high probability return a port number different from
 * that chosen for other uses on the undergraduate Linux systems.
 *
 * This port is used if ports are not specified on the command line.
 */
int getDefaultPort() {
    uid_t uid = getuid();
    int port = (uid % (32768 - 512) * 2) + 1024;
    assert(port >= 1024 && port <= 65535 - 1);
    return port;
}

/*
 * This application is to invoke the send-side functionality.
 */
int main(int argc, char **argv) {
    stcp_send_ctrl_blk *cb;

    char *destinationHost;
    int receiversPort, sendersPort;
    char *filename = NULL;
    int file;
    /* You might want to change the size of this buffer to test how your
     * code deals with different packet sizes.
     */
    unsigned char buffer[STCP_MSS * 128];
    int num_read_bytes;

    logConfig("sender", "init,segment,error,failure");
    /* Verify that the arguments are right */
    if (argc > 5 || argc == 1) {
        fprintf(stderr, "usage: sender DestinationIPAddress/Name receiveDataOnPort sendDataToPort filename\n");
        fprintf(stderr, "or   : sender filename\n");
        exit(1);
    }
    if (argc == 2) {
        filename = argv[1];
        argc--;
    }

    // Extract the arguments
    destinationHost = argc > 1 ? argv[1] : "localhost";
    receiversPort = argc > 2 ? atoi(argv[2]) : getDefaultPort();
    sendersPort = argc > 3 ? atoi(argv[3]) : getDefaultPort() + 1;
    if (argc > 4) filename = argv[4];

    /* Open file for transfer */
    file = open(filename, O_RDONLY);
    if (file < 0) {
        logPerror(filename);
        exit(1);
    }

    /*
     * Open connection to destination.  If stcp_open succeeds the
     * control block should be correctly initialized.
     */
    cb = stcp_open(destinationHost, sendersPort, receiversPort);
    if (cb == NULL) {
        /* YOUR CODE HERE */
    }

    /* Start to send data in file via STCP to remote receiver. Chop up
     * the file into pieces as large as max packet size and transmit
     * those pieces.
     */
    while (1) {
        num_read_bytes = read(file, buffer, sizeof(buffer));

        /* Break when EOF is reached */
        if (num_read_bytes <= 0)
            break;

        if (stcp_send(cb, buffer, num_read_bytes) == STCP_ERROR) {
            /* YOUR CODE HERE */
        }
    }

    /* Close the connection to remote receiver */
    if (stcp_close(cb) == STCP_ERROR) {
        /* YOUR CODE HERE */
    }

    return 0;
}
