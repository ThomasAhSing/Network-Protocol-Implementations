/* server.c
 * Handles the creation of a server socket and data sending.
 * Author  : Jonatan Schroeder
 * Modified: Nov 6, 2021
 *
 * Modified by: Norm Hutchinson
 * Modified: Mar 5, 2022
 *
 * Notes: You will find useful examples in Beej's Guide to Network
 * Programming (http://beej.us/guide/bgnet/).
 */

#include "server.h"
#include "util.h"

#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
#include <errno.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <netdb.h>
#include <arpa/inet.h>
#include <sys/wait.h>
#include <stdarg.h>
#include <signal.h>
#include <pthread.h>


void run_server(const char *port, void (*handler)(void *)) {

    // Socket file descriptors
    int sockfd, new_fd;

    // Address structures
    struct addrinfo hints, *servinfo, *p;
    struct sockaddr_storage client_addr; 
    socklen_t sin_size;

    // Allow address reuse
    int yes = 1;
    int rv;

    // Clear hints structure
    memset(&hints, 0, sizeof hints);

    // Accept IPv4 or IPv6
    hints.ai_family = AF_UNSPEC;

    // Use TCP
    hints.ai_socktype = SOCK_STREAM;

    // Listen on all interfaces
    hints.ai_flags = AI_PASSIVE;

    // Get address info
    if ((rv = getaddrinfo(NULL, port, &hints, &servinfo)) != 0) {
        fprintf(stderr, "getaddrinfo: %s\n", gai_strerror(rv));
        return;
    }

    // Loop through results and bind to the first possible socket
    for (p = servinfo; p != NULL; p = p->ai_next) {

        // Create socket
        if ((sockfd = socket(p->ai_family, p->ai_socktype, p->ai_protocol)) == -1) {
            continue;
        }

        // Allow reuse of local addresses
        if (setsockopt(sockfd, SOL_SOCKET, SO_REUSEADDR, &yes, sizeof(int)) == -1) {
            perror("setsockopt");
            exit(1);
        }

        // Bind socket to address
        if (bind(sockfd, p->ai_addr, p->ai_addrlen) == -1) {
            close(sockfd);
            continue;
        }

        break;
    }

    // Free address info list
    freeaddrinfo(servinfo);

    // If no valid bind
    if (p == NULL) {
        fprintf(stderr, "server: failed to bind\n");
        return;
    }

    // Start listening
    if (listen(sockfd, 10) == -1) {
        perror("listen");
        exit(1);
    }

    // Main server loop
    while (1) {

        sin_size = sizeof client_addr;

        // Accept new client connection
        new_fd = accept(sockfd, (struct sockaddr *)&client_addr, &sin_size);

        if (new_fd == -1) {
            perror("accept");
            continue;
        }

        // Allocate memory for file descriptor pointer
        int *fd_ptr = malloc(sizeof(int));

        if (fd_ptr == NULL) {
            perror("malloc");
            close(new_fd);
            continue;
        }

        // Store client socket in allocated memory
        *fd_ptr = new_fd;

        pthread_t thread;

        // Create a new thread for this client
        if (pthread_create(&thread, NULL, (void *(*)(void *))handler, (void *)fd_ptr) != 0) {

            perror("pthread_create");
            close(new_fd);
            free(fd_ptr);

        } else {

            // Detach thread so it cleans up automatically
            pthread_detach(thread);
        }
    }
}