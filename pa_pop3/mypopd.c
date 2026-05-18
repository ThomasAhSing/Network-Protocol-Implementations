#include "netbuffer.h"
#include "mailuser.h"
#include "server.h"
#include "util.h"

#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
#include <sys/utsname.h>
#include <ctype.h>

#define MAX_LINE_LENGTH 1024

typedef enum state {
    Undefined,
    // TODO: Add additional states as necessary
    Authorization,
    Transaction,
    Update
} State;

typedef struct serverstate {
    int fd;
    net_buffer_t nb;
    char recvbuf[MAX_LINE_LENGTH + 1];
    char *words[MAX_LINE_LENGTH];
    int nwords;
    State state;
    struct utsname my_uname;
    // TODO: Add additional fields as necessary
    char username[MAX_USERNAME_SIZE + 1];
    mail_list_t mails;
} serverstate;

static void handle_client(void *new_fd);

int main(int argc, char *argv[]) {
    // Ensure correct number of command-line arguments
    if (argc != 2) {
        fprintf(stderr, "Invalid arguments. Expected: %s <port>\n", argv[0]);
        return 1;
    }

    // Start the server and register the client handler
    run_server(argv[1], handle_client);
    return 0;
}

// syntax_error returns
//   -1 if the server should exit
//    1 otherwise
int syntax_error(serverstate *ss) {
    // Send POP3 syntax error response
    if (send_formatted(ss->fd, "-ERR %s\r\n", "Syntax error in parameters or arguments") <= 0) 
        return -1;
    return 1;
}

// checkstate returns
//   -1 if the server should exit
//    0 if the server is in the appropriate state
//    1 if the server is not in the appropriate state
int checkstate(serverstate *ss, State s) {
    // Verify correct protocol state before executing command
    if (ss->state != s) {
        if (send_formatted(ss->fd, "-ERR %s\r\n", "Bad sequence of commands") <= 0) 
            return -1;
        return 1;
    }
    return 0;
}

// All the functions that implement a single command return
//   -1 if the server should exit
//    0 if the command was successful
//    1 if the command was unsuccessful

int do_quit(serverstate *ss) {
    // Note: This method has been filled in intentionally!
    dlog("Executing quit\n");

    // Send closing response to client
    send_formatted(ss->fd, "+OK Service closing transmission channel\r\n");

    // Reset server state
    ss->state = Undefined;

    // Returning -1 signals the connection should close
    return -1;
}

int do_user(serverstate *ss) {
    dlog("Executing user\n");

    // Ensure correct state
    if (checkstate(ss, Authorization) != 0) {
        return 1;
    } 

    // Ensure username parameter exists
    if (ss->nwords < 2) {
        return syntax_error(ss);
    } 

    // Validate username
    if (is_valid_user(ss->words[1], NULL)) {
        // Store username
        strncpy(ss->username, ss->words[1], MAX_USERNAME_SIZE);

        // Send success response
        send_formatted(ss->fd, "+OK User accepted\r\n");
        return 0;
    } else {
        // Username not found
        send_formatted(ss->fd, "-ERR No such user found\r\n");
        return 1;
    }
}

int do_pass(serverstate *ss) {
    dlog("Executing pass\n");

    // Ensure correct state
    if (checkstate(ss, Authorization) != 0) {
        return 1;
    } 

    // USER must be called first
    if (ss->username[0] == '\0') {
        send_formatted(ss->fd, "-ERR USER command required first\r\n");
        return 1;
    }

    // Ensure password parameter exists
    if (ss->nwords < 2) {
        return syntax_error(ss);
    } 

    // Validate username/password combination
    if (is_valid_user(ss->username, ss->words[1])) {

        // Load user maildrop
        ss->mails = load_user_mail(ss->username);

        // Transition to Transaction state
        ss->state = Transaction;

        send_formatted(ss->fd, "+OK Maildrop locked and ready\r\n");
        return 0;
    } else {
        send_formatted(ss->fd, "-ERR Invalid username or password\r\n");
        return 1;
    }
}

int do_stat(serverstate *ss) {
    dlog("Executing stat\n");

    // Ensure correct state
    if (checkstate(ss, Transaction) != 0) {
        return 1;
    }

    // Get number of non-deleted messages
    int count = mail_list_length(ss->mails, 0);

    // Get total size in octets
    size_t size = mail_list_size(ss->mails);

    // Send status response
    send_formatted(ss->fd, "+OK %d %zu\r\n", count, size);
    return 0;
}

int do_list(serverstate *ss) {
    dlog("Executing list\n");

    // Ensure correct state
    if (checkstate(ss, Transaction) != 0) {
        return 1;
    }

    // If specific message requested
    if (ss->nwords > 1) {

        int idx = atoi(ss->words[1]) - 1;

        // Retrieve message
        mail_item_t item = mail_list_retrieve(ss->mails, idx);

        if (item) {
            send_formatted(ss->fd, "+OK %d %zu\r\n", idx + 1, mail_item_size(item));
        } else {
            send_formatted(ss->fd, "-ERR No such message\r\n");
        }

    } else {

        // List summary
        int count = mail_list_length(ss->mails, 0);
        size_t size = mail_list_size(ss->mails);

        send_formatted(ss->fd, "+OK %d messages (%zu octets)\r\n", count, size);

        // Iterate through all messages
        int total = mail_list_length(ss->mails, 1);
        for (int i = 0; i < total; i++) {
            mail_item_t item = mail_list_retrieve(ss->mails, i);
            if (item) {
                send_formatted(ss->fd, "%d %zu\r\n", i + 1, mail_item_size(item));
            }
        }

        // POP3 termination line
        send_formatted(ss->fd, ".\r\n");
    }

    return 0;
}

int do_retr(serverstate *ss) {
    dlog("Executing retr\n");

    // Ensure correct state
    if (checkstate(ss, Transaction) != 0) {
        return 1;
    }

    // Ensure message number provided
    if (ss->nwords < 2) {
        return syntax_error(ss);
    }

    int idx = atoi(ss->words[1]) - 1;

    // Retrieve message
    mail_item_t item = mail_list_retrieve(ss->mails, idx);

    if (!item) {
        send_formatted(ss->fd, "-ERR No such message\r\n");
        return 1;
    }

    FILE *f = mail_item_contents(item);
    if (!f) {
        send_formatted(ss->fd, "-ERR Could not read message\r\n");
        return 1;
    }

    // Send message size
    send_formatted(ss->fd, "+OK %zu octets\r\n", mail_item_size(item));

    char line[MAX_LINE_LENGTH];

    // Stream message contents line by line
    while (fgets(line, sizeof(line), f)) {

        // Dot-stuffing: prefix lines beginning with '.'
        if (line[0] == '.') 
            send_all(ss->fd, ".", 1);

        send_all(ss->fd, line, strlen(line));
    }

    fclose(f);

    // End of multi-line response
    send_formatted(ss->fd, ".\r\n");

    return 0;
}

int do_rset(serverstate *ss) {
    dlog("Executing rset\n");

    // Ensure correct state
    if (checkstate(ss, Transaction) != 0) {
        return 1;
    }

    // Restore all deleted messages
    int recovered = mail_list_undelete(ss->mails);

    send_formatted(ss->fd, "+OK %d messages restored\r\n", recovered);
    return 0;
}

int do_noop(serverstate *ss) {
    dlog("Executing noop\n");

    // Ensure correct state
    if (checkstate(ss, Transaction) != 0) {
        return 1;
    }

    // NOOP simply responds OK
    send_formatted(ss->fd, "+OK\r\n");
    return 0;
}

int do_dele(serverstate *ss) {
    dlog("Executing dele\n");

    // Ensure correct state
    if (checkstate(ss, Transaction) != 0) {
        return 1;
    }

    // Ensure message number provided
    if (ss->nwords < 2) {
        return syntax_error(ss);
    }

    int idx = atoi(ss->words[1]) - 1;

    // Retrieve message
    mail_item_t item = mail_list_retrieve(ss->mails, idx);

    if (item) {

        // Mark message as deleted
        mail_item_delete(item);

        send_formatted(ss->fd, "+OK Message %d deleted\r\n", idx + 1);
        return 0;

    } else {

        send_formatted(ss->fd, "-ERR Message %d already deleted or not found\r\n", idx + 1);
        return 1;
    }
}

void handle_client(void *new_fd) {
    int fd = *(int *)(new_fd);

    size_t len;
    serverstate mstate, *ss = &mstate;

    // Initialize server state
    ss->fd = fd;
    ss->nb = nb_create(fd, MAX_LINE_LENGTH);
    ss->state = Authorization;
    ss->username[0] = '\0';
    ss->mails = NULL;
    uname(&ss->my_uname);

    // Send greeting
    if (send_formatted(fd, "+OK POP3 Server on %s ready\r\n", ss->my_uname.nodename) <= 0) 
        return;

    // Main command loop
    while ((len = nb_read_line(ss->nb, ss->recvbuf)) >= 0) {

        // Reject overlong commands
        if (ss->recvbuf[len - 1] != '\n') {
            send_formatted(fd, "-ERR Syntax error, command unrecognized\r\n");
            break;
        }

        // Reject embedded null bytes
        if (strlen(ss->recvbuf) < len) {
            send_formatted(fd, "-ERR Syntax error, command unrecognized\r\n");
            break;
        }

        // Trim trailing whitespace
        while (len > 0 && isspace(ss->recvbuf[len - 1])) 
            ss->recvbuf[--len] = 0;

        dlog("%x: Command is %s\n", fd, ss->recvbuf);

        // Reject blank command
        if (strlen(ss->recvbuf) == 0) {
            send_formatted(fd, "-ERR Syntax error, blank command unrecognized\r\n");
            continue;
        }

        // Tokenize input
        ss->nwords = split(ss->recvbuf, ss->words);
        char *command = ss->words[0];

        int res = 0;

        // Dispatch command
        if (!strcasecmp(command, "USER")) res = do_user(ss);
        else if (!strcasecmp(command, "PASS")) res = do_pass(ss);
        else if (!strcasecmp(command, "STAT")) res = do_stat(ss);
        else if (!strcasecmp(command, "LIST")) res = do_list(ss);
        else if (!strcasecmp(command, "RETR")) res = do_retr(ss);
        else if (!strcasecmp(command, "DELE")) res = do_dele(ss);
        else if (!strcasecmp(command, "RSET")) res = do_rset(ss);
        else if (!strcasecmp(command, "NOOP")) res = do_noop(ss);
        else if (!strcasecmp(command, "QUIT")) res = do_quit(ss);
        else {
            send_formatted(fd, "-ERR Unknown command\r\n");
        }

        if (res == -1) break;
    }

    // Cleanup
    if (ss->mails) mail_list_destroy(ss->mails);
    nb_destroy(ss->nb);
    close(fd);
    free(new_fd);
}