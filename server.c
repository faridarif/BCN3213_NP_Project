/*
 * Compile : gcc -std=c11 -pthread -o server server.c
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>   /* strcasecmp */
#include <errno.h>
#include <signal.h>
#include <unistd.h>
#include <arpa/inet.h>
#include <pthread.h>
#include <sys/socket.h>
#include <netinet/in.h>

#define PORT 5689
#define MAX_CLIENTS 100
#define BUFFER_SIZE 4096
#define CHAT_HISTORY_FILE "chat_history.log"
#define NICK_MAX 32   /* longest registered name, including the NUL */

typedef struct {
    int sockfd;
    struct sockaddr_in addr;
    pthread_t thread;
    char name[NICK_MAX];   /* set by HELLO, empty until the client registers */
} client_t;

// Global array of client pointers
client_t *clients[MAX_CLIENTS] = {0};
pthread_mutex_t clients_mutex = PTHREAD_MUTEX_INITIALIZER;
pthread_mutex_t history_mutex = PTHREAD_MUTEX_INITIALIZER;

/* Broadcast the message to all clients (except the sender) */
void broadcast_message(const char *message, int sender_sockfd) {
    pthread_mutex_lock(&clients_mutex);
    for (int i = 0; i < MAX_CLIENTS; i++) {
        if (clients[i]) {
            if (clients[i]->sockfd != sender_sockfd) {
                if (send(clients[i]->sockfd, message, strlen(message), 0) < 0) {
                    perror("send");
                }
            }
        }
    }
    pthread_mutex_unlock(&clients_mutex);
}

/* Add new client to the global client list */
int add_client(client_t *cl) {
    int added = 0;
    pthread_mutex_lock(&clients_mutex);
    for (int i = 0; i < MAX_CLIENTS; i++) {
        if (clients[i] == NULL) {
            clients[i] = cl;
            added = 1;
            break;
        }
    }
    pthread_mutex_unlock(&clients_mutex);
    return added;
}

/* Remove a client from the global client list based on its socket */
void remove_client(int sockfd) {
    pthread_mutex_lock(&clients_mutex);
    for (int i = 0; i < MAX_CLIENTS; i++) {
        if (clients[i]) {
            if (clients[i]->sockfd == sockfd) {
                clients[i] = NULL;
                break;
            }
        }
    }
    pthread_mutex_unlock(&clients_mutex);
}

/* Send the entire chat history (from file) to a newly connected client */
void send_chat_history(int sockfd) {
    pthread_mutex_lock(&history_mutex);
    FILE *fp = fopen(CHAT_HISTORY_FILE, "r");
    if (fp == NULL) {
        /* History file might not exist yet, sothis is not an error */
        pthread_mutex_unlock(&history_mutex);
        return;
    }
    char line[BUFFER_SIZE];
    while (fgets(line, sizeof(line), fp) != NULL) {
        if (send(sockfd, line, strlen(line), 0) < 0) {
            perror("send");
            break;
        }
    }
    fclose(fp);
    pthread_mutex_unlock(&history_mutex);
}

/* Append the message to the chat history file (thread-safe) */
void append_to_history(const char *message) {
    pthread_mutex_lock(&history_mutex);
    FILE *fp = fopen(CHAT_HISTORY_FILE, "a");
    if (fp == NULL) {
        perror("fopen");
        pthread_mutex_unlock(&history_mutex);
        return;
    }
    fprintf(fp, "%s", message);
    fclose(fp);
    pthread_mutex_unlock(&history_mutex);
}

/* PRIVATE MESSAGE
 * Wire format: plain text, one "\n"-terminated line each.
 *   client -> server   HELLO <name>          register a name (once per connection)
 *                      PRIV <to> <base64>    private message for <to>
 *                      <base64>              public message (unchanged)
 *   server -> client   PRIV <from> <base64>  private message from <from>
 *                      SRV <text>            notice or error
 *                      <base64>              public message / history (unchanged)
 * Base64 never contains a space, so a line with a space is always a command.
 * Private messages are neither written to the history file nor broadcast.
 */
static const char B64_CHARS[] =
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/=";

/* A name is 1 - 31 characters out of [A-Za-z0-9_-] */
static int valid_name(const char *s) {
    size_t n = strlen(s);
    if (n == 0 || n >= NICK_MAX) return 0;
    for (; *s; s++) {
        if (!((*s >= 'a' && *s <= 'z') || (*s >= 'A' && *s <= 'Z') ||
              (*s >= '0' && *s <= '9') || *s == '_' || *s == '-'))
            return 0;
    }
    return 1;
}

/* Send one whole line to one client without ever blocking. Caller holds clients_mutex.
   A client that cannot take the entire line is cut off; its own thread then cleans up. */
static int send_line_nb(const client_t *c, const char *line, size_t len) {
    if (send(c->sockfd, line, len, MSG_DONTWAIT | MSG_NOSIGNAL) == (ssize_t)len)
        return 0;
    shutdown(c->sockfd, SHUT_RDWR);
    return -1;
}

/* Tell a client something: "SRV <text>" */
static void notify(const client_t *c, const char *text) {
    char line[160];
    int n = snprintf(line, sizeof(line), "SRV %.120s\n", text);
    pthread_mutex_lock(&clients_mutex);
    send_line_nb(c, line, (size_t)n);
    pthread_mutex_unlock(&clients_mutex);
}

/* Claim a name for this connection. Names are unique, compared case-insensitively. */
static int register_name(client_t *cli, const char *name) {
    int ok = 1;
    pthread_mutex_lock(&clients_mutex);
    for (int i = 0; i < MAX_CLIENTS; i++) {
        if (clients[i] && clients[i] != cli && strcasecmp(clients[i]->name, name) == 0) {
            ok = 0;
            break;
        }
    }
    if (ok) snprintf(cli->name, sizeof(cli->name), "%s", name);
    pthread_mutex_unlock(&clients_mutex);
    return ok;
}

/* Deliver "PRIV <sender> <payload>" to the client registered as <to>.
   Returns 1 = delivered, 0 = no such user, -1 = the recipient could not take it. */
static int send_private(const client_t *from, const char *to, const char *payload) {
    char line[BUFFER_SIZE + 64];
    int n = snprintf(line, sizeof(line), "PRIV %s %s\n", from->name, payload);
    int rc = 0;

    pthread_mutex_lock(&clients_mutex);
    for (int i = 0; i < MAX_CLIENTS; i++) {
        if (clients[i] && strcasecmp(clients[i]->name, to) == 0) {
            rc = (send_line_nb(clients[i], line, (size_t)n) == 0) ? 1 : -1;
            break;
        }
    }
    pthread_mutex_unlock(&clients_mutex);
    return rc;
}

/* Act on one complete line from a client (CR/LF already removed). */
static void handle_line(client_t *cli, char *line) {
    if (*line == '\0') return;                               /* blank line */

    if (strncmp(line, "HELLO ", 6) == 0) {                   /* HELLO <name> */
        if (cli->name[0])
            notify(cli, "Already registered");
        else if (!valid_name(line + 6))
            notify(cli, "Invalid name: use 1-31 letters, digits, _ or -");
        else if (!register_name(cli, line + 6))
            notify(cli, "Name already in use - private messages are off for this session");
        return;
    }

    if (strncmp(line, "PRIV ", 5) == 0) {                    /* PRIV <to> <base64> */
        char *to = line + 5;
        char *payload = strchr(to, ' ');
        if (payload) *payload++ = '\0';
        if (!cli->name[0]) {
            notify(cli, "Register a name first");
        } else if (!payload || !valid_name(to) || *payload == '\0' ||
                   strspn(payload, B64_CHARS) != strlen(payload)) {
            notify(cli, "Malformed private message");
        } else {
            int rc = send_private(cli, to, payload);
            if (rc == 0) {
                char msg[64];
                snprintf(msg, sizeof(msg), "No such user: %s", to);
                notify(cli, msg);
            } else if (rc < 0) {
                notify(cli, "Delivery failed");
            }
        }
        return;
    }

    /* Anything else must be a base64 public message. Other lines are dropped, so nobody
       can pass off a fake PRIV/SRV line to the other clients as a "public message". */
    if (strspn(line, B64_CHARS) != strlen(line)) return;

    char msg[BUFFER_SIZE + 2];
    snprintf(msg, sizeof(msg), "%s\n", line);
    append_to_history(msg);
    broadcast_message(msg, cli->sockfd);
}

/* Thread function for handling communication with a connected client */
void *handle_client(void *arg) {
    client_t *cli = (client_t *)arg;
    char buffer[BUFFER_SIZE];
    size_t used = 0;   /* bytes of an unfinished line waiting in buffer */
    int bytes_read;

    // Send stored chat history so the new client sees past messages
    send_chat_history(cli->sockfd);

    for (;;) {
        bytes_read = recv(cli->sockfd, buffer + used, sizeof(buffer) - used, 0);
        if (bytes_read <= 0) break;
        used += (size_t)bytes_read;

        /* TCP is a byte stream: one recv() can hold half a line or several lines.
           Cut it into lines, accepting both "\n" and "\r\n" (Windows clients, telnet). */
        char *start = buffer, *eol;
        while ((eol = memchr(start, '\n', used - (size_t)(start - buffer))) != NULL) {
            char *next = eol + 1;
            if (eol > start && eol[-1] == '\r') eol--;
            *eol = '\0';
            handle_line(cli, start);
            start = next;
        }
        used -= (size_t)(start - buffer);
        memmove(buffer, start, used);
        if (used == sizeof(buffer)) break;   /* 4 KB without a newline: not a valid line */
    }

    if (bytes_read == 0) {
        printf("Client disconnected: %d\n", cli->sockfd);
    } else if (bytes_read < 0) {
        perror("recv");
    }

    remove_client(cli->sockfd);   /* leave the list first, so nobody can still reach cli */
    close(cli->sockfd);           /* and only then hand the fd number back to the OS */
    free(cli);
    pthread_exit(NULL);
    return NULL;
}

int main(void) {
    int server_fd, client_fd;
    struct sockaddr_in server_addr, client_addr;
    socklen_t client_addr_len = sizeof(client_addr);

    // A client that vanishes must not kill the server: make send() fail with EPIPE instead
    signal(SIGPIPE, SIG_IGN);

    // Create TCP server socket
    server_fd = socket(AF_INET, SOCK_STREAM, 0);
    if (server_fd < 0) {
        perror("socket");
        exit(EXIT_FAILURE);
    }

    // Allow address reuse to avoid "Address already in use" errors
    int opt = 1;
    if (setsockopt(server_fd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt)) < 0) {
        perror("setsockopt");
        close(server_fd);
        exit(EXIT_FAILURE);
    }

    // Set up server address struct
    server_addr.sin_family = AF_INET;
    server_addr.sin_addr.s_addr = INADDR_ANY; // Listen on all interfaces
    server_addr.sin_port = htons(PORT);

    // Bind socket to the specified port
    if (bind(server_fd, (struct sockaddr *)&server_addr, sizeof(server_addr)) < 0) {
        perror("bind");
        close(server_fd);
        exit(EXIT_FAILURE);
    }

    // Start listening for client connections
    if (listen(server_fd, 10) < 0) {
        perror("listen");
        close(server_fd);
        exit(EXIT_FAILURE);
    }
    printf("Server listening on port %d\n", PORT);

    // Main loop: accept and handle incoming client connections
    while (1) {
        client_fd = accept(server_fd, (struct sockaddr *)&client_addr, &client_addr_len);
        if (client_fd < 0) {
            perror("accept");
            continue;
        }

        client_t *cli = calloc(1, sizeof(client_t));   /* zeroed: empty name */
        if (!cli) {
            fprintf(stderr, "Memory allocation error\n");
            close(client_fd);
            continue;
        }
        cli->sockfd = client_fd;
        cli->addr = client_addr;

        if (!add_client(cli)) {
            fprintf(stderr, "Max clients reached. Connection rejected.\n");
            close(client_fd);
            free(cli);
            continue;
        }

        // Create a detached thread to handle the client
        if (pthread_create(&cli->thread, NULL, handle_client, (void *)cli) != 0) {
            perror("pthread_create");
            remove_client(cli->sockfd);
            close(client_fd);
            free(cli);
            continue;
        }
        pthread_detach(cli->thread);
    }

    close(server_fd);
    return 0;
}
