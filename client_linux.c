/*
 * Compile : gcc -std=c11 -Wall -Wextra -pthread -o client_linux client.c -lsodium
 * Run     : ./client_linux 121.121.130.225 5689
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ctype.h>
#include <unistd.h>
#include <errno.h>
#include <arpa/inet.h>
#include <pthread.h>
#include <sys/socket.h>
#include <sodium.h>

#define DISPLAY_NAME "Fatin"

#define INPUT_BUFFER_SIZE 512
#define PLAINTEXT_BUFFER_SIZE 2048
#define LINE_BUFFER_SIZE 4096

#define COLOR_RESET   "\033[0m"
#define COLOR_YELLOW  "\033[93m"
#define COLOR_MAGENTA "\033[95m"
#define COLOR_RED     "\033[91m"

static const unsigned char SHARED_KEY[crypto_aead_xchacha20poly1305_ietf_KEYBYTES] = {
    0x4f, 0xd1, 0x1d, 0xfa, 0x94, 0x25, 0x66, 0x97,
    0x9a, 0x8f, 0x0a, 0xff, 0xc2, 0xa4, 0x3e, 0xaf,
    0x28, 0x19, 0x15, 0x03, 0xaa, 0x51, 0xe1, 0x00,
    0x63, 0x10, 0xbb, 0xbd, 0x11, 0xad, 0xfe, 0xf1
};

static const char *colors[] = {
    "\033[31m", "\033[32m", "\033[33m", "\033[34m",
    "\033[35m", "\033[36m", "\033[91m", "\033[92m",
    "\033[93m", "\033[94m", "\033[95m", "\033[96m"
};

#define NUM_COLORS (sizeof(colors) / sizeof(colors[0]))

static const char *get_color_for_username(const char *username) {
    unsigned int hash = 0;
    for (size_t i = 0; username[i] != '\0'; i++) {
        hash = hash * 31u + (unsigned char)username[i];
    }
    return colors[hash % NUM_COLORS];
}

static void make_ad(char *out, size_t out_sz, const char *from, const char *to) {
    size_t i = 0;
    for (; *from && i + 1 < out_sz; from++) {
        out[i++] = (char)tolower((unsigned char)*from);
    }
    if (i + 1 < out_sz) out[i++] = '|';
    for (; *to && i + 1 < out_sz; to++) {
        out[i++] = (char)tolower((unsigned char)*to);
    }
    out[i] = '\0';
}

static int send_all(int sockfd, const char *data, size_t length) {
    size_t sent = 0;
    while (sent < length) {
        ssize_t n = send(sockfd, data + sent, length - sent, 0);
        if (n <= 0) {
            if (n < 0 && errno == EINTR)
                continue;
            return -1;
        }
        sent += (size_t)n;
    }
    return 0;
}

static int send_line(int sockfd, const char *line) {
    return send_all(sockfd, line, strlen(line));
}

static int encrypt_and_send(int sockfd, const char *plaintext, const char *recipient) {
    unsigned char cipher_pkg[PLAINTEXT_BUFFER_SIZE];
    char b64[LINE_BUFFER_SIZE];
    char wire_line[LINE_BUFFER_SIZE + 64];

    size_t plaintext_len = strlen(plaintext);
    size_t max_needed = crypto_aead_xchacha20poly1305_ietf_NPUBBYTES +
                        plaintext_len +
                        crypto_aead_xchacha20poly1305_ietf_ABYTES;

    if (max_needed > sizeof(cipher_pkg)) {
        fprintf(stderr, "Message too long.\n");
        return -1;
    }

    unsigned char nonce[crypto_aead_xchacha20poly1305_ietf_NPUBBYTES];
    randombytes_buf(nonce, sizeof(nonce));
    memcpy(cipher_pkg, nonce, sizeof(nonce));

    char ad_buf[128];
    const unsigned char *ad = NULL;
    unsigned long long ad_len = 0;
    if (recipient != NULL) {
        make_ad(ad_buf, sizeof(ad_buf), DISPLAY_NAME, recipient);
        ad = (const unsigned char *)ad_buf;
        ad_len = (unsigned long long)strlen(ad_buf);
    }

    unsigned long long ct_len = 0;
    if (crypto_aead_xchacha20poly1305_ietf_encrypt(
            cipher_pkg + sizeof(nonce), &ct_len,
            (const unsigned char *)plaintext, plaintext_len,
            ad, ad_len, NULL, nonce, SHARED_KEY) != 0) {
        fprintf(stderr, "Encryption failed.\n");
        return -1;
    }

    size_t total_bin_len = sizeof(nonce) + (size_t)ct_len;
    size_t b64_size = sodium_base64_encoded_len(total_bin_len, sodium_base64_VARIANT_ORIGINAL);
    if (b64_size > sizeof(b64)) {
        fprintf(stderr, "Encoded message too long.\n");
        return -1;
    }

    sodium_bin2base64(b64, sizeof(b64), cipher_pkg, total_bin_len, sodium_base64_VARIANT_ORIGINAL);

    if (recipient != NULL) {
        int n = snprintf(wire_line, sizeof(wire_line), "PRIV %s %s\n", recipient, b64);
        if (n < 0 || (size_t)n >= sizeof(wire_line)) {
            fprintf(stderr, "Private message too long.\n");
            return -1;
        }
    } else {
        int n = snprintf(wire_line, sizeof(wire_line), "%s\n", b64);
        if (n < 0 || (size_t)n >= sizeof(wire_line)) {
            fprintf(stderr, "Message too long.\n");
            return -1;
        }
    }

    return send_line(sockfd, wire_line);
}

static void display_message(const unsigned char *decrypted, size_t decrypted_len,
                            int is_private, const char *private_sender) {
    char message[PLAINTEXT_BUFFER_SIZE];
    if (decrypted_len >= sizeof(message)) {
        fprintf(stderr, "Decrypted message too long.\n");
        return;
    }

    memcpy(message, decrypted, decrypted_len);
    message[decrypted_len] = '\0';

    char *colon = strchr(message, ':');
    if (colon != NULL) {
        *colon = '\0';
        const char *color = get_color_for_username(message);

        if (is_private) {
            printf("%s[Private from %s] %s%s%s:%s\n",
                   COLOR_MAGENTA, private_sender, color, message, COLOR_RESET, colon + 1);
        } else {
            printf("%s%s%s:%s\n", color, message, COLOR_RESET, colon + 1);
        }
    } else {
        if (is_private) {
            printf("%s[Private from %s] %s%s\n",
                   COLOR_MAGENTA, private_sender, message, COLOR_RESET);
        } else {
            printf("%s\n", message);
        }
    }
    fflush(stdout);
}

static void process_encrypted_payload(const char *payload, int is_private, const char *private_sender) {
    unsigned char decoded[PLAINTEXT_BUFFER_SIZE];
    size_t decoded_len = 0;

    if (sodium_base642bin(decoded, sizeof(decoded), payload, strlen(payload),
                          NULL, &decoded_len, NULL, sodium_base64_VARIANT_ORIGINAL) != 0) {
        return;
    }

    size_t min_len = crypto_aead_xchacha20poly1305_ietf_NPUBBYTES +
                     crypto_aead_xchacha20poly1305_ietf_ABYTES;
    if (decoded_len < min_len) {
        return;
    }

    char ad_buf[128];
    const unsigned char *ad = NULL;
    unsigned long long ad_len = 0;
    if (is_private && private_sender != NULL) {
        make_ad(ad_buf, sizeof(ad_buf), private_sender, DISPLAY_NAME);
        ad = (const unsigned char *)ad_buf;
        ad_len = (unsigned long long)strlen(ad_buf);
    }

    unsigned char decrypted[PLAINTEXT_BUFFER_SIZE];
    unsigned long long decrypted_len = 0;
    if (crypto_aead_xchacha20poly1305_ietf_decrypt(
            decrypted, &decrypted_len, NULL,
            decoded + crypto_aead_xchacha20poly1305_ietf_NPUBBYTES,
            decoded_len - crypto_aead_xchacha20poly1305_ietf_NPUBBYTES,
            ad, ad_len, decoded, SHARED_KEY) != 0) {
        if (is_private) {
            printf("%s[Private from %s] <Decryption failed>%s\n",
                   COLOR_RED, private_sender, COLOR_RESET);
            fflush(stdout);
        }
        return;
    }

    display_message(decrypted, (size_t)decrypted_len, is_private, private_sender);
}

static void handle_server_line(char *line) {
    if (line[0] == '\0') return;

    if (strncmp(line, "SRV ", 4) == 0) {
        printf("%s[SERVER] %s%s\n", COLOR_YELLOW, line + 4, COLOR_RESET);
        fflush(stdout);
        return;
    }

    if (strncmp(line, "PRIV ", 5) == 0) {
        char *sender = line + 5;
        char *payload = strchr(sender, ' ');
        if (payload == NULL) return;

        *payload = '\0';
        payload++;
        if (*payload == '\0') return;

        process_encrypted_payload(payload, 1, sender);
        return;
    }

    process_encrypted_payload(line, 0, NULL);
}

void *send_thread(void *arg) {
    int sockfd = *(int *)arg;
    char input_buffer[INPUT_BUFFER_SIZE];
    char plaintext[PLAINTEXT_BUFFER_SIZE];

    printf("\n====================================\n");
    printf(" Encrypted Chat Client (Linux)\n");
    printf("====================================\n");
    printf("Taip mesej untuk chat umum.\n");
    printf("Taip /msg <username> <mesej> untuk mesej peribadi.\n");
    printf("Taip /exit atau /quit untuk keluar.\n\n");

    while (fgets(input_buffer, sizeof(input_buffer), stdin) != NULL) {
        size_t len = strlen(input_buffer);
        if (len > 0 && input_buffer[len - 1] == '\n') {
            input_buffer[len - 1] = '\0';
        }
        if (input_buffer[0] == '\0') continue;

        if (strcmp(input_buffer, "/quit") == 0 || strcmp(input_buffer, "/exit") == 0) {
            shutdown(sockfd, SHUT_RDWR);
            break;
        }

        if (strncmp(input_buffer, "/msg ", 5) == 0) {
            char *recipient = input_buffer + 5;
            while (*recipient == ' ') recipient++;
            char *message = strchr(recipient, ' ');

            if (message == NULL) {
                printf("Format: /msg <username> <mesej>\n");
                continue;
            }

            *message = '\0';
            message++;
            if (*recipient == '\0' || *message == '\0') {
                printf("Nama atau mesej tidak boleh kosong.\n");
                continue;
            }

            int n = snprintf(plaintext, sizeof(plaintext), "%s: %s", DISPLAY_NAME, message);
            if (n < 0 || (size_t)n >= sizeof(plaintext)) {
                printf("Message too long.\n");
                continue;
            }

            if (encrypt_and_send(sockfd, plaintext, recipient) < 0) {
                perror("send private message");
                break;
            }
            printf("%s[Private to %s] %s%s\n", COLOR_MAGENTA, recipient, message, COLOR_RESET);
            continue;
        }

        int n = snprintf(plaintext, sizeof(plaintext), "%s: %s", DISPLAY_NAME, input_buffer);
        if (n < 0 || (size_t)n >= sizeof(plaintext)) {
            printf("Message too long.\n");
            continue;
        }

        if (encrypt_and_send(sockfd, plaintext, NULL) < 0) {
            perror("send public message");
            break;
        }
    }

    shutdown(sockfd, SHUT_RDWR);
    return NULL;
}

void *recv_thread(void *arg) {
    int sockfd = *(int *)arg;
    char recv_buffer[1024];
    char line_buffer[LINE_BUFFER_SIZE];
    size_t line_pos = 0;
    int overflow = 0;
    ssize_t n;

    while ((n = recv(sockfd, recv_buffer, sizeof(recv_buffer), 0)) > 0) {
        for (ssize_t i = 0; i < n; i++) {
            char ch = recv_buffer[i];
            if (ch == '\n') {
                if (!overflow) {
                    if (line_pos > 0 && line_buffer[line_pos - 1] == '\r')
                        line_pos--;
                    line_buffer[line_pos] = '\0';
                    handle_server_line(line_buffer);
                } else {
                    fprintf(stderr, "Received line too long.\n");
                }
                line_pos = 0;
                overflow = 0;
                continue;
            }

            if (!overflow) {
                if (line_pos < sizeof(line_buffer) - 1) {
                    line_buffer[line_pos++] = ch;
                } else {
                    overflow = 1;
                }
            }
        }
    }

    if (n < 0 && errno != EINTR) {
        perror("recv");
    }
    printf("\nDisconnected from server.\n");
    return NULL;
}

int main(int argc, char *argv[]) {
    if (argc != 3) {
        fprintf(stderr, "Usage: %s <server_ip> <port>\n", argv[0]);
        return EXIT_FAILURE;
    }

    if (sodium_init() < 0) {
        fprintf(stderr, "libsodium initialization failed.\n");
        return EXIT_FAILURE;
    }

    int port = atoi(argv[2]);
    if (port <= 0 || port > 65535) {
        fprintf(stderr, "Invalid port number.\n");
        return EXIT_FAILURE;
    }

    int sockfd = socket(AF_INET, SOCK_STREAM, 0);
    if (sockfd < 0) {
        perror("socket");
        return EXIT_FAILURE;
    }

    struct sockaddr_in serv_addr;
    memset(&serv_addr, 0, sizeof(serv_addr));
    serv_addr.sin_family = AF_INET;
    serv_addr.sin_port = htons((unsigned short)port);

    if (inet_pton(AF_INET, argv[1], &serv_addr.sin_addr) <= 0) {
        fprintf(stderr, "Invalid server IP address.\n");
        close(sockfd);
        return EXIT_FAILURE;
    }

    if (connect(sockfd, (struct sockaddr *)&serv_addr, sizeof(serv_addr)) < 0) {
        perror("connect");
        close(sockfd);
        return EXIT_FAILURE;
    }

    printf("Connected to server %s:%d\n", argv[1], port);
    printf("Username: %s\n", DISPLAY_NAME);

    char hello_line[64];
    snprintf(hello_line, sizeof(hello_line), "HELLO %s\n", DISPLAY_NAME);
    if (send_line(sockfd, hello_line) < 0) {
        perror("send HELLO");
        close(sockfd);
        return EXIT_FAILURE;
    }

    pthread_t send_tid, recv_tid;
    if (pthread_create(&recv_tid, NULL, recv_thread, &sockfd) != 0) {
        perror("pthread_create recv_thread");
        close(sockfd);
        return EXIT_FAILURE;
    }

    if (pthread_create(&send_tid, NULL, send_thread, &sockfd) != 0) {
        perror("pthread_create send_thread");
        shutdown(sockfd, SHUT_RDWR);
        pthread_join(recv_tid, NULL);
        close(sockfd);
        return EXIT_FAILURE;
    }

    pthread_join(send_tid, NULL);
    pthread_join(recv_tid, NULL);

    close(sockfd);
    return EXIT_SUCCESS;
}
