/*
- Windows Secure Chat Client (BCN3213 Project)
- Compatible with Linux Client & Server Wire Protocol (HELLO, PRIV with AD, SRV, Public Base64)
- Compile: gcc -std=c11 -o client_windows.exe client_windows.c -lsodium -lws2_32
 */

#define _CRT_SECURE_NO_WARNINGS
#define WIN32_LEAN_AND_MEAN

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ctype.h>
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <sodium.h>

#pragma comment(lib, "ws2_32.lib")

#define BUFFER_SIZE 4096
#define MAX_MSG_LEN 1024
#define USERNAME_LEN 32
#define AD_MAX 96

/* ANSI Color Codes for Windows Terminal */
#define COLOR_RESET   "\033[0m"
#define COLOR_GREEN   "\033[1;32m"
#define COLOR_CYAN    "\033[1;36m"
#define COLOR_MAGENTA "\033[1;35m"
#define COLOR_YELLOW  "\033[1;33m"
#define COLOR_RED     "\033[1;31m"

/* Shared 32-byte Pre-Shared Key (Matched with Linux Client) */
static const unsigned char SHARED_KEY[crypto_aead_xchacha20poly1305_ietf_KEYBYTES] = {
    0x4f, 0xd1, 0x1d, 0xfa, 0x94, 0x25, 0x66, 0x97,
    0x9a, 0x8f, 0x0a, 0xff, 0xc2, 0xa4, 0x3e, 0xaf,
    0x28, 0x19, 0x15, 0x03, 0xaa, 0x51, 0xe1, 0x00,
    0x63, 0x10, 0xbb, 0xbd, 0x11, 0xad, 0xfe, 0xf1
};

static SOCKET sockfd = INVALID_SOCKET;
static volatile int running = 1;
static char username[USERNAME_LEN];
static CRITICAL_SECTION print_lock;

/* Associated Data for private messages: "from|to" in lowercase (exact match with Linux client) */
static size_t make_ad(unsigned char *out, size_t cap, const char *from, const char *to) {
    int n = snprintf((char *)out, cap, "%s|%s", from, to);
    if (n < 0) return 0;
    if ((size_t)n >= cap) n = (int)cap - 1;
    for (int i = 0; i < n; i++) out[i] = (unsigned char)tolower((unsigned char)out[i]);
    return (size_t)n;
}

/* Enable ANSI escape codes on Windows Console */
void enable_ansi_colors(void) {
    HANDLE hOut = GetStdHandle(STD_OUTPUT_HANDLE);
    if (hOut == INVALID_HANDLE_VALUE) return;
    DWORD dwMode = 0;
    if (!GetConsoleMode(hOut, &dwMode)) return;
    dwMode |= ENABLE_VIRTUAL_TERMINAL_PROCESSING;
    SetConsoleMode(hOut, dwMode);
}

/* Safe console printing across threads */
void print_formatted_line(const char *prefix_color, const char *prefix, const char *text) {
    EnterCriticalSection(&print_lock);
    printf("\r\033[K"); /* Clear current input line */
    if (prefix && *prefix) {
        printf("%s%s%s %s\n", prefix_color, prefix, COLOR_RESET, text);
    } else {
        printf("%s%s%s\n", prefix_color, text, COLOR_RESET);
    }
    printf("%s> %s", COLOR_GREEN, COLOR_RESET);
    fflush(stdout);
    LeaveCriticalSection(&print_lock);
}

/* Encrypt plaintext -> Base64(nonce || ciphertext) */
int encrypt_to_base64(const char *plaintext, const unsigned char *ad, size_t ad_len,
                      char *b64_out, size_t b64_maxlen) {
    size_t pt_len = strlen(plaintext);
    unsigned char nonce[crypto_aead_xchacha20poly1305_ietf_NPUBBYTES];
    unsigned char combined[crypto_aead_xchacha20poly1305_ietf_NPUBBYTES + MAX_MSG_LEN + crypto_aead_xchacha20poly1305_ietf_ABYTES];
    unsigned long long ct_len = 0;

    randombytes_buf(nonce, sizeof(nonce));
    memcpy(combined, nonce, sizeof(nonce));

    if (crypto_aead_xchacha20poly1305_ietf_encrypt(
            combined + sizeof(nonce), &ct_len,
            (const unsigned char *)plaintext, pt_len,
            ad, ad_len, NULL, nonce, SHARED_KEY) != 0) {
        return -1;
    }

    size_t total_bin_len = sizeof(nonce) + (size_t)ct_len;
    if (sodium_bin2base64(b64_out, b64_maxlen, combined, total_bin_len, sodium_base64_VARIANT_ORIGINAL) == NULL) {
        return -1;
    }
    return 0;
}

/* Decrypt Base64(nonce || ciphertext) -> plaintext */
int decrypt_from_base64(const char *b64_in, const unsigned char *ad, size_t ad_len,
                        char *pt_out, size_t pt_maxlen) {
    unsigned char combined[BUFFER_SIZE];
    size_t bin_len = 0;

    if (sodium_base642bin(combined, sizeof(combined), b64_in, strlen(b64_in),
                          NULL, &bin_len, NULL, sodium_base64_VARIANT_ORIGINAL) != 0) {
        return -1;
    }

    size_t nonce_len = crypto_aead_xchacha20poly1305_ietf_NPUBBYTES;
    size_t mac_len   = crypto_aead_xchacha20poly1305_ietf_ABYTES;
    if (bin_len < nonce_len + mac_len) return -1;

    unsigned long long pt_len = 0;
    if (crypto_aead_xchacha20poly1305_ietf_decrypt(
            (unsigned char *)pt_out, &pt_len, NULL,
            combined + nonce_len, bin_len - nonce_len,
            ad, ad_len, combined, SHARED_KEY) != 0) {
        return -1;
    }

    if (pt_len >= pt_maxlen) pt_len = pt_maxlen - 1;
    pt_out[pt_len] = '\0';
    return 0;
}

/* Process one complete line received from the server */
void process_server_line(char *line) {
    if (*line == '\0') return;

    /* 1. Server notice: SRV <text> */
    if (strncmp(line, "SRV ", 4) == 0) {
        print_formatted_line(COLOR_YELLOW, "[SERVER]", line + 4);
        return;
    }

    /* 2. Private message: PRIV <from> <base64> */
    if (strncmp(line, "PRIV ", 5) == 0) {
        char *sender = line + 5;
        char *b64_payload = strchr(sender, ' ');
        if (!b64_payload) return;
        *b64_payload++ = '\0';

        unsigned char ad[AD_MAX];
        size_t ad_len = make_ad(ad, sizeof(ad), sender, username);

        char decrypted[MAX_MSG_LEN];
        char tag[64];
        snprintf(tag, sizeof(tag), "[PM from %s]", sender);

        if (decrypt_from_base64(b64_payload, ad, ad_len, decrypted, sizeof(decrypted)) == 0) {
            print_formatted_line(COLOR_MAGENTA, tag, decrypted);
        } else {
            print_formatted_line(COLOR_RED, tag, "<Decryption failed>");
        }
        return;
    }

    /* 3. Public message / History: <base64> */
    char decrypted[MAX_MSG_LEN];
    if (decrypt_from_base64(line, NULL, 0, decrypted, sizeof(decrypted)) == 0) {
        /* Strip trailing newline if Linux client included '\n' inside plaintext */
        decrypted[strcspn(decrypted, "\r\n")] = '\0';
        print_formatted_line(COLOR_CYAN, "", decrypted);
    } else {
        print_formatted_line(COLOR_RED, "[GROUP]", "<Decryption failed - key mismatch>");
    }
}

/* Background thread: Receive TCP byte stream and split by '\n' */
DWORD WINAPI receive_thread(LPVOID lpParam) {
    (void)lpParam;
    char buffer[BUFFER_SIZE];
    size_t used = 0;

    while (running) {
        int bytes_read = recv(sockfd, buffer + used, (int)(sizeof(buffer) - used), 0);
        if (bytes_read <= 0) {
            if (running) {
                print_formatted_line(COLOR_RED, "[DISCONNECTED]", "Connection closed by server.");
                running = 0;
            }
            break;
        }
        used += (size_t)bytes_read;

        char *start = buffer, *eol;
        while ((eol = memchr(start, '\n', used - (size_t)(start - buffer))) != NULL) {
            char *next = eol + 1;
            if (eol > start && eol[-1] == '\r') eol--;
            *eol = '\0';
            process_server_line(start);
            start = next;
        }
        used -= (size_t)(start - buffer);
        memmove(buffer, start, used);
        if (used == sizeof(buffer)) used = 0;
    }
    return 0;
}

/* Validate username according to server rules: 1-31 chars [A-Za-z0-9_-] */
int is_valid_username(const char *s) {
    size_t n = strlen(s);
    if (n == 0 || n >= USERNAME_LEN) return 0;
    for (; *s; s++) {
        if (!((*s >= 'a' && *s <= 'z') || (*s >= 'A' && *s <= 'Z') ||
              (*s >= '0' && *s <= '9') || *s == '_' || *s == '-')) {
            return 0;
        }
    }
    return 1;
}

int main(int argc, char *argv[]) {
    if (argc != 3) {
        printf("Usage: %s <server_ip> <port>\n", argv[0]);
        return 1;
    }

    const char *server_ip = argv[1];
    int port = atoi(argv[2]);

    if (sodium_init() < 0) {
        fprintf(stderr, "Failed to initialize libsodium.\n");
        return 1;
    }

    enable_ansi_colors();
    InitializeCriticalSection(&print_lock);

    /* Get valid username */
    while (1) {
        printf("Enter your username (letters, digits, _ or -): ");
        if (!fgets(username, sizeof(username), stdin)) return 1;
        username[strcspn(username, "\r\n")] = '\0';
        if (is_valid_username(username)) break;
        printf("%sInvalid username. Use 1-31 characters (A-Z, a-z, 0-9, _, -).%s\n", COLOR_RED, COLOR_RESET);
    }

    /* Initialize Winsock */
    WSADATA wsa;
    if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0) {
        fprintf(stderr, "WSAStartup failed. Error Code: %d\n", WSAGetLastError());
        return 1;
    }

    sockfd = socket(AF_INET, SOCK_STREAM, 0);
    if (sockfd == INVALID_SOCKET) {
        fprintf(stderr, "Socket creation failed. Error Code: %d\n", WSAGetLastError());
        WSACleanup();
        return 1;
    }

    struct sockaddr_in server_addr;
    memset(&server_addr, 0, sizeof(server_addr));
    server_addr.sin_family = AF_INET;
    server_addr.sin_port = htons((u_short)port);
    if (inet_pton(AF_INET, server_ip, &server_addr.sin_addr) <= 0) {
        fprintf(stderr, "Invalid IP address: %s\n", server_ip);
        closesocket(sockfd);
        WSACleanup();
        return 1;
    }

    if (connect(sockfd, (struct sockaddr *)&server_addr, sizeof(server_addr)) == SOCKET_ERROR) {
        fprintf(stderr, "Connection to %s:%d failed. Error Code: %d\n", server_ip, port, WSAGetLastError());
        closesocket(sockfd);
        WSACleanup();
        return 1;
    }

    /* 1. Register username with server using HELLO protocol */
    char hello_cmd[USERNAME_LEN + 16];
    int hello_len = snprintf(hello_cmd, sizeof(hello_cmd), "HELLO %s\n", username);
    send(sockfd, hello_cmd, hello_len, 0);

    printf("%sConnected to %s:%d as '%s'%s\n", COLOR_GREEN, server_ip, port, username, COLOR_RESET);
    printf("Commands:\n");
    printf("  <message>              Send encrypted public message\n");
    printf("  /msg <user> <message>  Send encrypted private message\n");
    printf("  /exit                  Disconnect and quit\n\n");

    HANDLE hRecvThread = CreateThread(NULL, 0, receive_thread, NULL, 0, NULL);

    /* Main loop: Read user input and send */
    char input[MAX_MSG_LEN];
    while (running) {
        EnterCriticalSection(&print_lock);
        printf("%s> %s", COLOR_GREEN, COLOR_RESET);
        fflush(stdout);
        LeaveCriticalSection(&print_lock);

        if (!fgets(input, sizeof(input), stdin)) break;
        input[strcspn(input, "\r\n")] = '\0';
        if (strlen(input) == 0) continue;

        /* Exit command */
        if (strcmp(input, "/exit") == 0) {
            running = 0;
            break;
        }

        /* Private Message: /msg <target_user> <message> */
        if (strncmp(input, "/msg ", 5) == 0) {
            char *target = input + 5;
            while (*target == ' ') target++;
            char *msg_body = strchr(target, ' ');
            if (msg_body) {
                *msg_body++ = '\0';
                while (*msg_body == ' ') msg_body++;
            }
            if (!msg_body || *msg_body == '\0' || *target == '\0' || strlen(target) >= USERNAME_LEN) {
                print_formatted_line(COLOR_YELLOW, "[USAGE]", "/msg <username> <message>");
                continue;
            }

            unsigned char ad[AD_MAX];
            size_t ad_len = make_ad(ad, sizeof(ad), username, target);

            char b64_cipher[BUFFER_SIZE];
            if (encrypt_to_base64(msg_body, ad, ad_len, b64_cipher, sizeof(b64_cipher)) == 0) {
                char wire_line[BUFFER_SIZE + 64];
                int len = snprintf(wire_line, sizeof(wire_line), "PRIV %s %s\n", target, b64_cipher);
                send(sockfd, wire_line, len, 0);

                char self_tag[64];
                snprintf(self_tag, sizeof(self_tag), "[PM to %s]", target);
                print_formatted_line(COLOR_MAGENTA, self_tag, msg_body);
            }
            continue;
        }

        /* Public Message: "<username>: <message>" encrypted to Base64 */
        char formatted_msg[MAX_MSG_LEN + USERNAME_LEN + 4];
        snprintf(formatted_msg, sizeof(formatted_msg), "%s: %s", username, input);

        char b64_cipher[BUFFER_SIZE];
        if (encrypt_to_base64(formatted_msg, NULL, 0, b64_cipher, sizeof(b64_cipher)) == 0) {
            char wire_line[BUFFER_SIZE + 4];
            int len = snprintf(wire_line, sizeof(wire_line), "%s\n", b64_cipher);
            send(sockfd, wire_line, len, 0);
            print_formatted_line(COLOR_GREEN, "", formatted_msg);
        }
    }

    printf("\nDisconnecting from server...\n");
    shutdown(sockfd, SD_BOTH);
    closesocket(sockfd);
    if (hRecvThread) {
        WaitForSingleObject(hRecvThread, 1000);
        CloseHandle(hRecvThread);
    }
    DeleteCriticalSection(&print_lock);
    WSACleanup();
    printf("Client exited cleanly.\n");
    return 0;
}