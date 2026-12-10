/*
 * Run : sudo apt install build-essential libsodium-dev
 * Compile : gcc -std=c11 -pthread -o local_client local_client.c -lsodium
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <errno.h>
#include <arpa/inet.h>
#include <pthread.h>
#include <sodium.h>
#include <time.h>

#define DISPLAY_NAME "Farid"  // Modify this before compiling.
#define INPUT_BUFFER_SIZE 512
#define PLAINTEXT_BUFFER_SIZE 1024
#define RECV_BUFFER_SIZE 1024
#define LINE_BUFFER_SIZE 4096

// Shared symmetric key (32 bytes). Update this whenever group membership changes.
unsigned char shared_key[crypto_aead_xchacha20poly1305_ietf_KEYBYTES] = {
    0x4f, 0xd1, 0x1d, 0xfa, 0x94, 0x25, 0x66, 0x97,
    0x09a, 0x8f, 0x0a, 0xff, 0xc2, 0xa4, 0x3e, 0xaf,
    0x28, 0x19, 0x15, 0x03, 0xaa, 0x51, 0xe1, 0x00,
    0x63, 0x10, 0xbb, 0xbd, 0x11, 0xad, 0xfe, 0xf1
};

/* ANSI escape code to reset terminal color */
#define COLOR_RESET "\033[0m"

/* Structure for mapping usernames to color codes */
typedef struct {
    char username[64];
    const char *color;
} user_color_t;

#define MAX_USERS 100

/* Static array and counter for username-color mappings */
static user_color_t user_colors[MAX_USERS];
static int user_color_count = 0;


const char *get_color_for_username(const char *username) {
    // Preset list of ANSI color codes
    static const char *colors[] = {
        "\033[31m",  // Red
        "\033[32m",  // Green
        "\033[33m",  // Yellow
        "\033[34m",  // Blue
        "\033[35m",  // Magenta
        "\033[36m",  // Cyan
        "\033[91m",  // Bright Red
        "\033[92m",  // Bright Green
        "\033[93m",  // Bright Yellow
        "\033[94m",  // Bright Blue
        "\033[95m",  // Bright Magenta
        "\033[96m"   // Bright Cyan
    };
    static int num_colors = sizeof(colors) / sizeof(colors[0]);

    // Check if username already exists in mapping
    for (int i = 0; i < user_color_count; i++) {
        if (strcmp(user_colors[i].username, username) == 0) {
            return user_colors[i].color;
        }
    }
  
    const char *assigned_color;
    if (user_color_count < num_colors) {
        int available = num_colors - user_color_count;
        int rand_index = rand() % available;
        assigned_color = colors[rand_index];
        const char *temp = colors[rand_index];
        assigned_color = colors[user_color_count];
    } else {
        assigned_color = colors[rand() % num_colors];
    }
    strncpy(user_colors[user_color_count].username, username, sizeof(user_colors[user_color_count].username) - 1);
    user_colors[user_color_count].username[sizeof(user_colors[user_color_count].username) - 1] = '\0';
    user_colors[user_color_count].color = assigned_color;
    user_color_count++;
    return assigned_color;
}


void *send_thread(void *arg) {
    int sockfd = *(int *)arg;
    char input_buffer[INPUT_BUFFER_SIZE];
    char plaintext[PLAINTEXT_BUFFER_SIZE];

    while (fgets(input_buffer, sizeof(input_buffer), stdin) != NULL) {
        // Remove trailing newline from input_buffer if present.
        size_t len = strlen(input_buffer);
        if (len > 0 && input_buffer[len - 1] == '\n') {
            input_buffer[len - 1] = '\0';
        }
        
        if (snprintf(plaintext, sizeof(plaintext), "%s: %s\n", DISPLAY_NAME, input_buffer)
                >= (int)sizeof(plaintext)) {
            fprintf(stderr, "Message too long; it will be truncated.\n");
        }
        size_t plaintext_len = strlen(plaintext);

        // Calculate maximum ciphertext length: nonce + ciphertext + authentication tag.
        size_t max_ciphertext_len = crypto_aead_xchacha20poly1305_ietf_NPUBBYTES +
                                    plaintext_len + crypto_aead_xchacha20poly1305_ietf_ABYTES;
        unsigned char *ciphertext = malloc(max_ciphertext_len);
        if (!ciphertext) {
            perror("malloc");
            continue;
        }
        
        // Generate a random nonce.
        unsigned char nonce[crypto_aead_xchacha20poly1305_ietf_NPUBBYTES];
        randombytes_buf(nonce, sizeof(nonce));
        // Copy the nonce to the beginning of the ciphertext buffer.
        memcpy(ciphertext, nonce, crypto_aead_xchacha20poly1305_ietf_NPUBBYTES);
        
        unsigned long long ct_len = 0;
        if (crypto_aead_xchacha20poly1305_ietf_encrypt(
                ciphertext + crypto_aead_xchacha20poly1305_ietf_NPUBBYTES, &ct_len,
                (const unsigned char *)plaintext, plaintext_len,
                NULL, 0,   // No additional data.
                NULL, nonce, shared_key) != 0) {
            fprintf(stderr, "Encryption failed\n");
            free(ciphertext);
            continue;
        }
        ct_len += crypto_aead_xchacha20poly1305_ietf_NPUBBYTES;  // Total ciphertext length including nonce.
        
        size_t b64_max_len = sodium_base64_encoded_len(ct_len, sodium_base64_VARIANT_ORIGINAL);
        char *b64_encoded = malloc(b64_max_len);
        if (!b64_encoded) {
            perror("malloc");
            free(ciphertext);
            continue;
        }
        sodium_bin2base64(b64_encoded, b64_max_len, ciphertext, ct_len, sodium_base64_VARIANT_ORIGINAL);
        
        size_t b64_len = strlen(b64_encoded);
        if (send(sockfd, b64_encoded, b64_len, 0) < 0) {
            perror("send");
        }
        if (send(sockfd, "\n", 1, 0) < 0) {
            perror("send newline");
        }
        
        free(b64_encoded);
        free(ciphertext);
    }
    pthread_exit(NULL);
}


void *recv_thread(void *arg) {
    int sockfd = *(int *)arg;
    char line_buffer[LINE_BUFFER_SIZE];
    size_t line_pos = 0;
    char recv_buffer[RECV_BUFFER_SIZE];
    ssize_t n;
    
    while ((n = recv(sockfd, recv_buffer, sizeof(recv_buffer), 0)) > 0) {
        for (ssize_t i = 0; i < n; i++) {
            if (line_pos < sizeof(line_buffer) - 1) {
                line_buffer[line_pos++] = recv_buffer[i];
            }
            if (recv_buffer[i] == '\n') {
                line_buffer[line_pos] = '\0';
                // Remove trailing newline if present.
                if (line_pos > 0 && line_buffer[line_pos - 1] == '\n') {
                    line_buffer[line_pos - 1] = '\0';
                }
                
                // Base64-decode the received line.
                unsigned char decoded[4096];
                size_t decoded_len = 0;
                if (sodium_base642bin(decoded, sizeof(decoded),
                                      line_buffer, strlen(line_buffer),
                                      NULL, &decoded_len, NULL,
                                      sodium_base64_VARIANT_ORIGINAL) != 0) {
                    fprintf(stderr, "Base64 decoding failed\n");
                } else {
                    if (decoded_len < crypto_aead_xchacha20poly1305_ietf_NPUBBYTES) {
                        fprintf(stderr, "Decoded message too short\n");
                    } else {
                        unsigned char decrypted[4096];
                        unsigned long long decrypted_len = 0;
                        if (crypto_aead_xchacha20poly1305_ietf_decrypt(
                                decrypted, &decrypted_len, NULL,
                                decoded + crypto_aead_xchacha20poly1305_ietf_NPUBBYTES,
                                decoded_len - crypto_aead_xchacha20poly1305_ietf_NPUBBYTES,
                                NULL, 0,
                                decoded, shared_key) != 0) {
                            fprintf(stderr, "Decryption failed\n");
                        } else {
                            if (decrypted_len < sizeof(decrypted))
                                decrypted[decrypted_len] = '\0';
                            else
                                decrypted[sizeof(decrypted)-1] = '\0';
                            
                            // Parse the message expecting "username: message"
                            char *colon_ptr = strchr((char *)decrypted, ':');
                            if (colon_ptr != NULL) {
                                int uname_len = colon_ptr - (char *)decrypted;
                                if (uname_len > 0 && uname_len < 64) {
                                    char username[64];
                                    strncpy(username, (char *)decrypted, uname_len);
                                    username[uname_len] = '\0';
                                    const char *color = get_color_for_username(username);
                                    printf("%s%s%s%s\n", color, username, COLOR_RESET, colon_ptr);
                                } else {
                                    // If username extraction fails, print the whole message.
                                    printf("%s\n", decrypted);
                                }
                            } else {
                                printf("%s\n", decrypted);
                            }
                        }
                    }
                }
                line_pos = 0;  // Reset buffer for next line.
            }
        }
    }
    if (n < 0) {
        perror("recv");
    }
    pthread_exit(NULL);
}

int main(int argc, char *argv[]) {
    if (argc < 3) {
        fprintf(stderr, "Usage: %s <server address> <port>\n", argv[0]);
        exit(EXIT_FAILURE);
    }
    
    const char *server_addr = argv[1];
    int port = atoi(argv[2]);
    if (port <= 0) {
        fprintf(stderr, "Invalid port number\n");
        exit(EXIT_FAILURE);
    }
    
    // Seed random number generator for color assignments.
    srand((unsigned int)time(NULL));
    
    // Initialize libsodium.
    if (sodium_init() < 0) {
        fprintf(stderr, "libsodium initialization failed\n");
        exit(EXIT_FAILURE);
    }
    
    // Create a TCP socket.
    int sockfd = socket(AF_INET, SOCK_STREAM, 0);
    if (sockfd < 0) {
        perror("socket");
        exit(EXIT_FAILURE);
    }
    
    // Set up the server address structure.
    struct sockaddr_in serv_addr;
    memset(&serv_addr, 0, sizeof(serv_addr));
    serv_addr.sin_family = AF_INET;
    serv_addr.sin_port = htons(port);
    if (inet_pton(AF_INET, server_addr, &serv_addr.sin_addr) <= 0) {
        perror("inet_pton");
        close(sockfd);
        exit(EXIT_FAILURE);
    }
    
    // Connect to the server.
    if (connect(sockfd, (struct sockaddr *)&serv_addr, sizeof(serv_addr)) < 0) {
        perror("connect");
        close(sockfd);
        exit(EXIT_FAILURE);
    }
    printf("Connected to server %s:%d\n", server_addr, port);
    
    // Create threads for sending and receiving messages.
    pthread_t send_tid, recv_tid;
    if (pthread_create(&send_tid, NULL, send_thread, &sockfd) != 0) {
        perror("pthread_create send_thread");
        close(sockfd);
        exit(EXIT_FAILURE);
    }
    if (pthread_create(&recv_tid, NULL, recv_thread, &sockfd) != 0) {
        perror("pthread_create recv_thread");
        close(sockfd);
        exit(EXIT_FAILURE);
    }
    
    // Wait for both threads to finish.
    pthread_join(send_tid, NULL);
    pthread_join(recv_tid, NULL);
    
    close(sockfd);
    return 0;
}
