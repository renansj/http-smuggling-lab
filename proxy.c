/*
 * proxy.c — Proxy HTTP que prioriza Transfer-Encoding (RFC 7230 compliant)
 *
 * Quando combinado com backend.c (que prioriza Content-Length),
 * a discordância permite HTTP request smuggling (TE.CL).
 *
 * Compilar: gcc -o proxy proxy.c -lpthread
 * Uso:      ./proxy <porta_listen> <porta_backend>
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <pthread.h>
#include <arpa/inet.h>

#define MAX_BUF 16384

/* Encontra o fim de um body chunked. Retorna tamanho total ou -1 se incompleto. */
int find_chunked_end(const char *data, int len) {
    const char *p = data;
    const char *end = data + len;

    while (p < end) {
        char *crlf = strstr(p, "\r\n");
        if (!crlf) return -1;

        int chunk_size = (int)strtol(p, NULL, 16);
        p = crlf + 2;

        if (chunk_size == 0) {
            if (p + 2 <= end && p[0] == '\r' && p[1] == '\n')
                return (p + 2) - data;
            return -1;
        }

        p += chunk_size;
        if (p + 2 > end) return -1;
        p += 2;
    }
    return -1;
}

/* Determina tamanho do body priorizando Transfer-Encoding (RFC compliant). */
int get_body_length(const char *headers, int header_len,
                    const char *body, int body_available, int *chunked) {
    *chunked = 0;

    const char *te = strcasestr(headers, "Transfer-Encoding:");
    if (te && te < headers + header_len) {
        const char *val = te + 18;
        while (*val == ' ') val++;
        if (strncasecmp(val, "chunked", 7) == 0) {
            *chunked = 1;
            return find_chunked_end(body, body_available);
        }
    }

    const char *cl = strcasestr(headers, "Content-Length:");
    if (cl && cl < headers + header_len)
        return atoi(cl + 15);

    return 0;
}

int connect_backend(int port) {
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in addr = {
        .sin_family = AF_INET,
        .sin_port = htons(port)
    };
    inet_pton(AF_INET, "127.0.0.1", &addr.sin_addr);

    if (connect(fd, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
        close(fd);
        return -1;
    }
    return fd;
}

void *handle_client(void *arg) {
    int client_fd = ((int *)arg)[0];
    int backend_port = ((int *)arg)[1];
    free(arg);

    int backend_fd = connect_backend(backend_port);
    if (backend_fd < 0) {
        write(client_fd, "HTTP/1.1 502 Bad Gateway\r\n\r\n", 28);
        close(client_fd);
        return NULL;
    }

    char buf[MAX_BUF];
    int buf_used = 0;

    while (1) {
        int n = read(client_fd, buf + buf_used, sizeof(buf) - buf_used - 1);
        if (n <= 0) break;
        buf_used += n;
        buf[buf_used] = '\0';

        char *header_end = strstr(buf, "\r\n\r\n");
        if (!header_end) continue;

        int header_len = (header_end - buf) + 4;
        int body_available = buf_used - header_len;

        int chunked = 0;
        int body_len = get_body_length(buf, header_len,
                                       buf + header_len, body_available, &chunked);
        if (body_len < 0 || body_available < body_len) continue;

        int total = header_len + body_len;
        printf("[PROXY] Encaminhando %d bytes (chunked=%d)\n", total, chunked);

        /* Encaminha ao backend — headers originais preservados */
        write(backend_fd, buf, total);

        char resp[MAX_BUF];
        int resp_len = read(backend_fd, resp, sizeof(resp) - 1);
        if (resp_len > 0)
            write(client_fd, resp, resp_len);

        int remaining = buf_used - total;
        if (remaining > 0) memmove(buf, buf + total, remaining);
        buf_used = remaining;
    }

    close(backend_fd);
    close(client_fd);
    return NULL;
}

int main(int argc, char *argv[]) {
    setbuf(stdout, NULL);
    if (argc < 3) {
        fprintf(stderr, "Uso: %s <porta_proxy> <porta_backend>\n", argv[0]);
        return 1;
    }

    int listen_port = atoi(argv[1]);
    int backend_port = atoi(argv[2]);

    int fd = socket(AF_INET, SOCK_STREAM, 0);
    int opt = 1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));

    struct sockaddr_in addr = {
        .sin_family = AF_INET,
        .sin_addr.s_addr = INADDR_ANY,
        .sin_port = htons(listen_port)
    };

    if (bind(fd, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
        perror("bind");
        return 1;
    }

    listen(fd, 128);
    printf("[PROXY] Porta %d → backend 127.0.0.1:%d\n", listen_port, backend_port);

    while (1) {
        int *args = malloc(sizeof(int) * 2);
        args[0] = accept(fd, NULL, NULL);
        args[1] = backend_port;
        if (args[0] < 0) { free(args); continue; }
        pthread_t tid;
        pthread_create(&tid, NULL, handle_client, args);
        pthread_detach(tid);
    }
}
