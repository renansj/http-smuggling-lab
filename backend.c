/*
 * backend.c — Servidor HTTP backend vulnerável a request smuggling (TE.CL)
 *
 * Prioriza Content-Length quando ambos CL e TE estão presentes,
 * violando a RFC 7230 §3.3.3. Isso cria desync com proxies que
 * priorizam Transfer-Encoding.
 *
 * Compilar: gcc -o backend backend.c -lpthread
 * Uso:      ./backend <porta>
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <pthread.h>
#include <arpa/inet.h>
#include <time.h>

#define MAX_REQUEST 8192

typedef struct {
    char method[16];
    char path[256];
    int  content_length;
    int  has_transfer_encoding;
    char body[MAX_REQUEST];
    int  body_len;
} http_request_t;

/* Parseia requisição HTTP. Retorna bytes consumidos ou -1 se incompleta. */
int parse_request(const char *raw, int raw_len, http_request_t *req) {
    memset(req, 0, sizeof(*req));
    req->content_length = -1;

    const char *header_end = strstr(raw, "\r\n\r\n");
    if (!header_end) return -1;

    int header_len = (header_end - raw) + 4;
    sscanf(raw, "%15s %255s", req->method, req->path);

    /* Extrair Content-Length e Transfer-Encoding */
    const char *line = strstr(raw, "\r\n") + 2;
    while (line < header_end) {
        const char *next = strstr(line, "\r\n");
        if (!next) break;

        if (strncasecmp(line, "Content-Length:", 15) == 0)
            req->content_length = atoi(line + 15);

        if (strncasecmp(line, "Transfer-Encoding:", 18) == 0) {
            const char *val = line + 18;
            while (*val == ' ') val++;
            if (strncasecmp(val, "chunked", 7) == 0)
                req->has_transfer_encoding = 1;
        }
        line = next + 2;
    }

    /*
     * BUG INTENCIONAL: prioriza Content-Length sobre Transfer-Encoding.
     * Um proxy RFC-compliant na frente vai usar TE para delimitar o body,
     * encaminhando mais bytes do que este backend consome. Os bytes
     * excedentes ficam no buffer e viram a próxima requisição — smuggling.
     */
    if (req->content_length >= 0) {
        int available = raw_len - header_len;
        int to_read = req->content_length < available ? req->content_length : available;
        if (to_read > (int)sizeof(req->body) - 1) to_read = sizeof(req->body) - 1;
        memcpy(req->body, raw + header_len, to_read);
        req->body_len = to_read;
        return header_len + req->content_length;
    }

    if (req->has_transfer_encoding) {
        const char *p = raw + header_len;
        int total = 0;
        while (1) {
            int chunk_size = (int)strtol(p, NULL, 16);
            if (chunk_size == 0) break;
            p = strstr(p, "\r\n") + 2;
            if (total + chunk_size < (int)sizeof(req->body)) {
                memcpy(req->body + total, p, chunk_size);
                total += chunk_size;
            }
            p += chunk_size + 2;
        }
        req->body_len = total;
        const char *end = strstr(p, "\r\n");
        return (end + 2) - raw;
    }

    return header_len;
}

void send_response(int fd, int status, const char *text, const char *body) {
    char resp[4096];
    time_t now = time(NULL);
    struct tm *tm = gmtime(&now);
    char date[64];
    strftime(date, sizeof(date), "%a, %d %b %Y %H:%M:%S GMT", tm);

    int len = snprintf(resp, sizeof(resp),
        "HTTP/1.1 %d %s\r\n"
        "Server: VulnBackend/1.0\r\n"
        "Date: %s\r\n"
        "Content-Type: text/plain\r\n"
        "Content-Length: %zu\r\n"
        "Connection: keep-alive\r\n"
        "\r\n%s",
        status, text, date, strlen(body), body);
    write(fd, resp, len);
}

void *handle_connection(void *arg) {
    int fd = *(int *)arg;
    free(arg);

    char buf[MAX_REQUEST];
    int buf_used = 0;

    while (1) {
        int n = read(fd, buf + buf_used, sizeof(buf) - buf_used - 1);
        if (n <= 0) break;
        buf_used += n;
        buf[buf_used] = '\0';

        while (buf_used > 0) {
            http_request_t req;
            int consumed = parse_request(buf, buf_used, &req);
            if (consumed <= 0) break;

            printf("[BACKEND] %s %s (CL=%d, TE=%s, body=%d bytes)\n",
                   req.method, req.path, req.content_length,
                   req.has_transfer_encoding ? "chunked" : "none",
                   req.body_len);

            if (strcmp(req.path, "/admin") == 0)
                send_response(fd, 200, "OK",
                    "=== PAINEL ADMIN ===\nAcesso administrativo concedido.\n");
            else if (strcmp(req.path, "/user") == 0)
                send_response(fd, 200, "OK", "Perfil do usuario.\n");
            else if (strcmp(req.path, "/") == 0)
                send_response(fd, 200, "OK", "Bem-vindo ao backend.\n");
            else
                send_response(fd, 404, "Not Found", "Nao encontrado.\n");

            int remaining = buf_used - consumed;
            if (remaining > 0) memmove(buf, buf + consumed, remaining);
            buf_used = remaining;
        }
    }

    close(fd);
    return NULL;
}

int main(int argc, char *argv[]) {
    setbuf(stdout, NULL);
    if (argc < 2) {
        fprintf(stderr, "Uso: %s <porta>\n", argv[0]);
        return 1;
    }

    int port = atoi(argv[1]);
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    int opt = 1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &opt, sizeof(opt));

    struct sockaddr_in addr = {
        .sin_family = AF_INET,
        .sin_addr.s_addr = INADDR_ANY,
        .sin_port = htons(port)
    };

    if (bind(fd, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
        perror("bind");
        return 1;
    }

    listen(fd, 128);
    printf("[BACKEND] Porta %d — vulneravel a TE.CL desync\n", port);

    while (1) {
        int *client = malloc(sizeof(int));
        *client = accept(fd, NULL, NULL);
        if (*client < 0) { free(client); continue; }
        pthread_t tid;
        pthread_create(&tid, NULL, handle_connection, client);
        pthread_detach(tid);
    }
}
