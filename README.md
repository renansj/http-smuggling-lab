# HTTP Request Smuggling Lab

Lab didático para estudo de HTTP Request Smuggling (variante TE.CL).

Contém um servidor HTTP backend vulnerável escrito em C que prioriza `Content-Length` sobre `Transfer-Encoding` (violando a RFC 7230 §3.3.3), um proxy RFC-compliant que prioriza `Transfer-Encoding`, e exploits em Python que demonstram o desync.

## O que é HTTP Request Smuggling?

Quando um proxy e um backend discordam sobre onde uma requisição HTTP termina e a próxima começa, um atacante pode "contrabandear" uma requisição dentro de outra. O proxy vê uma requisição, o backend vê duas.

Neste lab:
- **Proxy** → prioriza `Transfer-Encoding: chunked` (comportamento correto)
- **Backend** → prioriza `Content-Length` (comportamento incorreto, mas comum em implementações legadas)

Essa discordância permite que o atacante injete requisições arbitrárias no backend.

## Estrutura

```
backend.c        — Servidor HTTP vulnerável (prioriza CL sobre TE)
proxy.c          — Proxy HTTP RFC-compliant (prioriza TE sobre CL)
smuggle_demo.py  — Demonstração direta contra o backend (3 cenários)
smuggle_tecl.py  — Exploit via proxy
```

## Compilar

```bash
gcc -o backend backend.c -lpthread
gcc -o proxy proxy.c -lpthread
```

## Rodar

Terminal 1 — backend:
```bash
./backend 9090
```

Terminal 2 — proxy:
```bash
./proxy 8080 9090
```

## Explorar

Direto no backend (demonstra o conceito puro):
```bash
python3 smuggle_demo.py 127.0.0.1 9090
```

Via proxy (cenário realista):
```bash
python3 smuggle_tecl.py 127.0.0.1 8080
```

## Output esperado

```
============================================================
[DEMO 2] Request Smuggling — 1 envio, 2 requisições no backend
============================================================
  Content-Length: 4 (backend le so isso)
  Body real:     51 bytes
  Excedente:     47 bytes → GET /admin

  Respostas recebidas: 3

  [1] HTTP/1.1 200 OK
      Bem-vindo ao backend.

  [2] HTTP/1.1 200 OK
      === PAINEL ADMIN ===
      Acesso administrativo concedido.

  [3] HTTP/1.1 404 Not Found
      Nao encontrado.

  [+] SMUGGLING CONFIRMADO — backend processou GET /admin
```

Uma única requisição POST resultou em acesso ao `/admin` — o backend interpretou os bytes excedentes como uma segunda requisição independente.

## Como funciona o bug

No `backend.c`, a função `parse_request` tem este trecho:

```c
if (req->content_length >= 0) {
    // PRIORIZA CL — mesmo quando TE:chunked está presente
    memcpy(req->body, raw + header_len, req->content_length);
    return header_len + req->content_length;
}
```

Quando ambos `Content-Length` e `Transfer-Encoding` estão presentes, o backend usa `Content-Length` para determinar quantos bytes são body. O proxy, seguindo a RFC, usa `Transfer-Encoding` e encaminha mais bytes. Os bytes excedentes ficam no buffer do backend e são parseados como uma nova requisição.

## Referências

- [HTTP Desync Attacks](https://portswigger.net/research/http-desync-attacks-smashing-into-the-cell-next-door) — James Kettle, 2019
- [Smashing the State Machine](https://portswigger.net/research/smashing-the-state-machine) — James Kettle, 2023
- [RFC 7230 §3.3.3](https://tools.ietf.org/html/rfc7230#section-3.3.3)

## Aviso

Código propositalmente vulnerável para fins educacionais. Não usar em produção.
