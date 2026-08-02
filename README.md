# mini-shadowsocks

From-scratch SOCKS5 proxy with AES-GCM encrypted tunnel and WebSocket obfuscation.

## Data Flow

```
┌─────────┐  SOCKS5 (plain)  ┌─────────────┐  encrypted frame  ┌─────────────┐  normal TLS  ┌───────────┐
│         │ ────────────────→ │             │ ────────────────→ │             │ ────────────→ │           │
│  curl   │ ←──────────────── │ enc-client  │ ←──────────────── │ enc-server  │ ←──────────── │ google.com│
│         │  SOCKS5 reply     │   (:1080)   │  encrypted reply  │   (:1809)   │              │  (:443)   │
└─────────┘                   └─────────────┘                   └─────────────┘              └───────────┘
```

```
Step 1 — SOCKS5 handshake (curl ↔ enc-client)
         curl:  "I need no-auth"
         proxy: "OK, approved"

Step 2 — CONNECT request (curl ↔ enc-client)
         curl:  "Please connect to google.com:443"

Step 3 — Encrypt & forward (enc-client → enc-server)
         enc-client: AES-GCM("google.com:443")
         frame: [2-byte length][12-byte nonce][ciphertext][16-byte tag]

Step 4 — Decrypt & dial (enc-server → google.com)
         enc-server: net.Dial("tcp", "google.com:443") → connected
         enc-server: AES-GCM("OK, connected") → enc-client

Step 5 — Bidirectional tunnel
         curl ════════════════════════════════════ google.com
                ↑                                 ↑
           encrypted by enc-client          decrypted by enc-server
           decrypted by enc-client          encrypted by enc-server
```

## Byte-level: Raw TCP vs WebSocket

Same data ("GET / HTTP/1.1") going through the tunnel:

```
Raw TCP frame:
┌──────────┬────────────────────────────────────────────────┐
│ 00 2D    │ AES-GCM(nonce=12 + ciphertext=33 + tag=16)    │
│ length   │     total: 61 bytes, no protocol header        │
└──────────┴────────────────────────────────────────────────┘

WebSocket frame:
┌────┬─────────┬───────┬────────────────────────────────────────────────┐
│ 82 │  7E 00 2D │       │ AES-GCM(nonce=12 + ciphertext=33 + tag=16)    │
│ BIN│  length   │  MASK │     payload: same 61 bytes as above            │
└────┴─────────┴───────┴────────────────────────────────────────────────┘
      frame header (4B)          payload (identical to raw TCP)
```

| | Raw TCP | WebSocket |
|---|---|---|
| Frame overhead | 2 bytes | 4 bytes |
| Protocol visible | Nothing — pure binary | Standard RFC 6455 WS frame |
| TLS compatible | Yes (just raw TLS stream) | Yes (WSS = HTTPS WebSocket) |
| Firewall behavior | May drop unknown protocols | Passes as normal web traffic |

```
Wire capture — Raw TCP:
  00 2d a6 78 54 82 62 16 28 9c 4c 4c e7 a4 41 50 ...
  ^len^ ^______________ random bytes ______________^
        No recognizable markers. Looks like noise.

Wire capture — WebSocket (no TLS):
  82 7e 00 2d a6 78 54 82 62 16 28 9c 4c 4c e7 a4 ...
  ^opcode^ ^len^ ^________random bytes________^
  Standard RFC 6455 binary frame, valid web traffic.
```

## Deployment

```
┌── your laptop ──┐          ┌── your VPS ──┐          ┌── internet ──┐
│                  │          │               │          │               │
│  curl :1080  ───── AES-GCM ──→ :8443  ─────── TLS ───→ google.com   │
│  (localhost)    │  public  │  (45.xx.xx.xx) │         │               │
│                  │ internet │               │          │               │
└──────────────────┘          └───────────────┘          └───────────────┘
     SOCKS5 plain              decrypt + dial              target never
     never leaves              to real target              sees you
     localhost
```

## Files

| File | Purpose |
|---|---|
| `crypto.go` | AES-256-GCM encrypt/decrypt (shared) |
| `socks5.go` | SOCKS5 protocol: handshake, parse target, build request (shared) |
| `enc-client.go` | Raw TCP encrypted client — SOCKS5 on :1080, custom framing |
| `enc-server.go` | Raw TCP encrypted server — decrypts frames, dials target |
| `ws-client.go` | WebSocket encrypted client — same crypto, WS transport |
| `ws-server.go` | WebSocket encrypted server — same crypto, WS transport |

## Run

```bash
# Raw TCP tunnel
go run crypto.go socks5.go enc-server.go &    # terminal 1
go run crypto.go socks5.go enc-client.go &    # terminal 2
curl --socks5 127.0.0.1:1080 https://google.com

# WebSocket tunnel  
go run crypto.go socks5.go ws-server.go &     
go run crypto.go socks5.go ws-client.go &     
curl --socks5 127.0.0.1:1080 https://google.com
```
