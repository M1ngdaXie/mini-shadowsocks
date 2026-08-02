//go:build ignore

package main

import (
	"log"
	"net"
	"net/url"
	"strconv"

	"github.com/gorilla/websocket"
)

func main() {
	ln, _ := net.Listen("tcp", ":1080")
	log.Printf("[ws-client] SOCKS5 on :1080 → ws://127.0.0.1:1809/tunnel")
	for {
		conn, _ := ln.Accept()
		go func(c net.Conn) {
			defer c.Close()
			SOCKS5Handshake(c)
			target, _ := SOCKS5ParseTarget(c)
			log.Printf("[ws-client] → %s", target)
			SOCKS5ReplySuccess(c)

			u, _ := url.Parse("ws://127.0.0.1:1809/tunnel")
			ws, _, _ := websocket.DefaultDialer.Dial(u.String(), nil)
			defer ws.Close()

			host, portStr, _ := net.SplitHostPort(target)
			port, _ := strconv.Atoi(portStr)
			enc, _ := encrypt(sharedKey, SOCKS5BuildRequest(0x03, host, uint16(port)))
			ws.WriteMessage(websocket.BinaryMessage, enc)
			ws.ReadMessage()

			log.Printf("[ws-client] connected")

			go func() {
				buf := make([]byte, 32*1024)
				for {
					n, rerr := c.Read(buf)
					if rerr != nil {
						return
					}
					enc, _ := encrypt(sharedKey, buf[:n])
					ws.WriteMessage(websocket.BinaryMessage, enc)
				}
			}()
			for {
				_, data, rerr := ws.ReadMessage()
				if rerr != nil {
					return
				}
				plain, _ := decrypt(sharedKey, data)
				c.Write(plain)
			}
		}(conn)
	}
}
