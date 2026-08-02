//go:build ignore

package main

import (
	"encoding/binary"
	"io"
	"log"
	"net"
	"strconv"
)

func main() {
	ln, _ := net.Listen("tcp", ":1080")
	log.Printf("[raw-client] SOCKS5 on :1080 → :1809")
	for {
		conn, _ := ln.Accept()
		go func(c net.Conn) {
			defer c.Close()
			SOCKS5Handshake(c)
			target, _ := SOCKS5ParseTarget(c)
			log.Printf("[raw-client] → %s", target)
			SOCKS5ReplySuccess(c)

			server, _ := net.Dial("tcp", "127.0.0.1:1809")
			defer server.Close()

			host, portStr, _ := net.SplitHostPort(target)
			port, _ := strconv.Atoi(portStr)
			enc, _ := encrypt(sharedKey, SOCKS5BuildRequest(0x03, host, uint16(port)))

			// 分帧发送
			lb := make([]byte, 2)
			binary.BigEndian.PutUint16(lb, uint16(len(enc)))
			server.Write(lb)
			server.Write(enc)

			// 等确认
			lb = make([]byte, 2)
			io.ReadFull(server, lb)
			rdata := make([]byte, binary.BigEndian.Uint16(lb))
			io.ReadFull(server, rdata)

			log.Printf("[raw-client] connected")

			go func() {
				buf := make([]byte, 32*1024)
				for {
					n, rerr := c.Read(buf)
					if rerr != nil {
						return
					}
					enc, _ := encrypt(sharedKey, buf[:n])
					lb := make([]byte, 2)
					binary.BigEndian.PutUint16(lb, uint16(len(enc)))
					server.Write(lb)
					server.Write(enc)
				}
			}()
			for {
				lb := make([]byte, 2)
				if _, err := io.ReadFull(server, lb); err != nil {
					return
				}
				data := make([]byte, binary.BigEndian.Uint16(lb))
				io.ReadFull(server, data)
				plain, _ := decrypt(sharedKey, data)
				c.Write(plain)
			}
		}(conn)
	}
}
