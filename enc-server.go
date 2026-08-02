//go:build ignore

package main

import (
	"encoding/binary"
	"io"
	"log"
	"net"
)

func main() {
	ln, _ := net.Listen("tcp", ":1809")
	log.Printf("[raw-server] listening on :1809")
	for {
		conn, _ := ln.Accept()
		go func(c net.Conn) {
			defer c.Close()

			// 读分帧：[2字节长度][密文]
			lb := make([]byte, 2)
			io.ReadFull(c, lb)
			data := make([]byte, binary.BigEndian.Uint16(lb))
			io.ReadFull(c, data)

			plain, _ := decrypt(sharedKey, data)
			target, _ := SOCKS5ParseTargetFromBytes(plain)
			log.Printf("[raw-server] → %s", target)

			remote, _ := net.Dial("tcp", target)
			if remote == nil {
				return
			}
			defer remote.Close()

			// 回复确认
			encReply, _ := encrypt(sharedKey, []byte{0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
			lb2 := make([]byte, 2)
			binary.BigEndian.PutUint16(lb2, uint16(len(encReply)))
			c.Write(lb2)
			c.Write(encReply)

			go func() {
				buf := make([]byte, 32*1024)
				for {
					n, rerr := remote.Read(buf)
					if rerr != nil {
						return
					}
					enc, _ := encrypt(sharedKey, buf[:n])
					lb := make([]byte, 2)
					binary.BigEndian.PutUint16(lb, uint16(len(enc)))
					c.Write(lb)
					c.Write(enc)
				}
			}()
			for {
				lb := make([]byte, 2)
				if _, err := io.ReadFull(c, lb); err != nil {
					return
				}
				data := make([]byte, binary.BigEndian.Uint16(lb))
				io.ReadFull(c, data)
				plain, _ := decrypt(sharedKey, data)
				remote.Write(plain)
			}
		}(conn)
	}
}
