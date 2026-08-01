//go:build ignore

package main

import (
	"bufio"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/binary"
	"fmt"
	"io"
	"log"
	"net"

	"encoding/hex"
	"strconv"
)

var sharedKey, _ = hex.DecodeString("808ae593438bca380f55a2314fe39c19808ae593438bca380f55a2314fe39c19")

func main() {
	ln, _ := net.Listen("tcp", ":1080")
	log.Printf("[client] SOCKS5 on :1080 → :1809")
	for {
		conn, _ := ln.Accept()
		go handleClient(conn)
	}
}

func handleClient(conn net.Conn) {
	defer conn.Close()
	reader := bufio.NewReader(conn)

	// SOCKS5 握手
	buf := make([]byte, 2)
	io.ReadFull(reader, buf)
	methods := make([]byte, buf[1])
	io.ReadFull(reader, methods)
	conn.Write([]byte{0x05, 0x00})

	// 解析目标地址
	buf = make([]byte, 4)
	io.ReadFull(reader, buf)
	atyp := buf[3]

	var host string
	switch atyp {
	case 0x01:
		ip := make([]byte, 4)
		io.ReadFull(reader, ip)
		host = fmt.Sprintf("%d.%d.%d.%d", ip[0], ip[1], ip[2], ip[3])
	case 0x03:
		var l byte
		binary.Read(reader, binary.BigEndian, &l)
		d := make([]byte, l)
		io.ReadFull(reader, d)
		host = string(d)
	default:
		return
	}
	var port uint16
	binary.Read(reader, binary.BigEndian, &port)
	target := host + ":" + strconv.Itoa(int(port))
	log.Printf("[client] → %s", target)

	// 回复 curl：连接成功
	conn.Write([]byte{0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0})

	// 连接 VPS
	server, err := net.Dial("tcp", "127.0.0.1:1809")
	if err != nil {
		log.Printf("[client] dial server: %v", err)
		return
	}
	defer server.Close()

	// 加密发送 SOCKS5 请求
	var req []byte
	req = append(req, 0x05, 0x01, 0x00, atyp)
	if atyp == 0x03 {
		req = append(req, byte(len(host)))
		req = append(req, []byte(host)...)
	} else {
		// IPv4: host already formatted
		var ip [4]byte
		fmt.Sscanf(host, "%d.%d.%d.%d", &ip[0], &ip[1], &ip[2], &ip[3])
		req = append(req, ip[:]...)
	}
	req = append(req, byte(port>>8), byte(port&0xff))

	encrypted, _ := encrypt(sharedKey, req)
	lb := make([]byte, 2)
	binary.BigEndian.PutUint16(lb, uint16(len(encrypted)))
	server.Write(lb)
	server.Write(encrypted)

	// 等 VPS 回复确认
	lb = make([]byte, 2)
	io.ReadFull(server, lb)
	repData := make([]byte, binary.BigEndian.Uint16(lb))
	io.ReadFull(server, repData)
	decrypt(sharedKey, repData) // discard, just confirm connection

	log.Printf("[client] connected, forwarding")
	// 双向加密转发
	go func() {
		buf := make([]byte, 32*1024)
		for {
			n, err := conn.Read(buf)
			if err != nil {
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
		conn.Write(plain)
	}
}

func encrypt(key, plaintext []byte) ([]byte, error) {
	nonce := make([]byte, 12)
	rand.Read(nonce)
	block, _ := aes.NewCipher(key)
	gcm, _ := cipher.NewGCM(block)
	return gcm.Seal(nonce, nonce, plaintext, nil), nil
}

func decrypt(key, data []byte) ([]byte, error) {
	block, _ := aes.NewCipher(key)
	gcm, _ := cipher.NewGCM(block)
	return gcm.Open(nil, data[:12], data[12:], nil)
}
