//go:build ignore

package main

import (
	"encoding/binary"
	"fmt"
	"io"
	"log"
	"net"

	"encoding/hex"
	"strconv"

	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
)

var sharedKey, _ = hex.DecodeString("808ae593438bca380f55a2314fe39c19808ae593438bca380f55a2314fe39c19")

func main() {
	ln, _ := net.Listen("tcp", ":1809")
	log.Printf("[server] listening on :1809")
	for {
		conn, _ := ln.Accept()
		go handleServer(conn)
	}
}

func handleServer(conn net.Conn) {
	defer conn.Close()

	// 解密 SOCKS5 请求
	lb := make([]byte, 2)
	io.ReadFull(conn, lb)
	data := make([]byte, binary.BigEndian.Uint16(lb))
	io.ReadFull(conn, data)
	socksReq, err := decrypt(sharedKey, data)
	if err != nil {
		log.Printf("[server] decrypt error: %v", err)
		return
	}

	// 解析目标
	atyp := socksReq[3]
	var host string
	var offset int
	switch atyp {
	case 0x01:
		host = fmt.Sprintf("%d.%d.%d.%d", socksReq[4], socksReq[5], socksReq[6], socksReq[7])
		offset = 8
	case 0x03:
		domainLen := socksReq[4]
		host = string(socksReq[5 : 5+domainLen])
		offset = 5 + int(domainLen)
	default:
		return
	}
	port := binary.BigEndian.Uint16(socksReq[offset:])
	target := host + ":" + strconv.Itoa(int(port))
	log.Printf("[server] → %s", target)

	remote, err := net.Dial("tcp", target)
	if err != nil {
		log.Printf("[server] dial error: %v", err)
		return
	}
	defer remote.Close()

	// 回复确认（SOCKS5 格式，加密）
	reply := []byte{0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0}
	encReply, _ := encrypt(sharedKey, reply)
	lb2 := make([]byte, 2)
	binary.BigEndian.PutUint16(lb2, uint16(len(encReply)))
	conn.Write(lb2)
	conn.Write(encReply)

	// 双向转发
	go func() {
		buf := make([]byte, 32*1024)
		for {
			n, err := remote.Read(buf)
			if err != nil {
				return
			}
			enc, _ := encrypt(sharedKey, buf[:n])
			lb := make([]byte, 2)
			binary.BigEndian.PutUint16(lb, uint16(len(enc)))
			conn.Write(lb)
			conn.Write(enc)
		}
	}()
	for {
		lb := make([]byte, 2)
		if _, err := io.ReadFull(conn, lb); err != nil {
			return
		}
		data := make([]byte, binary.BigEndian.Uint16(lb))
		io.ReadFull(conn, data)
		plain, _ := decrypt(sharedKey, data)
		remote.Write(plain)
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
