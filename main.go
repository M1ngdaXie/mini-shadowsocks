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
	"strconv"
)

var key = []byte("808ae593438bca380f55a2314fe39c19")

func main() {
	server, err := net.Listen("tcp", ":1808")
	if err != nil {
		log.Printf("Error listening on port 1808: %v", err)
	}
	defer server.Close()
	log.Printf("SOCKS5 proxy listening on :1808")
	for {
		conn, err := server.Accept()
		if err != nil {
			log.Printf("Error accepting connection: %v", err)
			continue
		}
		go handleConnection(conn)
	}
}

func handleConnection(conn net.Conn) {
	defer conn.Close()
	reader := bufio.NewReader(conn)

	// === 握手 ===
	buf := make([]byte, 2)
	io.ReadFull(reader, buf)
	methods := make([]byte, buf[1]) // consume all methods bytes
	io.ReadFull(reader, methods)
	conn.Write([]byte{0x05, 0x00})

	// === 解析目标 ===
	buf = make([]byte, 4)
	io.ReadFull(reader, buf)
	atyp := buf[3]

	var host string
	switch atyp {
	case 0x01: // IPv4
		ip := make([]byte, 4)
		io.ReadFull(reader, ip)
		host = fmt.Sprintf("%d.%d.%d.%d", ip[0], ip[1], ip[2], ip[3])
	case 0x03: // 域名
		var domainLen byte
		binary.Read(reader, binary.BigEndian, &domainLen)
		domain := make([]byte, domainLen)
		io.ReadFull(reader, domain)
		host = string(domain)
	default:
		log.Printf("Unsupported address type: %d", atyp)
		return
	}

	var port uint16
	binary.Read(reader, binary.BigEndian, &port)
	target := host + ":" + strconv.Itoa(int(port))

	log.Printf("Connecting to %s", target)
	remote, err := net.Dial("tcp", target)
	if err != nil {
		log.Printf("Error connecting to target: %v", err)
		return
	}
	defer remote.Close()

	// === 回复客户端：连接成功 ===
	conn.Write([]byte{0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0})

	// === 加密双向转发（本地测试：加密发出，解密收到）===
	go encryptForward(remote, conn) // 客户端 → 加密 → 目标
	decryptForward(conn, remote)    // 目标 → 解密 → 客户端
}

func encrypt(key, plaintext []byte) ([]byte, error) {
	nonce := make([]byte, 12)
	rand.Read(nonce)
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	return gcm.Seal(nonce, nonce, plaintext, nil), nil
}

func decrypt(key, data []byte) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	return gcm.Open(nil, data[:12], data[12:], nil)
}

// encryptForward: 从 src 读明文 → AES-GCM 加密 → 分帧写到 dst
func encryptForward(dst, src net.Conn) {
	buf := make([]byte, 32*1024)
	for {
		n, err := src.Read(buf)
		if err != nil {
			return
		}
		encrypted, _ := encrypt(key, buf[:n])
		log.Printf("[enc] %dB → %dB", n, len(encrypted))
		lenBuf := make([]byte, 2)
		binary.BigEndian.PutUint16(lenBuf, uint16(len(encrypted)))
		dst.Write(lenBuf)
		dst.Write(encrypted)
	}
}

// decryptForward: 从 src 读分帧密文 → 解密 → 写明文到 dst
func decryptForward(dst, src net.Conn) {
	for {
		lenBuf := make([]byte, 2)
		if _, err := io.ReadFull(src, lenBuf); err != nil {
			return
		}
		dataLen := binary.BigEndian.Uint16(lenBuf)
		data := make([]byte, dataLen)
		if _, err := io.ReadFull(src, data); err != nil {
			return
		}
		plain, err := decrypt(key, data)
		if err != nil {
			log.Printf("[dec] decrypt error: %v", err)
			return
		}
		log.Printf("[dec] %dB → %dB", dataLen, len(plain))
		dst.Write(plain)
	}
}
