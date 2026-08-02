package main

import (
	"bufio"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"strconv"
)

// SOCKS5Handshake 读握手请求 → 回复无认证
func SOCKS5Handshake(conn net.Conn) error {
	reader := bufio.NewReader(conn)
	buf := make([]byte, 2)
	if _, err := io.ReadFull(reader, buf); err != nil {
		return err
	}
	methods := make([]byte, buf[1])
	if _, err := io.ReadFull(reader, methods); err != nil {
		return err
	}
	_, err := conn.Write([]byte{0x05, 0x00})
	return err
}

// SOCKS5ParseTarget 解析 CONNECT 请求 → "host:port"
func SOCKS5ParseTarget(conn net.Conn) (string, error) {
	reader := bufio.NewReader(conn)
	buf := make([]byte, 4)
	if _, err := io.ReadFull(reader, buf); err != nil {
		return "", err
	}
	atyp := buf[3]

	var host string
	switch atyp {
	case 0x01: // IPv4
		ip := make([]byte, 4)
		if _, err := io.ReadFull(reader, ip); err != nil {
			return "", err
		}
		host = fmt.Sprintf("%d.%d.%d.%d", ip[0], ip[1], ip[2], ip[3])
	case 0x03: // 域名
		var l byte
		if err := binary.Read(reader, binary.BigEndian, &l); err != nil {
			return "", err
		}
		d := make([]byte, l)
		if _, err := io.ReadFull(reader, d); err != nil {
			return "", err
		}
		host = string(d)
	default:
		return "", fmt.Errorf("unsupported atyp: %d", atyp)
	}

	var port uint16
	if err := binary.Read(reader, binary.BigEndian, &port); err != nil {
		return "", err
	}
	return host + ":" + strconv.Itoa(int(port)), nil
}

// SOCKS5ReplySuccess 回复连接成功（10 字节固定）
func SOCKS5ReplySuccess(conn net.Conn) error {
	_, err := conn.Write([]byte{0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
	return err
}

// SOCKS5BuildRequest 构造 CONNECT 请求字节（发给远端代理）
func SOCKS5BuildRequest(atyp byte, host string, port uint16) []byte {
	var req []byte
	req = append(req, 0x05, 0x01, 0x00, atyp)
	if atyp == 0x03 {
		req = append(req, byte(len(host)))
		req = append(req, []byte(host)...)
	} else {
		var ip [4]byte
		fmt.Sscanf(host, "%d.%d.%d.%d", &ip[0], &ip[1], &ip[2], &ip[3])
		req = append(req, ip[:]...)
	}
	req = append(req, byte(port>>8), byte(port&0xff))
	return req
}

// SOCKS5ParseTargetFromBytes 从字节切片解析目标（server 端用）
func SOCKS5ParseTargetFromBytes(data []byte) (string, error) {
	atyp := data[3]
	var host string
	var offset int
	switch atyp {
	case 0x01:
		host = fmt.Sprintf("%d.%d.%d.%d", data[4], data[5], data[6], data[7])
		offset = 8
	case 0x03:
		l := data[4]
		host = string(data[5 : 5+l])
		offset = 5 + int(l)
	default:
		return "", fmt.Errorf("unsupported atyp: %d", atyp)
	}
	port := binary.BigEndian.Uint16(data[offset:])
	return host + ":" + strconv.Itoa(int(port)), nil
}
