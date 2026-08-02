//go:build ignore

package main

import (
	"log"
	"net"
	"net/http"

	"github.com/gorilla/websocket"
)

var upgrader = websocket.Upgrader{CheckOrigin: func(r *http.Request) bool { return true }}

func main() {
	http.HandleFunc("/tunnel", func(w http.ResponseWriter, r *http.Request) {
		conn, _ := upgrader.Upgrade(w, r, nil)
		if conn == nil {
			return
		}
		defer conn.Close()

		_, data, _ := conn.ReadMessage()
		plain, _ := decrypt(sharedKey, data)
		target, _ := SOCKS5ParseTargetFromBytes(plain)
		log.Printf("[ws-server] → %s", target)

		remote, _ := net.Dial("tcp", target)
		if remote == nil {
			return
		}
		defer remote.Close()

		encReply, _ := encrypt(sharedKey, []byte{0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		conn.WriteMessage(websocket.BinaryMessage, encReply)

		go func() {
			buf := make([]byte, 32*1024)
			for {
				n, rerr := remote.Read(buf)
				if rerr != nil {
					return
				}
				enc, _ := encrypt(sharedKey, buf[:n])
				conn.WriteMessage(websocket.BinaryMessage, enc)
			}
		}()
		for {
			_, data, rerr := conn.ReadMessage()
			if rerr != nil {
				return
			}
			plain, _ := decrypt(sharedKey, data)
			remote.Write(plain)
		}
	})
	log.Printf("[ws-server] listening on :1809")
	log.Fatal(http.ListenAndServe(":1809", nil))
}
