//go:build ignore

package main

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"fmt"
)

var testKey = []byte("808ae593438bca380f55a2314fe39c19")

func main() {
	plaintext := []byte("Hello, encrypted SOCKS5 tunnel!")

	encrypted, err := encrypt(testKey, plaintext)
	if err != nil {
		fmt.Println("encrypt failed:", err)
		return
	}
	fmt.Printf("plain:     %s (%d bytes)\n", plaintext, len(plaintext))
	fmt.Printf("encrypted: %x (%d bytes = %d nonce + %d cipher)\n", encrypted, len(encrypted), 12, len(encrypted)-12)

	tampered := make([]byte, len(encrypted))
	copy(tampered, encrypted)
	tampered[15] ^= 0x01
	if _, err := decrypt(testKey, tampered); err != nil {
		fmt.Printf("tampered:  %v ✅\n", err)
	}

	decrypted, err := decrypt(testKey, encrypted)
	if err != nil {
		fmt.Println("decrypt failed:", err)
		return
	}
	if string(decrypted) == string(plaintext) {
		fmt.Printf("decrypted: %s ✅\n", decrypted)
	}

	randData := make([]byte, 4096)
	rand.Read(randData)
	enc2, _ := encrypt(testKey, randData)
	dec2, _ := decrypt(testKey, enc2)
	match := true
	for i := range randData {
		if randData[i] != dec2[i] {
			match = false
			break
		}
	}
	if match {
		fmt.Println("4KB random round-trip ✅")
	}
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
