package attest

import (
	"bytes"
	"encoding/binary"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestRequestDiskRoundTrip(t *testing.T) {
	request := Request{
		Nonce:    bytes.Repeat([]byte{0x5a}, 32),
		KeyHash:  bytes.Repeat([]byte{0x01}, KeyHashSize),
		UserData: []byte("user data"),
	}
	path := filepath.Join(t.TempDir(), "request.img")
	if err := WriteRequestDisk(path, request); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(path)
	if err != nil || info.Size() != RequestDiskSize {
		t.Fatalf("request disk size = %v, %v", info, err)
	}
	if !IsRequestDisk(path) {
		t.Fatal("request disk was not recognised")
	}
	read, err := ReadRequest(path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(read.Nonce, request.Nonce) || !bytes.Equal(read.KeyHash, request.KeyHash) || !bytes.Equal(read.UserData, request.UserData) {
		t.Fatalf("request = %#v", read)
	}

	minimal := Request{Nonce: request.Nonce}
	image, err := EncodeRequest(minimal)
	if err != nil {
		t.Fatal(err)
	}
	decoded, err := DecodeRequest(bytes.NewReader(image))
	if err != nil || len(decoded.KeyHash) != 0 || len(decoded.UserData) != 0 {
		t.Fatalf("minimal request = %#v, %v", decoded, err)
	}
}

func TestRequestDiskRejectsMalformedInput(t *testing.T) {
	nonce := bytes.Repeat([]byte{0x5a}, 32)
	if _, err := EncodeRequest(Request{Nonce: []byte{1}}); err == nil {
		t.Fatal("short nonce was encoded")
	}
	if _, err := EncodeRequest(Request{Nonce: nonce, UserData: make([]byte, maxUserDataSize+1)}); err == nil {
		t.Fatal("oversized user data was encoded")
	}
	frame := func(body string, size uint32) []byte {
		data := []byte(RequestMagic)
		var length [4]byte
		binary.BigEndian.PutUint32(length[:], size)
		return append(append(data, length[:]...), body...)
	}
	for name, image := range map[string][]byte{
		"empty":         nil,
		"other disk":    bytes.Repeat([]byte{0}, 4096),
		"zero length":   frame("", 0),
		"huge length":   frame("{}", RequestDiskSize),
		"truncated":     frame(`{"nonce":"`, 200),
		"not json":      frame("nonce", 5),
		"unknown field": frame(`{"nonce":"00","other":1}`, 24),
		"bad nonce":     frame(`{"nonce":"zz"}`, 14),
		"short nonce":   frame(`{"nonce":"00"}`, 14),
		"bad key hash":  frame(`{"nonce":"`+strings.Repeat("5a", 32)+`","keyHash":"0102"}`, 91),
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := DecodeRequest(bytes.NewReader(image)); err == nil {
				t.Fatal("malformed request was accepted")
			}
		})
	}
	other := filepath.Join(t.TempDir(), "other.img")
	if err := os.WriteFile(other, bytes.Repeat([]byte{0}, 4096), 0644); err != nil {
		t.Fatal(err)
	}
	if IsRequestDisk(other) || IsRequestDisk(filepath.Join(t.TempDir(), "missing")) {
		t.Fatal("a file without the magic was recognised as a request disk")
	}
}
