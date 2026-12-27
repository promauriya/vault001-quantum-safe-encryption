// Package vault001 encrypts files with AES-256-GCM and a random 256-bit key.
// It uses only the Go standard library (Go 1.24+). Format: see SPEC.md
package vault001

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha512"
	"crypto/subtle"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"strings"
)

const (
	magic      = "VAULT001"
	info       = "vault.mjs v1"
	keyPrefix  = "vault-key-1:"
	tagSize    = 16
	chunkSize  = 1048576
	headerSize = 72
)

var (
	ErrKey     = errors.New("This is not a valid key.")
	ErrFormat  = errors.New("This is not a Vault001 file.")
	ErrWrong   = errors.New("Wrong key, or the file is damaged.")
	ErrAltered = errors.New("The file was damaged or altered.")
	ErrTooBig  = errors.New("The file is too large.")
)

// GenerateKey returns a new random key as text. Store it safely: it cannot be recovered.
func GenerateKey() (string, error) {
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		return "", err
	}
	return keyPrefix + hex.EncodeToString(raw), nil
}

func parseKey(text string) ([]byte, error) {
	h, ok := strings.CutPrefix(strings.TrimSpace(text), keyPrefix)
	raw, err := hex.DecodeString(h)
	if !ok || err != nil || len(raw) != 32 || h != strings.ToLower(h) {
		return nil, ErrKey
	}
	return raw, nil
}

func derive(master, salt []byte) (cipher.AEAD, []byte, error) {
	out, err := hkdf.Key(sha512.New, master, salt, info, 64)
	if err != nil {
		return nil, nil, err
	}
	block, err := aes.NewCipher(out[:32])
	if err != nil {
		return nil, nil, err
	}
	aead, err := cipher.NewGCM(block)
	return aead, out[32:], err
}

func nonce(index uint64, last bool) []byte {
	n := make([]byte, 12)
	binary.BigEndian.PutUint32(n[7:], uint32(index))
	if last {
		n[11] = 1
	}
	return n
}

func read(r io.Reader, size int) ([]byte, error) {
	buf := make([]byte, size)
	n, err := io.ReadFull(r, buf)
	if err == io.EOF || err == io.ErrUnexpectedEOF {
		err = nil
	}
	return buf[:n], err
}

// Empty input still produces one (empty) block, marked as the last.
func eachBlock(r io.Reader, size int, fn func(block []byte, index uint64, last bool) error) error {
	current, err := read(r, size)
	for i := uint64(0); err == nil; i++ {
		if i > math.MaxUint32 {
			return ErrTooBig
		}
		var next []byte
		if len(current) == size {
			if next, err = read(r, size); err != nil {
				return err
			}
		}
		if err = fn(current, i, len(next) == 0); err != nil || len(next) == 0 {
			return err
		}
		current = next
	}
	return err
}

func encryptStream(key string, r io.Reader, w io.Writer) error {
	master, err := parseKey(key)
	if err != nil {
		return err
	}
	salt := make([]byte, 32)
	if _, err = rand.Read(salt); err != nil {
		return err
	}
	aead, check, err := derive(master, salt)
	if err != nil {
		return err
	}
	header := append(append([]byte(magic), salt...), check...)
	if _, err = w.Write(header); err != nil {
		return err
	}
	return eachBlock(r, chunkSize, func(block []byte, i uint64, last bool) error {
		_, err := w.Write(aead.Seal(nil, nonce(i, last), block, header))
		return err
	})
}

func decryptStream(key string, r io.Reader, w io.Writer) error {
	master, err := parseKey(key)
	if err != nil {
		return err
	}
	header, err := read(r, headerSize)
	if err != nil {
		return err
	}
	if len(header) < headerSize || string(header[:8]) != magic {
		return ErrFormat
	}
	aead, check, err := derive(master, header[8:40])
	if err != nil {
		return err
	}
	if subtle.ConstantTimeCompare(check, header[40:]) != 1 {
		return ErrWrong
	}
	return eachBlock(r, chunkSize+tagSize, func(block []byte, i uint64, last bool) error {
		plain, err := aead.Open(nil, nonce(i, last), block, header)
		if err != nil {
			return ErrAltered
		}
		_, err = w.Write(plain)
		return err
	})
}

// Encrypt encrypts data held in memory.
func Encrypt(key string, data []byte) ([]byte, error) {
	var out bytes.Buffer
	if err := encryptStream(key, bytes.NewReader(data), &out); err != nil {
		return nil, err
	}
	return out.Bytes(), nil
}

// Decrypt decrypts data held in memory. It fails if the key is wrong or the data was altered.
func Decrypt(key string, data []byte) ([]byte, error) {
	var out bytes.Buffer
	if err := decryptStream(key, bytes.NewReader(data), &out); err != nil {
		return nil, err
	}
	return out.Bytes(), nil
}

// The output gets its real name only after everything has succeeded.
func onFiles(run func(string, io.Reader, io.Writer) error, key, input, output string) (err error) {
	if _, e := os.Lstat(output); e == nil {
		return fmt.Errorf("%s already exists.", output)
	}
	src, err := os.Open(input)
	if err != nil {
		return err
	}
	defer src.Close()
	suffix := make([]byte, 6)
	if _, err = rand.Read(suffix); err != nil {
		return err
	}
	temp := output + "." + hex.EncodeToString(suffix) + ".tmp"
	dst, err := os.OpenFile(temp, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		return err
	}
	defer func() {
		if err != nil {
			os.Remove(temp)
		}
	}()
	if err = run(key, src, dst); err == nil {
		err = dst.Sync()
	}
	if e := dst.Close(); err == nil {
		err = e
	}
	if err != nil {
		return err
	}
	return os.Rename(temp, output)
}

// EncryptFile encrypts a file of any size in constant memory. It never overwrites.
func EncryptFile(key, input, output string) error {
	return onFiles(encryptStream, key, input, output)
}

// DecryptFile decrypts a file. The output appears only if every check passes.
func DecryptFile(key, input, output string) error {
	return onFiles(decryptStream, key, input, output)
}
