package main

import (
	"errors"
	"fmt"
	"os"
	"strings"

	vault001 "github.com/promauriya/vault001-quantum-safe-encryption/go"
)

func run(a []string) error {
	if len(a) == 2 && a[0] == "keygen" {
		key, err := vault001.GenerateKey()
		if err != nil {
			return err
		}
		f, err := os.OpenFile(a[1], os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
		if err != nil {
			return err
		}
		if _, err = fmt.Fprintln(f, key); err != nil {
			f.Close()
			return err
		}
		if err = f.Close(); err == nil {
			fmt.Printf("Key saved to %s. Back it up: without it, your files cannot be recovered.\n", a[1])
		}
		return err
	}
	if (len(a) == 3 || len(a) == 4) && (a[0] == "encrypt" || a[0] == "decrypt") {
		key, err := os.ReadFile(a[1])
		if err != nil {
			return err
		}
		if a[0] == "encrypt" {
			out := a[2] + ".vault"
			if len(a) == 4 {
				out = a[3]
			}
			return vault001.EncryptFile(string(key), a[2], out)
		}
		out, ok := strings.CutSuffix(a[2], ".vault")
		if !ok {
			out += ".decrypted"
		}
		if len(a) == 4 {
			out = a[3]
		}
		return vault001.DecryptFile(string(key), a[2], out)
	}
	return errors.New("Usage: vault001 keygen KEYFILE | encrypt KEYFILE FILE [OUTPUT] | decrypt KEYFILE FILE [OUTPUT]")
}

func main() {
	if err := run(os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "Error:", err)
		os.Exit(1)
	}
}
