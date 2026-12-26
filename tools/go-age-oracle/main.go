// Command go-age-oracle answers, with go-age's own library, whether it accepts each
// input given to one of its functions: those that parse keys, and the one that decrypts a file.
// AgeSharp's tests compare their parsers with it, and `make compare` whole files too.
//
// It reads a JSON array of requests from standard input and writes a JSON array of verdicts,
// in order, to standard output. It decides nothing itself: each op is one go-age function, and
// the facts it reports (key type, whether a key is hybrid, whether a passphrase is missing)
// are what that function returned.
package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"strings"

	"filippo.io/age"
	"filippo.io/age/agessh"
	"filippo.io/age/armor"
	"filippo.io/age/plugin"
	"filippo.io/age/tag"
	"golang.org/x/crypto/ssh"
)

type request struct {
	Op string `json:"op"`

	// What the ops that parse are given.
	Input string `json:"input"`

	// What the ops that decrypt are given: an age file, and what is to open it.
	File       []byte   `json:"file"`
	Identities []string `json:"identities"`
}

type verdict struct {
	Ok    bool              `json:"ok"`
	Error string            `json:"error,omitempty"`
	Facts map[string]string `json:"facts,omitempty"`
}

func main() {
	var requests []request
	if err := json.NewDecoder(os.Stdin).Decode(&requests); err != nil {
		fmt.Fprintln(os.Stderr, "reading requests:", err)
		os.Exit(2)
	}

	verdicts := make([]verdict, len(requests))
	for i, r := range requests {
		v, err := answer(r)
		if err != nil {
			fmt.Fprintln(os.Stderr, err)
			os.Exit(2)
		}
		verdicts[i] = v
	}

	if err := json.NewEncoder(os.Stdout).Encode(verdicts); err != nil {
		fmt.Fprintln(os.Stderr, "writing verdicts:", err)
		os.Exit(2)
	}
}

func answer(r request) (verdict, error) {
	switch r.Op {
	case "x25519-recipient":
		_, err := age.ParseX25519Recipient(r.Input)
		return of(err, nil), nil
	case "x25519-identity":
		_, err := age.ParseX25519Identity(r.Input)
		return of(err, nil), nil
	case "hybrid-recipient":
		_, err := age.ParseHybridRecipient(r.Input)
		return of(err, nil), nil
	case "hybrid-identity":
		_, err := age.ParseHybridIdentity(r.Input)
		return of(err, nil), nil
	case "tag-recipient":
		t, err := tag.ParseRecipient(r.Input)
		if err != nil {
			return of(err, nil), nil
		}
		return of(nil, map[string]string{"hybrid": fmt.Sprint(t.Hybrid())}), nil
	case "tag-hybrid-recipient":
		_, err := tag.ParseHybridRecipient(r.Input)
		return of(err, nil), nil
	case "ssh-recipient":
		rec, err := agessh.ParseRecipient(r.Input)
		if err != nil {
			return of(err, nil), nil
		}
		keyType := "other"
		switch rec.(type) {
		case *agessh.Ed25519Recipient:
			keyType = "ssh-ed25519"
		case *agessh.RSARecipient:
			keyType = "ssh-rsa"
		}
		return of(nil, map[string]string{"type": keyType, "public-key": fmt.Sprint(rec)}), nil
	case "ssh-identity":
		id, err := agessh.ParseIdentity([]byte(r.Input))
		var missing *ssh.PassphraseMissingError
		if errors.As(err, &missing) {
			facts := map[string]string{
				"passphrase-missing": "true",
				"public-key-in-file": fmt.Sprint(missing.PublicKey != nil),
			}
			// go-age's client goes on with the public key in the file, if it is one that go-age takes.
			if missing.PublicKey != nil {
				if protected, err := agessh.NewEncryptedSSHIdentity(missing.PublicKey, []byte(r.Input), nil); err == nil {
					facts["public-key"] = fmt.Sprint(protected.Recipient())
				}
			}
			return of(err, facts), nil
		}
		if err != nil {
			return of(err, nil), nil
		}
		facts := map[string]string{"type": "other"}
		switch id := id.(type) {
		case *agessh.Ed25519Identity:
			facts["type"], facts["public-key"] = "ssh-ed25519", id.Recipient().String()
		case *agessh.RSAIdentity:
			facts["type"], facts["public-key"] = "ssh-rsa", id.Recipient().String()
		}
		return of(nil, facts), nil
	case "plugin-recipient":
		_, _, err := plugin.ParseRecipient(r.Input)
		return of(err, nil), nil
	case "plugin-identity":
		_, _, err := plugin.ParseIdentity(r.Input)
		return of(err, nil), nil
	case "recipients-file":
		_, err := age.ParseRecipients(strings.NewReader(r.Input))
		return of(err, nil), nil
	case "post-quantum-recipients-file":
		_, err := age.ParsePostQuantumRecipients(strings.NewReader(r.Input))
		return of(err, nil), nil
	case "identities-file":
		_, err := age.ParseIdentities(strings.NewReader(r.Input))
		return of(err, nil), nil
	case "decrypt":
		return decrypt(bytes.NewReader(r.File), r.Identities)
	case "decrypt-armored":
		return decrypt(armor.NewReader(bytes.NewReader(r.File)), r.Identities)
	default:
		return verdict{}, fmt.Errorf("unknown op %q", r.Op)
	}
}

// decrypt reports the plaintext's hash, which stands for it.
func decrypt(file io.Reader, keys []string) (verdict, error) {
	var identities []age.Identity
	for _, key := range keys {
		identity, err := parseIdentity(key)
		if err != nil {
			return verdict{}, err
		}
		identities = append(identities, identity)
	}

	plaintext, err := age.Decrypt(file, identities...)
	if err != nil {
		return of(err, nil), nil
	}
	hash := sha256.New()
	if _, err := io.Copy(hash, plaintext); err != nil {
		return of(err, nil), nil
	}
	return of(nil, map[string]string{"sha256": hex.EncodeToString(hash.Sum(nil))}), nil
}

// parseIdentity takes what is no key for a passphrase.
func parseIdentity(key string) (age.Identity, error) {
	switch {
	case strings.HasPrefix(key, "AGE-SECRET-KEY-PQ-"):
		return age.ParseHybridIdentity(key)
	case strings.HasPrefix(key, "AGE-SECRET-KEY-"):
		return age.ParseX25519Identity(key)
	case strings.HasPrefix(key, "-----BEGIN "):
		return agessh.ParseIdentity([]byte(key))
	default:
		return age.NewScryptIdentity(key)
	}
}

func of(err error, facts map[string]string) verdict {
	if err != nil {
		return verdict{Ok: false, Error: err.Error(), Facts: facts}
	}
	return verdict{Ok: true, Facts: facts}
}
