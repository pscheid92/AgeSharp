// Command go-age-oracle answers, with go-age's own library, whether it accepts each
// input given to one of its parse functions. AgeSharp's tests compare their parsers with it.
//
// It reads a JSON array of {"op": ..., "input": ...} from standard input and writes a JSON
// array of verdicts, in order, to standard output. It decides nothing itself: each op is one
// go-age function, and the facts it reports (key type, whether a key is hybrid, whether a
// passphrase is missing) are what that function returned.
package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"

	"filippo.io/age"
	"filippo.io/age/agessh"
	"filippo.io/age/plugin"
	"filippo.io/age/tag"
	"golang.org/x/crypto/ssh"
)

type request struct {
	Op    string `json:"op"`
	Input string `json:"input"`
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
		return of(nil, map[string]string{"type": keyType}), nil
	case "ssh-identity":
		id, err := agessh.ParseIdentity([]byte(r.Input))
		var missing *ssh.PassphraseMissingError
		if errors.As(err, &missing) {
			return of(err, map[string]string{
				"passphrase-missing": "true",
				"public-key-in-file": fmt.Sprint(missing.PublicKey != nil),
			}), nil
		}
		if err != nil {
			return of(err, nil), nil
		}
		keyType := "other"
		switch id.(type) {
		case *agessh.Ed25519Identity:
			keyType = "ssh-ed25519"
		case *agessh.RSAIdentity:
			keyType = "ssh-rsa"
		}
		return of(nil, map[string]string{"type": keyType}), nil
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
	default:
		return verdict{}, fmt.Errorf("unknown op %q", r.Op)
	}
}

func of(err error, facts map[string]string) verdict {
	if err != nil {
		return verdict{Ok: false, Error: err.Error(), Facts: facts}
	}
	return verdict{Ok: true, Facts: facts}
}
