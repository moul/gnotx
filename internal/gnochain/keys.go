package gnochain

import (
	"fmt"
	"os/exec"
	"regexp"
	"strings"

	"github.com/gnolang/gno/tm2/pkg/crypto"
)

// keyRowRe matches a `gnokey list` row:
//
//  0. mykey (local) - addr: g1... pub: gpub1..., path: <nil>
var keyRowRe = regexp.MustCompile(`^\s*\d+\.\s+(\S+)\s+\([^)]*\)\s+-\s+addr:\s+(\S+)\s+pub:\s+([a-z0-9]+)`)

// Key is one row of `gnokey list`: public material only.
type Key struct {
	Name    string
	Address string
	PubKey  string // bech32 gpub1...
}

// KeysAt lists the keybase at home (empty is gnokey's default). It reads
// public material only and prompts for nothing.
func KeysAt(home string) ([]Key, error) {
	args := []string{"list"}
	if home != "" {
		args = append(args, "-home", home)
	}
	out, err := exec.Command("gnokey", args...).Output()
	if err != nil {
		return nil, fmt.Errorf("gnokey list%s: %w", homeSuffix(home), err)
	}
	return ParseKeyList(string(out)), nil
}

// ParseKeyList parses `gnokey list` output.
func ParseKeyList(out string) []Key {
	var keys []Key
	for line := range strings.SplitSeq(out, "\n") {
		if m := keyRowRe.FindStringSubmatch(line); m != nil {
			keys = append(keys, Key{Name: m[1], Address: m[2], PubKey: m[3]})
		}
	}
	return keys
}

// FindKey returns the key whose name or address is s.
func FindKey(keys []Key, s string) (Key, bool) {
	for _, k := range keys {
		if k.Name == s || k.Address == s {
			return k, true
		}
	}
	return Key{}, false
}

// PubKeyForKeyAt resolves a key name (or address) to its public key.
//
// A simulation needs the signer's public key when the chain does not know it
// yet: an account's pubkey is only recorded by its first transaction, so a
// probe with an empty signature fails with `PubKey not found` and no gas figure
// comes back.
func PubKeyForKeyAt(home, name string) (crypto.PubKey, error) {
	keys, err := KeysAt(home)
	if err != nil {
		return nil, err
	}
	k, ok := FindKey(keys, name)
	if !ok {
		return nil, fmt.Errorf("key %q not found in `gnokey list%s`", name, homeSuffix(home))
	}
	pub, err := crypto.PubKeyFromBech32(k.PubKey)
	if err != nil {
		return nil, fmt.Errorf("key %q has an unparseable pubkey %q: %w", name, k.PubKey, err)
	}
	return pub, nil
}

func homeSuffix(home string) string {
	if home == "" {
		return ""
	}
	return " -home " + home
}
