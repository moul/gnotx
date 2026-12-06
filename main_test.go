package main

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/moul/gnotx/internal/gnochain"
)

// The exact shape gnokey prints for a `-simulate only` run, kept verbatim: the
// parser's whole job is to survive THIS, and a paraphrase would not prove it.
const simulateOK = `Enter password.
GAS WANTED: 900000000
GAS USED:   4377098
HEIGHT:     0
EVENTS:     []
INFO:       vm.version=v1.6.0-rc.1, suggested gas-wanted (gas used + 5%): 4595953
TX HASH:
PKGPATH:    gno.land/r/demo/hello
`

// Same run, with a package whose name does not match its path element. The GAS
// USED line is present and plausible even though the deploy was refused, which
// is why the banner is checked first.
const simulateFailed = `Enter password.
GAS WANTED: 900000000
GAS USED:   625544
HEIGHT:     0
EVENTS:     []
INFO:       vm.version=v1.6.0-rc.1, suggested gas-wanted (gas used + 5%): 656822
TX HASH:
PKGPATH:    gno.land/r/demo/smoke/vprobe
--= Error =--
Data: invalid package path
Msg Traces:
    0  /gnoroot/gno.land/pkg/sdk/vm/errors.go:88 - package name "smoke" does not match path element "vprobe"
Stack Trace:
    0  /gnoroot/tm2/pkg/errors/errors.go:93
--= /Error =--
`

func TestParseSimulateOutput(t *testing.T) {
	for _, tt := range []struct {
		name    string
		text    string
		runErr  error
		want    int64
		wantErr string
	}{
		{"a clean simulate gives the gas", simulateOK, nil, 4377098, ""},
		{"a refused deploy is never a measurement", simulateFailed, nil, 0, "FAILED"},
		// gnokey exits 0 on a refused simulate, so a non-nil runErr must not
		// be what the refusal is detected by.
		{"a refused deploy stays refused even at exit 0", simulateFailed, nil, 0, "does not match path element"},
		{"no gas line and no error is still not a number", "Enter password.\n", nil, 0, "no GAS USED line"},
		{"a transport failure carries through", "", errors.New("exec: not found"), 0, "exec: not found"},
		{"zero gas is not a measurement", "GAS USED:   0\n", nil, 0, "not a measurement"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			got, err := parseSimulateOutput(tt.text, tt.runErr)
			if tt.wantErr == "" {
				if err != nil {
					t.Fatalf("unexpected error: %v", err)
				}
				if got != tt.want {
					t.Fatalf("gas = %d, want %d", got, tt.want)
				}
				return
			}
			if err == nil {
				t.Fatalf("got %d and no error, want an error containing %q", got, tt.wantErr)
			}
			if !strings.Contains(err.Error(), tt.wantErr) {
				t.Fatalf("error = %v, want it to contain %q", err, tt.wantErr)
			}
		})
	}
}

// The passphrase must never be written anywhere a second process can read.
// argv is world-readable through ps and /proc, so the only route is stdin.
func TestThePassphraseReachesStdinAndNothingElse(t *testing.T) {
	const secret = "correct-horse-battery-staple"
	dir := t.TempDir()
	file := filepath.Join(dir, "passphrase")
	if err := os.WriteFile(file, []byte(secret+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	feed, err := passphraseFeed(file)
	if err != nil {
		t.Fatal(err)
	}
	// Two lines, and the trailing newline the editor wrote is gone.
	if want := secret + "\n" + secret + "\n"; feed != want {
		t.Fatalf("feed = %q, want %q", feed, want)
	}

	o := &opts{chain: "onyx", key: "alice", home: dir, passFile: file}
	args := append([]string{"maketx", "addpkg"}, tailArgs(o, 1000, 10)...)
	for _, a := range args {
		if strings.Contains(a, secret) {
			t.Fatalf("argv carries the passphrase: %q", a)
		}
	}
	if !contains(args, "-insecure-password-stdin") {
		t.Fatal("argv does not tell gnokey to read stdin, so it would prompt instead")
	}
	if !contains(args, "-home") || !contains(args, dir) {
		t.Fatalf("argv does not carry -home %s: %v", dir, args)
	}
	shown := displayCommand(o, args)
	if strings.Contains(shown, secret) {
		t.Fatalf("the printed command carries the passphrase: %s", shown)
	}
	if !strings.Contains(shown, file) {
		t.Fatalf("the printed command does not read the passphrase file: %s", shown)
	}
}

func TestCommonArgsOnlyAddsWhatWasAskedFor(t *testing.T) {
	bare := (&opts{chain: "onyx"}).commonArgs()
	if contains(bare, "-home") {
		t.Fatalf("an unset -home still reached gnokey: %v", bare)
	}
	if contains(bare, "-insecure-password-stdin") {
		t.Fatalf("gnokey was told to read stdin with no passphrase file: %v", bare)
	}
	if !contains(bare, "onyx-1") || !contains(bare, "https://rpc.onyx.testnets.gno.land:443") {
		t.Fatalf("the chain did not reach gnokey: %v", bare)
	}
}

func TestPassphraseFeedRejectsAnEmptyFile(t *testing.T) {
	file := filepath.Join(t.TempDir(), "passphrase")
	if err := os.WriteFile(file, []byte("\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := passphraseFeed(file); err == nil {
		t.Fatal("an empty passphrase file was accepted; gnokey would fail with a wrong-password error instead")
	}
}

// The short verbs settle chain, key and signer from the flags, then the
// environment, then the config, then the keybase.
func TestOptsSettle(t *testing.T) {
	one := func(string) ([]gnochain.Key, error) {
		return []gnochain.Key{{Name: "alice", Address: aliceAddr}}, nil
	}
	two := func(string) ([]gnochain.Key, error) {
		return []gnochain.Key{{Name: "alice", Address: aliceAddr}, {Name: "bob", Address: otherAddr}}, nil
	}
	broken := func(string) ([]gnochain.Key, error) { return nil, errors.New("gnokey: not found") }
	for _, tt := range []struct {
		name      string
		o         opts
		env       map[string]string
		cfg       config
		keys      func(string) ([]gnochain.Key, error)
		wantChain string
		wantKey   string
		wantFrom  string
		wantErr   string
	}{
		{"the only key, mainnet", opts{}, nil, config{}, one, "mainnet", "alice", aliceAddr, ""},
		{"two keys and no name is an error", opts{}, nil, config{}, two, "", "", "", "no key"},
		{"env beats config", opts{}, map[string]string{"GNOTX_KEY": "bob", "GNOTX_CHAINID": "onyx-1"},
			config{Key: "alice", ChainID: "staging"}, two, "onyx-1", "bob", otherAddr, ""},
		{"config when env is empty", opts{}, nil, config{Key: "bob", ChainID: "onyx"}, two, "onyx", "bob", otherAddr, ""},
		{"flags beat everything", opts{key: "alice", chain: "local"}, map[string]string{"GNOTX_KEY": "bob"}, config{}, two,
			"local", "alice", aliceAddr, ""},
		{"key and from given: no keybase needed", opts{key: "x", from: otherAddr}, nil, config{}, broken, "mainnet", "x", otherAddr, ""},
		{"an address as the key is its own from", opts{key: otherAddr}, nil, config{}, broken, "mainnet", otherAddr, otherAddr, ""},
		{"an unknown name is an error", opts{key: "carol"}, nil, config{}, one, "", "", "", "not in `gnokey list`"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			o := tt.o
			err := o.settle(tt.cfg, func(k string) string { return tt.env[k] }, tt.keys)
			if tt.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tt.wantErr) {
					t.Fatalf("err = %v, want %q", err, tt.wantErr)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if o.chain != tt.wantChain || o.key != tt.wantKey || o.from != tt.wantFrom {
				t.Fatalf("got chain=%q key=%q from=%q, want %q %q %q", o.chain, o.key, o.from, tt.wantChain, tt.wantKey, tt.wantFrom)
			}
		})
	}
}

func contains(ss []string, want string) bool {
	for _, s := range ss {
		if s == want {
			return true
		}
	}
	return false
}
