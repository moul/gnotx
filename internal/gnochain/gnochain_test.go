package gnochain

import (
	"bytes"
	"errors"
	"strings"
	"testing"

	"github.com/gnolang/gno/gno.land/pkg/gnoclient"
	"github.com/gnolang/gno/tm2/pkg/amino"
	"github.com/gnolang/gno/tm2/pkg/crypto"
	"github.com/gnolang/gno/tm2/pkg/crypto/secp256k1"
	"github.com/gnolang/gno/tm2/pkg/sdk/bank"
	"github.com/gnolang/gno/tm2/pkg/std"
)

// gno modules before v1.7.1 wrote a zero Signature.SessionAddr as the 40-byte
// bech32 string `g1qqq...luuxe`, and a v1.7.1+ chain refuses that as
// `non-canonical encoding of std.Tx` (176 bytes given, 134 canonical for one
// signature). Measure's placeholder signatures are exactly that case, so a
// downgrade of the gno module must fail here rather than on the chain.
func TestProbeEncodingIsCanonical(t *testing.T) {
	zero := []byte(crypto.Address{}.String())
	from := crypto.AddressFromPreimage([]byte("from"))
	withPub := func(n int) []std.Signature {
		sigs := make([]std.Signature, n)
		for i := range sigs {
			sigs[i].PubKey = secp256k1.GenPrivKey().PubKey()
		}
		return sigs
	}
	for _, tt := range []struct {
		name string
		memo string
		sigs []std.Signature
	}{
		{"one empty placeholder", "", make([]std.Signature, 1)},
		{"with a memo after the signatures", "hello", make([]std.Signature, 1)},
		{"two placeholders", "", make([]std.Signature, 2)},
		{"a placeholder carrying the probe pubkey", "", withPub(1)},
	} {
		t.Run(tt.name, func(t *testing.T) {
			tx, err := gnoclient.NewSendTx(gnoclient.BaseTxCfg{GasFee: "1000ugnot", GasWanted: 1_000_000, Memo: tt.memo},
				bank.MsgSend{FromAddress: from, ToAddress: from, Amount: std.MustParseCoins("1ugnot")})
			if err != nil {
				t.Fatal(err)
			}
			tx.Signatures = tt.sigs
			bz, err := amino.Marshal(tx)
			if err != nil {
				t.Fatal(err)
			}
			if bytes.Contains(bz, zero) {
				t.Fatalf("the zero session address is on the wire: this gno module predates v1.7.1")
			}
			var back std.Tx
			if err := amino.Unmarshal(bz, &back); err != nil {
				t.Fatalf("does not decode: %v", err)
			}
			again, _ := amino.Marshal(back)
			if !bytes.Equal(again, bz) {
				t.Fatal("decode then encode does not give the same bytes: not canonical")
			}
		})
	}
}

func TestBanned(t *testing.T) {
	for _, tt := range []struct {
		name   string
		in     error
		expect string
	}{
		{"nil stays nil", nil, ""},
		{"unrelated error is untouched", errors.New("connection refused"), ""},
		{"the edge refusal is named", errors.New("unable to call RPC method status, invalid status code received, 403"), "refusing this host"},
		{"a 403 anywhere counts", errors.New("query vm/qfile: HTTP 403 Forbidden"), "refusing this host"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			got := Banned(tt.in)
			switch {
			case tt.in == nil:
				if got != nil {
					t.Fatalf("want nil, got %v", got)
				}
			case tt.expect == "":
				if got.Error() != tt.in.Error() {
					t.Fatalf("an unrelated error must pass through unchanged, got %v", got)
				}
			default:
				if !strings.Contains(got.Error(), tt.expect) {
					t.Fatalf("want %q, got %v", tt.expect, got)
				}
				if !errors.Is(got, tt.in) {
					t.Fatal("the original error must stay unwrappable")
				}
			}
		})
	}
}

func TestGasFeeAt(t *testing.T) {
	for _, tt := range []struct {
		gas, pct, want int64
	}{
		{1, 100, 1},
		{999, 100, 1},
		{1000, 100, 1},
		{1001, 100, 2},
		{24_000_000, 110, 26_400},
		{1_500_000, 1000, 15_000},
		{1_000_000, 50, 1000}, // under the floor is raised to the floor
	} {
		if got := GasFeeAt(tt.gas, tt.pct); got != tt.want {
			t.Errorf("GasFeeAt(%d, %d) = %d, want %d", tt.gas, tt.pct, got, tt.want)
		}
	}
}

func TestGNOTRoundTrip(t *testing.T) {
	for _, tt := range []struct {
		ugnot int64
		want  string
	}{
		{0, "0"},
		{1_000_000, "1"},
		{1_500_000, "1.5"},
		{346_500, "0.3465"},
		{-2_250_000, "-2.25"},
		{100_000_000, "100"},
	} {
		if got := GNOT(tt.ugnot); got != tt.want {
			t.Errorf("GNOT(%d) = %q, want %q", tt.ugnot, got, tt.want)
		}
		back, err := ParseGNOT(tt.want)
		if err != nil || back != tt.ugnot {
			t.Errorf("ParseGNOT(%q) = %d, %v; want %d", tt.want, back, err, tt.ugnot)
		}
	}
}

func TestParseGNOT(t *testing.T) {
	for _, tt := range []struct {
		in      string
		want    int64
		wantErr bool
	}{
		{"346500ugnot", 346_500, false},
		{"2.5", 2_500_000, false},
		{"1.1234567", 0, true},
		{"abc", 0, true},
	} {
		got, err := ParseGNOT(tt.in)
		if (err != nil) != tt.wantErr || got != tt.want {
			t.Errorf("ParseGNOT(%q) = %d, %v; want %d, err=%v", tt.in, got, err, tt.want, tt.wantErr)
		}
	}
}

func TestLookup(t *testing.T) {
	for _, tt := range []struct {
		in      string
		wantID  string
		wantErr bool
	}{
		{"", "gnoland-1", false},
		{"mainnet", "gnoland-1", false},
		{"gnoland-1", "gnoland-1", false},
		{"onyx", "onyx-1", false},
		{"onyx-1", "onyx-1", false},
		{"nope", "", true},
	} {
		c, err := Lookup(tt.in)
		if (err != nil) != tt.wantErr || c.ChainID != tt.wantID {
			t.Errorf("Lookup(%q) = %q, %v; want %q, err=%v", tt.in, c.ChainID, err, tt.wantID, tt.wantErr)
		}
	}
}

func TestParseKeyList(t *testing.T) {
	addr := crypto.AddressFromPreimage([]byte("alice")).String()
	out := "0. alice (local) - addr: " + addr + " pub: gpub1pgfj7ard9eg82cjtv4u4xetrwqer2dntxyfzxz3pq, path: <nil>\n" +
		"not a key row\n" +
		"1. bob (ledger) - addr: g1bob pub: gpub1xyz, path: 44'/118'/0'/0/0\n"
	got := ParseKeyList(out)
	for _, tt := range []struct {
		lookup, wantName string
		ok               bool
	}{
		{"alice", "alice", true},
		{addr, "alice", true},
		{"bob", "bob", true},
		{"carol", "", false},
	} {
		k, ok := FindKey(got, tt.lookup)
		if ok != tt.ok || k.Name != tt.wantName {
			t.Errorf("FindKey(%q) = %q, %v; want %q, %v", tt.lookup, k.Name, ok, tt.wantName, tt.ok)
		}
	}
}

// The strings are the node's own, captured against a path that was not
// serving. A predicate written against a paraphrase would report every package
// parked forever.
func TestIsNotAvailable(t *testing.T) {
	for _, tt := range []struct {
		name string
		err  error
		want bool
	}{
		{"the node's qfile refusal", errors.New(`query vm/qfile: {"@type":"/vm.InvalidPackageError"}: --= Error =--
Data: &vm.InvalidPackageError{abciError:vm.abciError{}}
Msg Traces:
    0  /gnoroot/tm2/pkg/errors/errors.go:103 - package "gno.land/r/demo/smoke/vprobe" is not available`), true},
		{"the error type alone", errors.New("query vm/qfile: InvalidPackageError"), true},
		{"a transport failure is not a verdict", errors.New("query vm/qfile: HTTP 403 Forbidden"), false},
		{"nil is not a refusal", nil, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if got := IsNotAvailable(tt.err); got != tt.want {
				t.Fatalf("IsNotAvailable = %v, want %v", got, tt.want)
			}
		})
	}
}
