package main

import (
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gnolang/gno/tm2/pkg/crypto"
	"github.com/gnolang/gno/tm2/pkg/std"

	"github.com/moul/gnotx/internal/gnochain"
)

var (
	aliceAddr = crypto.AddressFromPreimage([]byte("alice")).String()
	otherAddr = crypto.AddressFromPreimage([]byte("not one of my keys")).String()
)

// A gnokey command as typed against a rate-limited front, the kind that fails
// with `unable to call RPC method abci_query, invalid status code received,
// 429`. The two hex arguments are stand-ins; their shape is what matters.
var trigger = []string{
	"maketx", "call",
	"-pkgpath", "gno.land/r/demo/advent/v3",
	"-func", "Submit", "-args", "5", "-args", "deadbeef", "-args", "cafe0123",
	"-gas-wanted", "22482082", "-gas-fee", "44966ugnot", "-broadcast",
	"-chainid", "onyx-1", "-remote", "https://rpc.onyx.testnets.gno.land:443",
	aliceAddr,
}

const onyxGno, onyxOnbloc = "https://rpc.onyx.testnets.gno.land:443", "https://onyx.rpc.onbloc.xyz:443"

func fakeDeps(env map[string]string) deps {
	return deps{
		getenv: func(k string) string { return env[k] },
		keys: func(string) ([]gnochain.Key, error) {
			return []gnochain.Key{{Name: "alice", Address: aliceAddr, PubKey: "gpub1notreal"}}, nil
		},
		isDir: func(string) bool { return false },
	}
}

// stubChain makes every endpoint serve onyx-1 and every simulation report
// `used` gas, and records which endpoint the simulation hit.
func stubChain(t *testing.T, used int64) *[]string {
	t.Helper()
	var hits []string
	oldStatus, oldMeasure, oldSleep := probeStatus, measureAt, poolSleep
	probeStatus = func(string) (string, error) { return "onyx-1", nil }
	measureAt = func(url, _ string, _ crypto.PubKey, _ *std.Tx) (int64, error) {
		hits = append(hits, url)
		return used, nil
	}
	poolSleep = func(time.Duration) {}
	t.Cleanup(func() { probeStatus, measureAt, poolSleep = oldStatus, oldMeasure, oldSleep })
	return &hits
}

// Parity: gnokey's own command line goes in, and when nothing needs fixing the
// SAME command line comes out, flag for flag, in the same order.
func TestMaketxParsesGnokeyFlags(t *testing.T) {
	for _, tt := range []struct {
		name string
		args []string
		get  map[string]string
		pos  []string
	}{
		{"the trigger command", trigger[1:], map[string]string{
			"pkgpath": "gno.land/r/demo/advent/v3", "func": "Submit",
			"gas-wanted": "22482082", "gas-fee": "44966ugnot", "broadcast": "true",
			"chainid": "onyx-1", "remote": onyxGno,
		}, []string{aliceAddr}},
		{"-flag=value and --flag", []string{"call", "--pkgpath=gno.land/r/x", "-func=F", "-broadcast=false", "alice"},
			map[string]string{"pkgpath": "gno.land/r/x", "func": "F", "broadcast": "false"}, []string{"alice"}},
		{"an -args value that looks like a flag is still a value", []string{"call", "-args", "-5", "alice"},
			map[string]string{"args": "-5"}, []string{"alice"}},
		{"an unknown flag passes through with its value", []string{"call", "-future-flag", "x", "alice"},
			map[string]string{"future-flag": "x"}, []string{"alice"}},
		{"an unknown flag before the key does not eat the key", []string{"call", "-future-bool", "alice"},
			map[string]string{"future-bool": ""}, []string{"alice"}},
		{"flags after the key are still flags", []string{"send", "alice", "-to", "g1x", "-send", "1ugnot"},
			map[string]string{"to": "g1x", "send": "1ugnot"}, []string{"alice"}},
	} {
		t.Run(tt.name, func(t *testing.T) {
			m, err := parseMaketx(tt.args[0], tt.args[1:])
			if err != nil {
				t.Fatal(err)
			}
			for k, want := range tt.get {
				if got := m.get(k); got != want || !m.has(k) {
					t.Errorf("-%s = %q, want %q", k, got, want)
				}
			}
			if !reflect.DeepEqual(m.pos, tt.pos) {
				t.Errorf("positionals = %v, want %v", m.pos, tt.pos)
			}
			// Before resolution, flags come back exactly as typed.
			var flagsIn []string
			for _, a := range tt.args[1:] {
				if !contains(tt.pos, a) {
					flagsIn = append(flagsIn, a)
				}
			}
			got := m.argv()
			if !reflect.DeepEqual(got[2:len(got)-len(m.pos)], flagsIn) {
				t.Errorf("argv flags = %v, want %v", got[2:len(got)-len(m.pos)], flagsIn)
			}
		})
	}
}

// Replacing gnokey by gnotx must just work: when the chain answers and the
// gas is enough, gnokey receives the user's command unchanged, except that
// the address is resolved to the key name it belongs to.
func TestTriggerCommandRoundTrips(t *testing.T) {
	stubChain(t, 15_000_000)
	p, err := prepare(trigger[1:], fakeDeps(nil), nil)
	if err != nil {
		t.Fatal(err)
	}
	want := append(append([]string{}, trigger[:len(trigger)-1]...), "alice")
	if got := p.m.argv(); !reflect.DeepEqual(got, want) {
		t.Fatalf("gnokey argv changed:\n got %v\nwant %v", got, want)
	}
	if p.used != 15_000_000 {
		t.Fatalf("not measured: used=%d", p.used)
	}
}

func TestGasMeasuredWhenAbsent(t *testing.T) {
	stubChain(t, 1_000_000)
	args := []string{"call", "-pkgpath", "gno.land/r/demo/foo", "-func", "Bar", "-broadcast",
		"-chainid", "onyx-1", "alice"}
	p, err := prepare(args, fakeDeps(nil), nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, tt := range []struct{ flag, want string }{
		{"gas-wanted", "1500000"}, // 150% of 1000000 measured
		{"gas-fee", "15000ugnot"}, // 1000% of the 1500 floor
		{"remote", onyxGno},       // the first known onyx endpoint
	} {
		if got := p.m.get(tt.flag); got != tt.want {
			t.Errorf("-%s = %s, want %s", tt.flag, got, tt.want)
		}
	}
}

func TestPlanGas(t *testing.T) {
	for _, tt := range []struct {
		name       string
		in         gasIn
		wantWanted int64
		wantFee    string
		wantNote   string
	}{
		{"both absent: measured", gasIn{used: 1_000_000}, 1_500_000, "15000ugnot", ""},
		{"explicit and enough: untouched", gasIn{wanted: 22482082, fee: "44966ugnot", used: 15_000_000}, 22482082, "44966ugnot", ""},
		{"explicit, not measured: untouched", gasIn{wanted: 22482082, fee: "44966ugnot"}, 22482082, "44966ugnot", ""},
		{"too low: replaced, fee scaled at the same price", gasIn{wanted: 1_000_000, fee: "2000ugnot", used: 2_000_000}, 3_000_000, "6000ugnot", "under the 2000000"},
		{"too low with -keep-gas: kept", gasIn{wanted: 1_000_000, fee: "2000ugnot", used: 2_000_000, keep: true}, 1_000_000, "2000ugnot", "kept"},
		{"fee under the floor: raised", gasIn{wanted: 10_000_000, fee: "1ugnot", used: 1}, 10_000_000, "100000ugnot", "floor"},
		{"fee given, gas absent: fee kept if it clears", gasIn{fee: "50000ugnot", used: 1_000_000}, 1_500_000, "50000ugnot", ""},
		{"a fee in another denom is not second-guessed", gasIn{wanted: 10, fee: "1foo"}, 10, "1foo", "not in ugnot"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			if tt.in.margin == 0 {
				tt.in.margin = 150
			}
			if tt.in.feePct == 0 {
				tt.in.feePct = 1000
			}
			out, err := planGas(tt.in)
			if err != nil {
				t.Fatal(err)
			}
			if out.wanted != tt.wantWanted || out.fee != tt.wantFee {
				t.Errorf("got %d %s, want %d %s", out.wanted, out.fee, tt.wantWanted, tt.wantFee)
			}
			notes := strings.Join(out.notes, "\n")
			if tt.wantNote == "" && notes != "" {
				t.Errorf("unexpected note: %s", notes)
			}
			if tt.wantNote != "" && !strings.Contains(notes, tt.wantNote) {
				t.Errorf("notes %q do not mention %q", notes, tt.wantNote)
			}
		})
	}
	if _, err := planGas(gasIn{margin: 150, feePct: 1000}); err == nil {
		t.Error("no gas and no measurement was accepted")
	}
}

const onyxStatus = `{"jsonrpc":"2.0","id":"","result":{"node_info":{"network":"onyx-1","moniker":"fake"}}}`

// Served by fakes: the preferred endpoint answers 429 to everything, the
// fallback answers. gnotx must end on the fallback, having asked the refusing
// one ONCE and waited before moving on.
func TestFallbackOn429(t *testing.T) {
	var refusedHits atomic.Int32
	refusing := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		refusedHits.Add(1)
		w.WriteHeader(http.StatusTooManyRequests)
	}))
	defer refusing.Close()
	healthy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, onyxStatus)
	}))
	defer healthy.Close()

	var sleeps []time.Duration
	oldMeasure, oldSleep := measureAt, poolSleep
	measureAt = func(url, _ string, _ crypto.PubKey, _ *std.Tx) (int64, error) {
		if url != healthy.URL {
			return 0, errors.New("simulate: invalid status code received, 429")
		}
		return 1_000_000, nil
	}
	poolSleep = func(d time.Duration) { sleeps = append(sleeps, d) }
	defer func() { measureAt, poolSleep = oldMeasure, oldSleep }()

	args := append([]string{}, trigger[1:]...)
	for i, a := range args {
		if a == onyxGno {
			args[i] = refusing.URL
		}
	}
	env := map[string]string{"GNOTX_RPCS_ONYX_1": refusing.URL + "," + healthy.URL}
	p, err := prepare(args, fakeDeps(env), nil)
	if err != nil {
		t.Fatal(err)
	}
	if got := p.m.get("remote"); got != healthy.URL {
		t.Fatalf("remote = %s, want the fallback %s", got, healthy.URL)
	}
	if n := refusedHits.Load(); n != 1 {
		t.Fatalf("the refusing endpoint was hit %d times, want exactly 1: that is a burst", n)
	}
	if len(sleeps) != 1 || sleeps[0] < time.Second {
		t.Fatalf("waits = %v, want one polite pause before the fallback", sleeps)
	}
}

// gnokey's own RPC calls get the same rotation, but only where a retry cannot
// double-send: a refusal before the broadcast, or a broadcast the edge refused.
func TestGnokeyRetriesOnlyWhatProvablySentNothing(t *testing.T) {
	for _, tt := range []struct {
		name      string
		firstOut  string
		wantCalls int
		wantErr   string
	}{
		{"429 on abci_query: next endpoint", "Error: unable to call RPC method abci_query, invalid status code received, 429", 2, ""},
		{"429 on broadcast: the edge refused it, next endpoint", "unable to call RPC method broadcast_tx_commit, invalid status code received, 429", 2, ""},
		{"503 on broadcast: may have landed, stop", "unable to call RPC method broadcast_tx_commit, invalid status code received, 503", 1, "may still have landed"},
		{"non-canonical: name the version", "--= Error =--\nData: non-canonical encoding", 1, minGnokey},
		{"a real chain error: no retry", "--= Error =--\nData: insufficient funds", 1, "exit"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			var calls [][]string
			old := execGnokey
			execGnokey = func(args []string, _ io.Reader, stdout, _ io.Writer) error {
				calls = append(calls, args)
				if len(calls) == 1 {
					fmt.Fprintln(stdout, tt.firstOut)
					return errors.New("exit status 1")
				}
				return nil
			}
			defer func() { execGnokey = old }()

			m, _ := parseMaketx("call", trigger[2:])
			p := &pool{urls: []string{onyxGno, onyxOnbloc}, sleep: func(time.Duration) {}, log: io.Discard}
			g := &gnokeyRun{pool: p, stdout: io.Discard, stderr: io.Discard, print: func(*maketxCmd) string { return "" }}
			_, err := g.run(m)
			if len(calls) != tt.wantCalls {
				t.Fatalf("gnokey ran %d times, want %d", len(calls), tt.wantCalls)
			}
			if tt.wantErr == "" && err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if tt.wantErr != "" && (err == nil || !strings.Contains(err.Error(), tt.wantErr)) {
				t.Fatalf("err = %v, want it to mention %q", err, tt.wantErr)
			}
			if tt.wantCalls == 2 && !contains(calls[1], onyxOnbloc) {
				t.Fatalf("the retry did not move to the fallback: %v", calls[1])
			}
		})
	}
}

// A lone positional fills the missing piece by its shape, and the key defaults
// to the keybase's only key when none is named.
func TestPositionalsFillWhatIsMissing(t *testing.T) {
	stubChain(t, 1_000_000)
	for _, tt := range []struct {
		name string
		args []string
		env  map[string]string
		want map[string]string
		key  string
	}{
		{"path.Func is the package and the function", []string{"call", "gno.land/r/demo/foo.Bar", "-chainid", "onyx-1"}, nil,
			map[string]string{"pkgpath": "gno.land/r/demo/foo", "func": "Bar"}, "alice"},
		{"an address that is a local key is the signer", []string{"call", "gno.land/r/demo/foo.Bar", "-chain", "onyx", aliceAddr}, nil,
			map[string]string{"chainid": "onyx-1"}, "alice"},
		{"an address that is not a key is the recipient", []string{"send", otherAddr, "-send", "1ugnot", "-chainid", "onyx-1"}, nil,
			map[string]string{"to": otherAddr}, "alice"},
		{"GNOTX_CHAINID names the chain", []string{"call", "gno.land/r/demo/foo.Bar"}, map[string]string{"GNOTX_CHAINID": "onyx"},
			map[string]string{"chainid": "onyx-1"}, "alice"},
		{"GNOTX_KEY names the signer", []string{"call", "gno.land/r/demo/foo.Bar", "-chainid", "onyx-1"}, map[string]string{"GNOTX_KEY": otherAddr},
			map[string]string{}, otherAddr},
	} {
		t.Run(tt.name, func(t *testing.T) {
			p, err := prepare(tt.args, fakeDeps(tt.env), nil)
			if err != nil {
				t.Fatal(err)
			}
			for k, v := range tt.want {
				if got := p.m.get(k); got != v {
					t.Errorf("-%s = %q, want %q", k, got, v)
				}
			}
			if got := p.m.pos; len(got) != 1 || got[0] != tt.key {
				t.Errorf("key = %v, want %s", got, tt.key)
			}
		})
	}
	// Off a terminal, a missing piece is named, never guessed.
	_, err := prepare([]string{"call", "-chainid", "onyx-1"}, fakeDeps(nil), nil)
	if err == nil || !strings.Contains(err.Error(), "-pkgpath") {
		t.Fatalf("err = %v, want it to name -pkgpath", err)
	}
}

func TestChainIDInferredFromTheRemote(t *testing.T) {
	stubChain(t, 1_000_000)
	// A remote no table knows: the chain id comes from its /status, and the
	// known fallbacks for that chain join the pool behind it.
	args := []string{"call", "-pkgpath", "gno.land/r/demo/foo", "-func", "Bar", "-remote", "https://my.node.example:443", "alice"}
	p, err := prepare(args, fakeDeps(nil), nil)
	if err != nil {
		t.Fatal(err)
	}
	if got := p.m.get("chainid"); got != "onyx-1" {
		t.Fatalf("chainid = %q, want onyx-1 from /status", got)
	}
	if !contains(p.pool.urls, onyxOnbloc) {
		t.Fatalf("pool %v lacks the onyx fallbacks", p.pool.urls)
	}
}

func TestRouteLone(t *testing.T) {
	isDir := func(p string) bool { return p == "./pkg" }
	for _, tt := range []struct{ in, want string }{
		{"gno.land/r/demo/foo.Bar", "call"},
		{"script.gno", "run"},
		{otherAddr, "send"},
		{"./pkg", "addpkg"},
		{"nonsense", ""},
	} {
		if got := routeLone(tt.in, isDir); got != tt.want {
			t.Errorf("routeLone(%q) = %q, want %q", tt.in, got, tt.want)
		}
	}
}
