package main

import (
	"context"
	"errors"
	"os"
	"reflect"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/moul/gnotx/internal/gnochain"
)

// TestMain keeps every test off the network: the private tier answers
// "unreachable" unless a test installs its own probe.
func TestMain(m *testing.M) {
	probePrivate = unreachableProbe
	os.Exit(m.Run())
}

func unreachableProbe(_ context.Context, urls []string, _ string, _ time.Time) []gnochain.PrivateProbe {
	out := make([]gnochain.PrivateProbe, len(urls))
	for i, u := range urls {
		out[i] = gnochain.PrivateProbe{URL: u, Err: errors.New("unreachable: test")}
	}
	return out
}

// countingProbe installs a probe that keeps every private endpoint and counts
// its calls, with an empty cache.
func countingProbe(t *testing.T) *atomic.Int32 {
	t.Helper()
	var n atomic.Int32
	old := probePrivate
	probePrivate = func(_ context.Context, urls []string, _ string, _ time.Time) []gnochain.PrivateProbe {
		n.Add(1)
		out := make([]gnochain.PrivateProbe, len(urls))
		for i, u := range urls {
			out[i] = gnochain.PrivateProbe{URL: u}
		}
		return out
	}
	resetPrivateCache()
	t.Cleanup(func() { probePrivate = old; resetPrivateCache() })
	return &n
}

func resetPrivateCache() {
	privateCache.Lock()
	privateCache.m = map[string][]gnochain.PrivateProbe{}
	privateCache.Unlock()
}

func TestPrivateTierSelection(t *testing.T) {
	priv := gnochain.Mainnet.Private[0]
	public := gnochain.Mainnet.Endpoints()
	for _, tt := range []struct {
		name      string
		env       map[string]string
		cfg       config
		args      []string
		wantFirst string
		wantCalls int32
	}{
		{"default table: private first", nil, config{}, []string{"send", "-to", otherAddr, "-send", "1ugnot", "-chainid", "gnoland-1", aliceAddr}, priv, 1},
		{"GNOTX_PRIVATE=0 never probes", map[string]string{"GNOTX_PRIVATE": "0"}, config{},
			[]string{"send", "-to", otherAddr, "-send", "1ugnot", "-chainid", "gnoland-1", aliceAddr}, public[0], 0},
		{"explicit -remote never probes", nil, config{},
			[]string{"send", "-to", otherAddr, "-send", "1ugnot", "-remote", public[1], aliceAddr}, public[1], 0},
		{"env list replaces and never probes", map[string]string{"GNOTX_RPCS_GNOLAND_1": "https://a:443"}, config{},
			[]string{"send", "-to", otherAddr, "-send", "1ugnot", "-chainid", "gnoland-1", aliceAddr}, "https://a:443", 0},
		{"config list replaces and never probes", nil, config{RPCs: map[string][]string{"gnoland-1": {"https://b:443"}}},
			[]string{"send", "-to", otherAddr, "-send", "1ugnot", "-chainid", "gnoland-1", aliceAddr}, "https://b:443", 0},
	} {
		t.Run(tt.name, func(t *testing.T) {
			calls := countingProbe(t)
			d := fakeDeps(tt.env)
			d.cfg = tt.cfg
			m, err := parseMaketx(tt.args[0], tt.args[1:])
			if err != nil {
				t.Fatal(err)
			}
			r, err := resolve(m, d)
			if err != nil {
				t.Fatal(err)
			}
			if r.endpoints[0] != tt.wantFirst {
				t.Fatalf("first endpoint %s, want %s (all: %v)", r.endpoints[0], tt.wantFirst, r.endpoints)
			}
			if got := calls.Load(); got != tt.wantCalls {
				t.Fatalf("probe called %d times, want %d", got, tt.wantCalls)
			}
		})
	}
}

// One process, one probe: a second resolution reuses the verdict.
func TestPrivateProbeIsCached(t *testing.T) {
	calls := countingProbe(t)
	for range 3 {
		urls, _ := endpointsFor("gnoland-1", config{}, func(string) string { return "" })
		if !reflect.DeepEqual(urls, append(gnochain.Mainnet.Private, gnochain.Mainnet.Endpoints()...)) {
			t.Fatalf("endpoints %v", urls)
		}
	}
	if calls.Load() != 1 {
		t.Fatalf("probe called %d times, want 1", calls.Load())
	}
}

// A rejected private endpoint is dropped from the list, and named with its
// reason for -n.
func TestRejectedPrivateIsSkippedWithAReason(t *testing.T) {
	resetPrivateCache()
	t.Cleanup(resetPrivateCache)
	old := probePrivate
	probePrivate = func(_ context.Context, urls []string, _ string, _ time.Time) []gnochain.PrivateProbe {
		return []gnochain.PrivateProbe{{URL: urls[0], Err: errors.New("stale by 15h28m")}}
	}
	t.Cleanup(func() { probePrivate = old })

	urls, skipped := endpointsFor("onyx-1", config{}, func(string) string { return "" })
	if !reflect.DeepEqual(urls, gnochain.Onyx.Endpoints()) {
		t.Fatalf("endpoints %v, want the public list", urls)
	}
	if len(skipped) != 1 || !strings.Contains(skipped[0], "stale by 15h28m") || !strings.Contains(skipped[0], gnochain.Onyx.Private[0]) {
		t.Fatalf("skipped %v", skipped)
	}
	if rpcKind(urls[0], "onyx-1") != "public" || rpcKind(gnochain.Onyx.Private[0], "onyx-1") != "private" {
		t.Fatal("rpcKind mislabels")
	}
}

// The short verbs hand gnokey the selected endpoint, not the table's RPC.
func TestShortVerbsUseTheSelectedEndpoint(t *testing.T) {
	countingProbe(t)
	args := (&opts{chain: "mainnet"}).commonArgs()
	if !contains(args, gnochain.Mainnet.Private[0]) {
		t.Fatalf("gnokey did not get the private endpoint: %v", args)
	}
}
