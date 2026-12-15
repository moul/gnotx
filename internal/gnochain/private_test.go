package gnochain

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func statusServer(t *testing.T, network string, blockTime time.Time, catchingUp bool, delay time.Duration) string {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/status" {
			http.NotFound(w, r)
			return
		}
		select {
		case <-time.After(delay):
		case <-r.Context().Done():
			return
		}
		fmt.Fprintf(w, `{"jsonrpc":"2.0","id":"","result":{"node_info":{"network":%q},`+
			`"sync_info":{"latest_block_height":"42","latest_block_time":%q,"catching_up":%t}}}`,
			network, blockTime.UTC().Format(time.RFC3339Nano), catchingUp)
	}))
	t.Cleanup(srv.Close)
	return srv.URL
}

func TestProbePrivate(t *testing.T) {
	now := time.Now()
	for _, tt := range []struct {
		name     string
		network  string
		age      time.Duration
		catching bool
		delay    time.Duration
		wantErr  string // "" means kept
	}{
		{"fresh and right chain", "gnoland-1", 5 * time.Second, false, 0, ""},
		{"stale", "gnoland-1", 15*time.Hour + 28*time.Minute, false, 0, "stale by 15h28m"},
		{"wrong network", "onyx-1", time.Second, false, 0, `wrong network "onyx-1"`},
		{"catching up", "gnoland-1", time.Second, true, 0, "catching up"},
		{"slower than the budget", "gnoland-1", time.Second, false, 2 * time.Second, "unreachable"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			url := statusServer(t, tt.network, now.Add(-tt.age), tt.catching, tt.delay)
			ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
			defer cancel()
			got := ProbePrivate(ctx, []string{url}, "gnoland-1", now)
			if len(got) != 1 || got[0].URL != url {
				t.Fatalf("got %+v", got)
			}
			switch {
			case tt.wantErr == "" && got[0].Err != nil:
				t.Fatalf("rejected: %v", got[0].Err)
			case tt.wantErr != "" && (got[0].Err == nil || !strings.Contains(got[0].Err.Error(), tt.wantErr)):
				t.Fatalf("err = %v, want %q", got[0].Err, tt.wantErr)
			}
		})
	}
}

// Every endpoint is asked at once, and a hanging one costs the budget, not
// more: the whole round is back in well under 400 ms, with the fresh one kept
// first in input order.
func TestProbePrivateIsParallelAndBounded(t *testing.T) {
	now := time.Now()
	fresh := statusServer(t, "gnoland-1", now, false, 0)
	stale := statusServer(t, "gnoland-1", now.Add(-time.Hour), false, 0)
	slow1 := statusServer(t, "gnoland-1", now, false, 5*time.Second)
	slow2 := statusServer(t, "gnoland-1", now, false, 5*time.Second)

	start := time.Now()
	ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
	defer cancel()
	got := ProbePrivate(ctx, []string{fresh, slow1, stale, slow2}, "gnoland-1", now)
	if took := time.Since(start); took > 400*time.Millisecond {
		t.Fatalf("selection took %s, want under 400ms", took)
	}
	if got[0].Err != nil || got[1].Err == nil || got[2].Err == nil || got[3].Err == nil {
		t.Fatalf("verdicts %+v", got)
	}
}
