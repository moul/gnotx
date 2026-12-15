package gnochain

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sync"
	"time"
)

// PrivateFreshness is how old a private node's latest block may be and still
// be used. A node that answers /status in 10 ms but stopped following the
// chain hours ago is worse than a slow public front: it would simulate against
// stale state and accept a broadcast it never relays.
const PrivateFreshness = 2 * time.Minute

// PrivateProbe is the verdict on one private endpoint. Err nil means keep it.
type PrivateProbe struct {
	URL string
	Err error
}

// ProbePrivate asks every url for /status IN PARALLEL, one GET each, and
// returns the verdicts in input order. ctx bounds the whole round: a url that
// has not answered when it ends is unreachable, never retried.
//
// An endpoint is kept only when it serves chainID, is not catching up, and its
// latest block is within PrivateFreshness of now.
func ProbePrivate(ctx context.Context, urls []string, chainID string, now time.Time) []PrivateProbe {
	out := make([]PrivateProbe, len(urls))
	var wg sync.WaitGroup
	for i, u := range urls {
		out[i].URL = u
		wg.Add(1)
		go func(i int, u string) {
			defer wg.Done()
			out[i].Err = probeOne(ctx, u, chainID, now)
		}(i, u)
	}
	wg.Wait()
	return out
}

func probeOne(ctx context.Context, url, chainID string, now time.Time) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url+"/status", nil)
	if err != nil {
		return fmt.Errorf("unreachable: %w", err)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, context.Canceled) {
			return errors.New("unreachable: no answer within the probe budget")
		}
		return fmt.Errorf("unreachable: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("unreachable: status %d", resp.StatusCode)
	}
	var body struct {
		Result struct {
			NodeInfo struct {
				Network string `json:"network"`
			} `json:"node_info"`
			SyncInfo struct {
				LatestBlockTime time.Time `json:"latest_block_time"`
				CatchingUp      bool      `json:"catching_up"`
			} `json:"sync_info"`
		} `json:"result"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&body); err != nil {
		return fmt.Errorf("unreachable: unreadable status: %w", err)
	}
	r := body.Result
	switch age := now.Sub(r.SyncInfo.LatestBlockTime); {
	case r.NodeInfo.Network != chainID:
		return fmt.Errorf("wrong network %q", r.NodeInfo.Network)
	case r.SyncInfo.CatchingUp:
		return errors.New("catching up")
	case r.SyncInfo.LatestBlockTime.IsZero():
		return errors.New("no latest block time")
	case age > PrivateFreshness || age < -PrivateFreshness:
		return fmt.Errorf("stale by %s", roughDuration(age))
	}
	return nil
}

// roughDuration prints 15h28m, 3m, 45s: precise enough to tell a hiccup from a
// dead node.
func roughDuration(d time.Duration) string {
	if d < 0 {
		d = -d
	}
	switch {
	case d >= time.Hour:
		return fmt.Sprintf("%dh%02dm", int(d.Hours()), int(d.Minutes())%60)
	case d >= time.Minute:
		return fmt.Sprintf("%dm", int(d.Minutes()))
	}
	return fmt.Sprintf("%ds", int(d.Seconds()))
}
