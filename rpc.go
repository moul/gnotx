package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/pelletier/go-toml/v2"

	"github.com/moul/gnotx/internal/gnochain"
)

// ---------------------------------------------------------------------------
// which RPC endpoints, in which order
// ---------------------------------------------------------------------------

// config is the optional $XDG_CONFIG_HOME/gnotx/config.toml ($GNOTX_CONFIG
// overrides the path). Every field is optional and a missing file is the zero
// config:
//
//	key     = "mykey"   # signer when the command names none
//	chainid = "onyx-1"  # chain when the command names neither -chainid nor -remote
//	[rpcs]
//	"onyx-1" = ["https://rpc.onyx.testnets.gno.land:443", "https://onyx.rpc.onbloc.xyz:443"]
type config struct {
	Key     string              `toml:"key"`
	ChainID string              `toml:"chainid"`
	RPCs    map[string][]string `toml:"rpcs"`
}

func configPath() string {
	if p := os.Getenv("GNOTX_CONFIG"); p != "" {
		return p
	}
	dir := os.Getenv("XDG_CONFIG_HOME")
	if dir == "" {
		home, err := os.UserHomeDir()
		if err != nil {
			return ""
		}
		dir = filepath.Join(home, ".config")
	}
	return filepath.Join(dir, "gnotx", "config.toml")
}

func loadConfig(path string) (config, error) {
	var c config
	if path == "" {
		return c, nil
	}
	raw, err := os.ReadFile(path)
	if errors.Is(err, os.ErrNotExist) {
		return c, nil
	}
	if err != nil {
		return c, err
	}
	if err := toml.Unmarshal(raw, &c); err != nil {
		return c, fmt.Errorf("%s: %w", path, err)
	}
	return c, nil
}

// envRPCsKey is the env var that overrides one chain's endpoint list:
// GNOTX_RPCS_ONYX_1="https://a:443,https://b:443".
func envRPCsKey(chainID string) string {
	var b strings.Builder
	for _, r := range strings.ToUpper(chainID) {
		if (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
		} else {
			b.WriteByte('_')
		}
	}
	return "GNOTX_RPCS_" + b.String()
}

// knownEndpoints is the list for a chain id: env beats config beats the
// built-in table. Each layer REPLACES the one below rather than adding to it,
// so an endpoint can also be taken out.
func knownEndpoints(chainID string, cfg config, getenv func(string) string) []string {
	if chainID == "" {
		return nil
	}
	if v := strings.TrimSpace(getenv(envRPCsKey(chainID))); v != "" {
		return splitList(v)
	}
	if l, ok := cfg.RPCs[chainID]; ok && len(l) > 0 {
		return l
	}
	if c, err := gnochain.Lookup(chainID); err == nil && c.ChainID == chainID {
		return c.Endpoints()
	}
	return nil
}

// privateBudget is the whole private probe, every endpoint in parallel. For
// anyone who cannot reach those nodes this is what the tier costs, once.
const privateBudget = 300 * time.Millisecond

// probePrivate is gnochain.ProbePrivate, swapped out by tests that count calls
// or must not touch the network.
var probePrivate = gnochain.ProbePrivate

// privateCache holds one probe round per chain id: a process asks once.
var privateCache = struct {
	sync.Mutex
	m map[string][]gnochain.PrivateProbe
}{m: map[string][]gnochain.PrivateProbe{}}

func privateProbes(c gnochain.Chain) []gnochain.PrivateProbe {
	privateCache.Lock()
	defer privateCache.Unlock()
	if res, ok := privateCache.m[c.ChainID]; ok {
		return res
	}
	ctx, cancel := context.WithTimeout(context.Background(), privateBudget)
	defer cancel()
	res := probePrivate(ctx, c.Private, c.ChainID, time.Now())
	privateCache.m[c.ChainID] = res
	return res
}

// privateOff is GNOTX_PRIVATE=0 (or false, off, no): never probe.
func privateOff(getenv func(string) string) bool {
	switch strings.ToLower(strings.TrimSpace(getenv("GNOTX_PRIVATE"))) {
	case "0", "false", "off", "no":
		return true
	}
	return false
}

// endpointsFor is the list a command that named no -remote dials: the private
// endpoints that passed the probe, then the public list. An env or config list
// for the chain replaces everything, as it always did, and skips the probe.
// skipped says which private endpoint was dropped and why, for -n.
func endpointsFor(chainID string, cfg config, getenv func(string) string) (urls, skipped []string) {
	public := knownEndpoints(chainID, cfg, getenv)
	if strings.TrimSpace(getenv(envRPCsKey(chainID))) != "" || len(cfg.RPCs[chainID]) > 0 || privateOff(getenv) {
		return public, nil
	}
	c, err := gnochain.Lookup(chainID)
	if err != nil || c.ChainID != chainID || len(c.Private) == 0 {
		return public, nil
	}
	var kept []string
	for _, p := range privateProbes(c) {
		if p.Err == nil {
			kept = append(kept, p.URL)
			continue
		}
		skipped = append(skipped, fmt.Sprintf("rpc        skipped private %s: %v", p.URL, p.Err))
	}
	return dedup(append(kept, public...)), skipped
}

// rpcKind labels an endpoint for the summary line.
func rpcKind(url, chainID string) string {
	if c, err := gnochain.Lookup(chainID); err == nil {
		for _, p := range c.Private {
			if canonURL(p) == canonURL(url) {
				return "private"
			}
		}
	}
	return "public"
}

// chainIDForRemote finds the chain a -remote belongs to from the tables alone,
// which saves a round trip and still works when that remote is the one
// answering 429.
func chainIDForRemote(remote string, cfg config, getenv func(string) string) string {
	want := canonURL(remote)
	for id, l := range cfg.RPCs {
		for _, u := range l {
			if canonURL(u) == want {
				return id
			}
		}
	}
	for _, c := range gnochain.Known() {
		for _, u := range append(knownEndpoints(c.ChainID, cfg, getenv), c.Private...) {
			if canonURL(u) == want {
				return c.ChainID
			}
		}
	}
	return ""
}

func splitList(s string) []string {
	return strings.FieldsFunc(s, func(r rune) bool { return r == ',' || r == ' ' })
}

// canonURL makes two spellings of the same endpoint compare equal:
// https://x, https://x:443 and https://x/ are one host.
func canonURL(u string) string {
	u = strings.TrimRight(strings.TrimSpace(u), "/")
	u = strings.Replace(u, "tcp://", "http://", 1)
	if !strings.Contains(u, "://") {
		u = "http://" + u
	}
	u = strings.TrimSuffix(u, ":443")
	if strings.HasPrefix(u, "http://") {
		u = strings.TrimSuffix(u, ":80")
	}
	return strings.ToLower(u)
}

// httpURL is what this program dials. gnokey takes the remote as the user wrote
// it; gnotx's own HTTP calls need a scheme.
func httpURL(u string) string {
	u = strings.TrimRight(strings.TrimSpace(u), "/")
	u = strings.Replace(u, "tcp://", "http://", 1)
	if !strings.Contains(u, "://") {
		u = "http://" + u
	}
	return u
}

func dedup(in []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, u := range in {
		if u == "" || seen[canonURL(u)] {
			continue
		}
		seen[canonURL(u)] = true
		out = append(out, u)
	}
	return out
}

// ---------------------------------------------------------------------------
// the pool: one endpoint at a time, rotating on refusal, never bursting
// ---------------------------------------------------------------------------

// retryableRe is what makes an RPC failure a reason to try ANOTHER endpoint
// rather than a verdict on the transaction. 429 is the usual trigger
// (`unable to call RPC method abci_query, invalid status code received, 429`).
// 403 is in because some fronts ban rather than throttle (see
// gnochain.Banned), which is the same fact for a caller: this host, not the
// chain, is the problem.
var retryableRe = regexp.MustCompile(`(?i)status code received, (403|429|5\d\d)|` +
	`too many requests|rate limit|` +
	`connection refused|connection reset|no such host|i/o timeout|deadline exceeded|` +
	`tls handshake|server misbehaving|network is unreachable|unexpected EOF|: EOF\b`)

func retryable(err error) bool {
	if err == nil {
		return false
	}
	var w wrongChain
	if errors.As(err, &w) {
		return true
	}
	return retryableRe.MatchString(err.Error())
}

// wrongChain is an endpoint that answers but serves another network. It is
// skipped like a 429: a misconfigured fallback must not end the run, and
// signing for it would fail anyway.
type wrongChain struct{ url, got, want string }

func (w wrongChain) Error() string {
	return fmt.Sprintf("%s serves %s, not %s", w.url, w.got, w.want)
}

type pool struct {
	urls  []string
	cur   int
	sleep func(time.Duration)
	log   io.Writer
}

func newPool(urls []string) *pool {
	return &pool{urls: urls, sleep: poolSleep, log: os.Stderr}
}

// poolSleep is time.Sleep, swapped out by tests that count the waits.
var poolSleep = time.Sleep

func (p *pool) url() string { return p.urls[p.cur] }

// add appends endpoints learned late, once the chain id is known.
func (p *pool) add(urls ...string) { p.urls = dedup(append(p.urls, urls...)) }

// backoff is the wait before attempt i (i >= 1). Exponential, capped, and
// applied before EVERY retry, including the move to a different endpoint:
// fronts can share upstream limiters, so hopping without a pause is a burst by
// another name.
func backoff(i int) time.Duration {
	d := time.Second << (i - 1)
	if d > 8*time.Second || d <= 0 {
		d = 8 * time.Second
	}
	return d
}

// do runs fn against the current endpoint and moves along the list on a
// retryable refusal. Two rounds at most: a third pass over endpoints that have
// all just said no is the burst this is built not to send.
func (p *pool) do(what string, fn func(url string) error) error {
	if len(p.urls) == 0 {
		return fmt.Errorf("no RPC endpoint to %s", what)
	}
	var last error
	for i := 0; i < 2*len(p.urls); i++ {
		if i > 0 {
			d := backoff(i)
			fmt.Fprintf(p.log, "  rpc        waiting %s, then %s\n", d, p.url())
			p.sleep(d)
		}
		err := fn(p.url())
		if err == nil {
			return nil
		}
		if !retryable(err) {
			return err
		}
		last = err
		fmt.Fprintf(p.log, "  rpc        %s refused %s: %s\n", p.url(), what, oneLine(err))
		p.cur = (p.cur + 1) % len(p.urls)
	}
	return fmt.Errorf("every endpoint refused %s (%s), last: %w", what, strings.Join(p.urls, ", "), last)
}

// probeStatus asks one endpoint which network it serves. It is the health
// check AND the chain-id inference, in one request.
var probeStatus = func(url string) (string, error) {
	client := &http.Client{Timeout: 10 * time.Second}
	resp, err := client.Get(httpURL(url) + "/status")
	if err != nil {
		return "", fmt.Errorf("status: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("status: invalid status code received, %d", resp.StatusCode)
	}
	var body struct {
		Result struct {
			NodeInfo struct {
				Network string `json:"network"`
			} `json:"node_info"`
		} `json:"result"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<20)).Decode(&body); err != nil {
		return "", fmt.Errorf("status: %w", err)
	}
	if body.Result.NodeInfo.Network == "" {
		return "", fmt.Errorf("status: no network in the answer")
	}
	return body.Result.NodeInfo.Network, nil
}

// ---------------------------------------------------------------------------
// reading gnokey's own failures
// ---------------------------------------------------------------------------

var (
	gnokeyRPCFail = regexp.MustCompile(`unable to call RPC method (\w+)[^\n]*`)
	edgeRefusal   = regexp.MustCompile(`status code received, (403|429)`)
)

// gnokeyVerdict classifies a failed gnokey run.
type gnokeyVerdict int

const (
	gnokeyOther       gnokeyVerdict = iota
	gnokeyRetry                     // an RPC refused before anything could land: try the next endpoint
	gnokeyMaybeLanded               // the broadcast itself failed ambiguously: never re-run blind
	gnokeyTooOld                    // the chain refuses this gnokey build's encoding
)

// classifyGnokey reads gnokey's output after a failure. Everything before the
// broadcast (the account query, the simulate) is an abci_query, so a refusal
// there provably sent nothing. A broadcast refused by the EDGE (429, 403) never
// reached a node either. Any other broadcast failure, a 5xx or a timeout, may
// have landed, and re-running it would sign the same call again at the next
// sequence: twice, not once.
func classifyGnokey(out string) gnokeyVerdict {
	if strings.Contains(out, "non-canonical") {
		return gnokeyTooOld
	}
	m := gnokeyRPCFail.FindStringSubmatch(out)
	if m == nil {
		return gnokeyOther
	}
	line := m[0]
	if strings.HasPrefix(m[1], "broadcast") {
		if edgeRefusal.MatchString(line) {
			return gnokeyRetry
		}
		return gnokeyMaybeLanded
	}
	if retryableRe.MatchString(line) {
		return gnokeyRetry
	}
	return gnokeyOther
}

// minGnokey is the oldest gnokey a gno v1.7.1+ chain (onyx-1 today) accepts.
// Older builds sign an encoding the chain rejects as `non-canonical`, which
// reads like a corrupt transaction rather than an old binary.
const minGnokey = "v1.7.1"
