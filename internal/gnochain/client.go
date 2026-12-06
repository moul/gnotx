package gnochain

import (
	"fmt"
	"strings"

	"github.com/gnolang/gno/gno.land/pkg/gnoclient"
	rpcclient "github.com/gnolang/gno/tm2/pkg/bft/rpc/client"
	"github.com/gnolang/gno/tm2/pkg/crypto"
	"github.com/gnolang/gno/tm2/pkg/std"
)

// Client talks to one chain. It embeds gnoclient for the upstream surface and
// adds the queries upstream does not expose.
type Client struct {
	Chain Chain
	gnoclient.Client

	// ProbePubKey is the signer's public key, used only to make a SIMULATED
	// transaction's placeholder signature acceptable to the ante handler when
	// the chain does not know the account yet. Never used for signing.
	ProbePubKey crypto.PubKey
}

// Dial opens a client against the named chain.
func Dial(chainName string) (*Client, error) {
	c, err := Lookup(chainName)
	if err != nil {
		return nil, err
	}
	return DialChain(c)
}

// DialChain opens a client against an explicit chain.
func DialChain(c Chain) (*Client, error) {
	rc, err := rpcclient.NewHTTPClient(c.RPC)
	if err != nil {
		return nil, fmt.Errorf("dial %s: %w", c.RPC, err)
	}
	return &Client{Chain: c, Client: gnoclient.Client{RPCClient: rc}}, nil
}

// ABCI runs one abci_query and returns the raw response data. A failed query
// reports its error in the response body rather than in err; this checks both.
func (c *Client) ABCI(path, data string) ([]byte, error) {
	res, err := c.Query(gnoclient.QueryCfg{Path: path, Data: []byte(data)})
	if err != nil {
		return nil, fmt.Errorf("query %s: %w", path, Banned(err))
	}
	if err := res.Response.Error; err != nil {
		return nil, fmt.Errorf("query %s: %w: %s", path, err, res.Response.Log)
	}
	return res.Response.Data, nil
}

// Measure returns the gas a transaction really costs, by running it through
// .app/simulate.
//
// It sizes a transaction for an account whose key it does not hold: only
// messages that carry code (MsgRun, MsgAddPackage) have their signature
// verified on the simulate path. But "needs no signature" is not "needs no
// signatures field": std.Tx.ValidateBasic rejects an empty slice with
// `no signers`, so Measure fills in one placeholder per signer, carrying
// ProbePubKey when set.
//
// The probe must carry a gas ceiling well above the answer: a ceiling too low
// returns an out-of-gas error, not a smaller number.
func (c *Client) Measure(tx *std.Tx) (int64, error) {
	if len(tx.Signatures) == 0 {
		probe := *tx
		probe.Signatures = make([]std.Signature, len(tx.GetSigners()))
		if c.ProbePubKey != nil {
			for i := range probe.Signatures {
				probe.Signatures[i].PubKey = c.ProbePubKey
			}
		}
		tx = &probe
	}
	// gno v1.7.1+ chains refuse a transaction whose bytes are not the
	// canonical encoding, and gno modules before v1.7.1 wrote a zero
	// Signature.SessionAddr as a 40-character `g1qqq...` string, so every
	// keyless probe came back `non-canonical encoding of std.Tx`. The gno
	// module this builds against encodes it canonically, so upstream's
	// SimulateResult is used as is; TestProbeEncodingIsCanonical guards it.
	res, err := c.SimulateResult(tx)
	if err != nil {
		return 0, fmt.Errorf("simulate: %w", Banned(err))
	}
	if res.Error != nil {
		return 0, fmt.Errorf("simulate: %w: %s", res.Error, strings.TrimSpace(res.Log))
	}
	return res.GasUsed, nil
}

// SizeGas is Measure plus the headroom: pct percent of measured usage, at
// least 100. It is the number to pass as gas_wanted. The headroom is not free:
// the ante handler's fee floor scales with gas_wanted, not gas_used, and
// gas_fee is paid in full as offered.
func (c *Client) SizeGas(tx *std.Tx, pct int64) (wanted, used int64, err error) {
	if pct < 100 {
		pct = 100
	}
	used, err = c.Measure(tx)
	if err != nil {
		return 0, 0, err
	}
	return used * pct / 100, used, nil
}

// Param reads one chain parameter, e.g. "vm:p:storage_price".
func (c *Client) Param(key string) (string, error) {
	b, err := c.ABCI("params/"+key, "")
	if err != nil {
		return "", err
	}
	return string(b), nil
}

// Banned rewrites a bare 403 from the RPC edge into the sentence that helps:
// an RPC front that bans a host for reading too fast answers 403 on every path
// with no Retry-After, while the chain itself is fine.
func Banned(err error) error {
	if err == nil || !IsBanned(err) {
		return err
	}
	return fmt.Errorf("%w\n  This RPC front is refusing this host (HTTP 403), usually for reading\n"+
		"  too fast. It is not the chain being down and not a broken flag. It\n"+
		"  tends to lift within minutes: wait, or use another endpoint", err)
}

// IsBanned is the predicate half of [Banned].
func IsBanned(err error) bool {
	return err != nil && strings.Contains(err.Error(), "403")
}
