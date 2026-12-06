// Package gnochain describes how to reach a gno.land chain, measures a
// transaction against it, and reads the local gnokey keybase. It holds public
// material only and never touches a private key.
package gnochain

import (
	"fmt"
	"strings"
)

// Chain is one network: what to dial, and what to sign for.
type Chain struct {
	Name    string
	ChainID string
	RPC     string
	// Fallbacks are other public RPC fronts serving the same chain, tried in
	// order after RPC when it refuses (429, 5xx, a dead connection). They sit
	// behind different rate limiters, which is the point.
	Fallbacks []string
}

// Endpoints is RPC followed by every fallback, the order a caller should try.
func (c Chain) Endpoints() []string {
	return append([]string{c.RPC}, c.Fallbacks...)
}

// Known chains. Mainnet is the default.
var (
	Mainnet = Chain{
		Name: "mainnet", ChainID: "gnoland-1",
		RPC:       "https://rpc.gno.land:443",
		Fallbacks: []string{"https://rpc.onbloc.xyz:443"},
	}
	Onyx = Chain{
		Name: "onyx", ChainID: "onyx-1",
		RPC:       "https://rpc.onyx.testnets.gno.land:443",
		Fallbacks: []string{"https://onyx.rpc.onbloc.xyz:443"},
	}
	Staging = Chain{Name: "staging", ChainID: "staging", RPC: "https://rpc.staging.gno.land:443"}
	Local   = Chain{Name: "local", ChainID: "dev", RPC: "http://127.0.0.1:26657"}
)

var known = []Chain{Mainnet, Onyx, Staging, Local}

// Lookup resolves a chain by name or chain id. An empty name is mainnet.
func Lookup(name string) (Chain, error) {
	if name == "" {
		return Mainnet, nil
	}
	for _, c := range known {
		if c.Name == name || c.ChainID == name {
			return c, nil
		}
	}
	var names []string
	for _, c := range known {
		names = append(names, c.Name)
	}
	return Chain{}, fmt.Errorf("unknown chain %q (known: %s)", name, strings.Join(names, ", "))
}

// Known returns every chain this package knows how to reach.
func Known() []Chain { return append([]Chain(nil), known...) }
