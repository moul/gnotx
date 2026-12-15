// Command gnotx runs a gnokey maketx whose gas was measured instead of guessed,
// against whichever public RPC front of the chain answers.
//
// It composes the transaction, asks the chain what it costs through
// .app/simulate, and only then hands gnokey the numbers. Simulation needs no
// signature for a send or a call (only messages that carry code have their
// signature verified on the simulate path), which is what lets it size a
// transaction it cannot sign.
//
// gnokey still does the signing, so the password prompt is the usual one and
// this program never sees a private key.
//
// addpkg and run carry code, so the keyless trick cannot size them; gnotx then
// runs a second gnokey pass with `-simulate only`, which signs a transaction
// that is never broadcast and reads the gas the chain reports.
//
//	gnotx maketx call -pkgpath gno.land/r/demo/foo -func Bar -broadcast -chainid onyx-1 mykey
//	gnotx send -to g1... -amount 5
//	gnotx call -pkgpath gno.land/r/demo/foo -func Bar -args 1
//	gnotx addpkg -pkgpath gno.land/r/demo/thing -pkgdir ./thing -chain onyx
package main

import (
	"bytes"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/gnolang/gno/gno.land/pkg/gnoclient"
	"github.com/gnolang/gno/gno.land/pkg/sdk/vm"
	gno "github.com/gnolang/gno/gnovm/pkg/gnolang"
	"github.com/gnolang/gno/tm2/pkg/crypto"
	"github.com/gnolang/gno/tm2/pkg/sdk/bank"
	"github.com/gnolang/gno/tm2/pkg/std"

	"github.com/moul/gnotx/internal/gnochain"
)

const (
	exitOK       = 0
	exitError    = 1
	exitUsage    = 2
	exitDegraded = 3 // ran fine, but the transaction would not succeed
)

// probeGas is the ceiling the sizing transaction carries. It is never charged:
// simulation reports what the messages actually used, and a ceiling too low
// would cut the measurement short at exactly the number we are trying to learn.
const probeGas = 100_000_000

// addPkgProbeGas is the ceiling of the addpkg measuring pass, an order of
// magnitude above probeGas: a deploy is the most expensive message there is
// and its cost spreads over two orders of magnitude, so a 100M ceiling would
// cut many measurements short. It is never paid: the pass is -simulate only.
const addPkgProbeGas = 900_000_000

// addPkgGasUsed reads the gas figure out of a `gnokey maketx ... -simulate only`
// run. gnokey prints it as its own line.
var addPkgGasUsed = regexp.MustCompile(`(?m)^GAS USED:\s+(\d+)\s*$`)

// gnokeyErrorBanner is what gnokey prints when the simulated message FAILED.
// It has to be matched in the output rather than inferred from the exit
// status: a simulate-only run the chain refused still exits 0, with a real
// looking GAS USED line above the banner.
const gnokeyErrorBanner = "--= Error =--"

func main() { os.Exit(run(os.Args[1:])) }

func run(args []string) int {
	if len(args) == 0 || args[0] == "-h" || args[0] == "--help" || args[0] == "help" {
		usage()
		return exitOK
	}
	switch args[0] {
	case "send":
		return runSend(args[1:])
	case "call":
		return runCall(args[1:])
	case "addpkg":
		return runAddPkg(args[1:])
	case "maketx":
		return runMaketx(args[1:])
	}
	// A first argument that is not a verb is read by its shape: a realm path
	// is a call, a g1 address a send, a .gno file a run, a directory a deploy.
	if verb := routeLone(args[0], func(p string) bool {
		fi, err := os.Stat(p)
		return err == nil && fi.IsDir()
	}); verb != "" {
		return runMaketx(append([]string{verb}, args...))
	}
	fmt.Fprintf(os.Stderr, "gnotx: unknown command %q\n\n", args[0])
	usage()
	return exitUsage
}

func usage() {
	fmt.Fprint(os.Stderr, `gnotx - gnokey maketx with the gas measured, not guessed

  gnotx maketx <call|send|addpkg|run> [gnokey flags] <key>
               a drop-in for gnokey maketx: same flags, plus RPC fallback,
               measured gas and an inferred chain id. gnotx maketx -h.
  gnotx gno.land/r/demo/foo.Bar [flags]   a lone path, address, .gno file or
               directory is read as call, send, run or addpkg.

  gnotx send   -to <g1...> -amount <GNOT> [-memo M]
  gnotx call   -pkgpath <path> -func <F> [-args A]... [-send <GNOT>]
  gnotx addpkg -pkgpath <path> -pkgdir <dir> [-deposit <GNOT>]

It simulates first, sizes gas_wanted off what the chain says the transaction
really costs, derives gas_fee from that as a RATIO (the ante handler compares
gas_fee/gas_wanted against the gas price, so a flat fee that clears at one
ceiling bounces at a higher one), prints both, and then runs gnokey.

gnokey does the signing. The password prompt is the usual one, and this program
never sees a private key.

Flags of send, call and addpkg:

  -key      <name>     gnokey key to sign with ($GNOTX_KEY, then the config,
                       then the only key in the keybase)
  -from     <g1...>    the signer's address, for the simulation (default: the key's)
  -chain    mainnet    mainnet | onyx | staging | local, or a chain id
  -home     <dir>      gnokey keybase to use, when it is not the default one
  -password-file <f>   read the passphrase from this file instead of prompting
  -margin   150        gas_wanted as a percentage of measured gas_used
  -fee-pct  1000       gas_fee as a percentage of the ante floor
  -print               emit the gnokey command and run nothing
  -n                   simulate and report, compose nothing

addpkg only:

  -pkgpath  <path>     where the package lands on chain (required)
  -pkgdir   <dir>      the directory holding its .gno files (required)
  -deposit  <GNOT>     max storage deposit
  -live-wait 45s       how long to watch for the approver after broadcasting

addpkg cannot be sized without a signature: the chain verifies one before
simulating any message that carries code. So it signs a -simulate only
transaction to MEASURE, which broadcasts nothing and costs nothing, and only
then composes the real one. That is two password prompts, or none with
-password-file. -n and -print never broadcast.

Config: $XDG_CONFIG_HOME/gnotx/config.toml (or $GNOTX_CONFIG).
`)
}

type opts struct {
	chain    string
	key      string
	from     string
	memo     string
	home     string
	passFile string
	margin   int64
	feePct   int64
	print    bool
	dry      bool

	cfg     config
	rpc     *pool    // the endpoints, resolved once, see rpcPool
	skipped []string // private endpoints the probe dropped, and why
}

// rpcPool is the ordered endpoint list of o.chain: the private endpoints that
// passed the probe, then the public ones (or the env / config list).
func (o *opts) rpcPool() *pool {
	if o.rpc == nil {
		var urls []string
		if c, err := gnochain.Lookup(o.chain); err == nil {
			urls, o.skipped = endpointsFor(c.ChainID, o.cfg, os.Getenv)
		}
		o.rpc = newPool(urls)
	}
	return o.rpc
}

// dial opens a client on url, or on the pool's current endpoint when url is
// empty.
func (o *opts) dial(url string) (*gnochain.Client, error) {
	c, err := gnochain.Lookup(o.chain)
	if err != nil {
		return nil, err
	}
	if url == "" {
		p := o.rpcPool()
		if len(p.urls) == 0 {
			return nil, fmt.Errorf("no RPC endpoint known for %s", c.ChainID)
		}
		url = p.url()
	}
	c.RPC = httpURL(url)
	return gnochain.DialChain(c)
}

// printRPC is the summary line naming the endpoint in use, and under -n the
// private endpoints that were skipped.
func (o *opts) printRPC() {
	c, err := gnochain.Lookup(o.chain)
	p := o.rpcPool()
	if err != nil || len(p.urls) == 0 {
		return
	}
	fmt.Printf("  rpc        %s (%s, %s)\n", p.url(), c.ChainID, rpcKind(p.url(), c.ChainID))
	if o.dry {
		for _, s := range o.skipped {
			fmt.Printf("  %s\n", s)
		}
	}
}

func (o *opts) bind(fs *flag.FlagSet) {
	fs.StringVar(&o.chain, "chain", "", "chain name or id (default: $GNOTX_CHAINID, the config, then mainnet)")
	fs.StringVar(&o.key, "key", "", "gnokey key name to sign with (default: $GNOTX_KEY, the config, then the only key)")
	fs.StringVar(&o.from, "from", "", "the signer's address, used for the simulation (default: the key's)")
	fs.StringVar(&o.memo, "memo", "", "transaction memo; it is public and permanent")
	fs.StringVar(&o.home, "home", "", "gnokey keybase directory; empty means gnokey's own default")
	fs.StringVar(&o.passFile, "password-file", "",
		"file holding the key's passphrase, fed to gnokey on stdin; never put a passphrase in argv")
	fs.Int64Var(&o.margin, "margin", 150, "gas_wanted as a percentage of measured gas_used")
	fs.Int64Var(&o.feePct, "fee-pct", 1000, "gas_fee as a percentage of the ante floor")
	fs.BoolVar(&o.print, "print", false, "emit the gnokey command and run nothing")
	fs.BoolVar(&o.dry, "n", false, "simulate and report, compose nothing")
}

// settle fills the chain, the key and the signer's address from the
// environment, the config and the keybase, for whatever the flags left empty.
func (o *opts) settle(cfg config, getenv func(string) string, keys func(home string) ([]gnochain.Key, error)) error {
	o.chain = firstNonEmpty(o.chain, getenv("GNOTX_CHAINID"), cfg.ChainID, gnochain.Mainnet.Name)
	o.key = firstNonEmpty(o.key, getenv("GNOTX_KEY"), cfg.Key)
	if o.key != "" && o.from != "" {
		return nil
	}
	list, err := keys(o.home)
	if o.key == "" {
		if err != nil {
			return fmt.Errorf("no key: pass -key or set GNOTX_KEY (%v)", err)
		}
		if len(list) != 1 {
			return fmt.Errorf("no key: pass -key, set GNOTX_KEY, or set key in %s (%d keys in `gnokey list%s`)",
				configPath(), len(list), homeFlag(o.home))
		}
		o.key = list[0].Name
	}
	if k, ok := gnochain.FindKey(list, o.key); ok {
		o.key = k.Name
		if o.from == "" {
			o.from = k.Address
		}
		return nil
	}
	if o.from == "" && isAddress(o.key) {
		o.from = o.key
	}
	if o.from == "" {
		if err != nil {
			return fmt.Errorf("cannot resolve key %q: %w", o.key, err)
		}
		return fmt.Errorf("key %q is not in `gnokey list%s`; pass -from", o.key, homeFlag(o.home))
	}
	return nil
}

func firstNonEmpty(ss ...string) string {
	for _, s := range ss {
		if s != "" {
			return s
		}
	}
	return ""
}

// parseOpts parses fs and settles what the flags left out.
func parseOpts(fs *flag.FlagSet, o *opts, args []string) int {
	if err := fs.Parse(args); err != nil {
		return exitUsage
	}
	cfg, err := loadConfig(configPath())
	if err != nil {
		return errf("config: %v", err)
	}
	o.cfg = cfg
	if err := o.settle(cfg, os.Getenv, gnochain.KeysAt); err != nil {
		return errf("%v", err)
	}
	return exitOK
}

func runSend(args []string) int {
	var o opts
	var to, amount string
	fs := newFlagSet("send")
	o.bind(fs)
	fs.StringVar(&to, "to", "", "recipient address (required)")
	fs.StringVar(&amount, "amount", "", "how much: 5000, 2.5, or 5000000000ugnot (required)")
	if code := parseOpts(fs, &o, args); code != exitOK {
		return code
	}
	if to == "" || amount == "" {
		fmt.Fprintln(os.Stderr, "gnotx send -to <g1...> -amount <GNOT>")
		return exitUsage
	}
	ugnot, err := gnochain.ParseGNOT(amount)
	if err != nil {
		return errf("-amount: %v", err)
	}
	if ugnot <= 0 {
		return errf("-amount must be positive")
	}
	from, err := crypto.AddressFromBech32(o.from)
	if err != nil {
		return errf("-from %q: %v", o.from, err)
	}
	dst, err := crypto.AddressFromBech32(to)
	if err != nil {
		return errf("-to %q: %v", to, err)
	}

	msg := bank.MsgSend{
		FromAddress: from,
		ToAddress:   dst,
		Amount:      std.MustParseCoins(strconv.FormatInt(ugnot, 10) + "ugnot"),
	}
	build := func(gasWanted, gasFee int64) (*std.Tx, error) {
		return gnoclient.NewSendTx(baseCfg(gasWanted, gasFee, o.memo), msg)
	}
	what := fmt.Sprintf("send %s GNOT to %s", gnochain.GNOT(ugnot), to)
	gnokeyArgs := func(gasWanted, gasFee int64) []string {
		a := []string{"maketx", "send",
			"-send", strconv.FormatInt(ugnot, 10) + "ugnot",
			"-to", to,
		}
		return append(a, tailArgs(&o, gasWanted, gasFee)...)
	}
	return sizeAndRun(&o, what, build, gnokeyArgs)
}

func runCall(args []string) int {
	var o opts
	var pkgPath, fn, send string
	var callArgs multiFlag
	fs := newFlagSet("call")
	o.bind(fs)
	fs.StringVar(&pkgPath, "pkgpath", "", "realm package path (required)")
	fs.StringVar(&fn, "func", "", "exported function (required)")
	fs.Var(&callArgs, "args", "one argument, repeatable, in order")
	fs.StringVar(&send, "send", "", "coins to send with the call: 1.5, or 1500000ugnot")
	if code := parseOpts(fs, &o, args); code != exitOK {
		return code
	}
	if pkgPath == "" || fn == "" {
		fmt.Fprintln(os.Stderr, "gnotx call -pkgpath <path> -func <F> [-args A]...")
		return exitUsage
	}
	from, err := crypto.AddressFromBech32(o.from)
	if err != nil {
		return errf("-from %q: %v", o.from, err)
	}
	var sendUgnot int64
	if send != "" {
		if sendUgnot, err = gnochain.ParseGNOT(send); err != nil {
			return errf("-send: %v", err)
		}
	}

	msg := vm.MsgCall{Caller: from, PkgPath: pkgPath, Func: fn, Args: callArgs}
	if sendUgnot > 0 {
		msg.Send = std.MustParseCoins(strconv.FormatInt(sendUgnot, 10) + "ugnot")
	}
	build := func(gasWanted, gasFee int64) (*std.Tx, error) {
		return gnoclient.NewCallTx(baseCfg(gasWanted, gasFee, o.memo), msg)
	}
	what := fmt.Sprintf("call %s.%s(%s)", pkgPath, fn, strings.Join(callArgs, ", "))
	gnokeyArgs := func(gasWanted, gasFee int64) []string {
		a := []string{"maketx", "call", "-pkgpath", pkgPath, "-func", fn}
		for _, v := range callArgs {
			a = append(a, "-args", v)
		}
		if sendUgnot > 0 {
			a = append(a, "-send", strconv.FormatInt(sendUgnot, 10)+"ugnot")
		}
		return append(a, tailArgs(&o, gasWanted, gasFee)...)
	}
	return sizeAndRun(&o, what, build, gnokeyArgs)
}

// sizeAndRun is the whole point: measure, size, show the working, then hand it
// to gnokey.
func sizeAndRun(o *opts, what string,
	build func(gasWanted, gasFee int64) (*std.Tx, error),
	gnokeyArgs func(gasWanted, gasFee int64) []string,
) int {
	chain, err := gnochain.Lookup(o.chain)
	if err != nil {
		return errf("%v", err)
	}

	// Give the simulation the signer's public key, so a first-ever transaction
	// can be sized too. A missing key here is not fatal: an account that has
	// already transacted needs nothing.
	pub, perr := gnochain.PubKeyForKeyAt(o.home, o.key)
	if perr != nil {
		fmt.Fprintf(os.Stderr, "note: could not resolve the pubkey for key %q (%v).\n"+
			"      Sizing still works if this account has already transacted on %s.\n", o.key, perr, o.chain)
	}

	probe, err := build(probeGas, gnochain.GasFeeAt(probeGas, o.feePct))
	if err != nil {
		return errf("compose: %v", err)
	}

	// A refusal here is the chain saying the transaction would fail, which is
	// worth knowing before paying a fee rather than after. A refusal by the
	// endpoint (429, a dead node) moves to the next one instead.
	var gasWanted, used int64
	err = o.rpcPool().do("the simulation", func(url string) error {
		c, err := o.dial(url)
		if err != nil {
			return err
		}
		if perr == nil {
			c.ProbePubKey = pub
		}
		gasWanted, used, err = c.SizeGas(probe, o.margin)
		return err
	})
	if err != nil {
		fmt.Fprintf(os.Stderr, "gnotx: the chain would not run this, so there is nothing to size.\n  %v\n", err)
		return exitDegraded
	}
	gasFee := gnochain.GasFeeAt(gasWanted, o.feePct)

	fmt.Printf("%s\n", what)
	o.printRPC()
	fmt.Printf("  measured   %d gas used (simulated on %s, nothing was signed)\n", used, chain.ChainID)
	fmt.Printf("  gas-wanted %d  (%d%% of measured, a ceiling you are not charged for)\n", gasWanted, o.margin)
	fmt.Printf("  gas-fee    %dugnot = %s GNOT  (%d%% of the ante floor, and paid in full either way)\n",
		gasFee, gnochain.GNOT(gasFee), o.feePct)

	args := gnokeyArgs(gasWanted, gasFee)
	if o.dry {
		return exitOK
	}
	if o.print {
		printGnokey(o, args)
		return exitOK
	}
	fmt.Printf("\n  running    %s\n\n", displayCommand(o, args))
	if err := runGnokey(o, args, os.Stdout); err != nil {
		return errf("gnokey: %v", err)
	}
	return exitOK
}

// tailArgs are the flags every maketx subcommand takes, in one place so the
// send and call paths cannot drift apart on the ones that matter.
func tailArgs(o *opts, gasWanted, gasFee int64) []string {
	a := []string{
		"-gas-wanted", strconv.FormatInt(gasWanted, 10),
		"-gas-fee", strconv.FormatInt(gasFee, 10) + "ugnot",
	}
	if o.memo != "" {
		a = append(a, "-memo", o.memo)
	}
	a = append(a, o.commonArgs()...)
	return append(a, "-broadcast", o.key)
}

// commonArgs are the flags that decide WHICH chain and WHICH keybase, shared by
// the real pass and the addpkg measuring pass so the two cannot disagree: a
// measuring pass against another keybase would size a transaction for one
// account and send it from another.
func (o *opts) commonArgs() []string {
	var a []string
	if chain, err := gnochain.Lookup(o.chain); err == nil {
		remote := chain.RPC
		if p := o.rpcPool(); len(p.urls) > 0 {
			remote = p.url()
		}
		a = append(a, "-chainid", chain.ChainID, "-remote", remote)
	}
	if o.home != "" {
		a = append(a, "-home", o.home)
	}
	if o.passFile != "" {
		a = append(a, "-insecure-password-stdin")
	}
	return a
}

func baseCfg(gasWanted, gasFee int64, memo string) gnoclient.BaseTxCfg {
	return gnoclient.BaseTxCfg{
		GasFee:    strconv.FormatInt(gasFee, 10) + "ugnot",
		GasWanted: gasWanted,
		Memo:      memo,
	}
}

// shellJoin renders args so the printed line can be pasted verbatim, quoting
// only what needs it.
func shellJoin(args []string) string {
	out := make([]string, 0, len(args))
	for _, a := range args {
		if a == "" || strings.ContainsAny(a, " \t\n\"'\\$`") {
			out = append(out, "'"+strings.ReplaceAll(a, "'", `'\''`)+"'")
			continue
		}
		out = append(out, a)
	}
	return strings.Join(out, " ")
}

func newFlagSet(name string) *flag.FlagSet {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(os.Stderr)
	return fs
}

func errf(format string, a ...any) int {
	fmt.Fprintf(os.Stderr, "gnotx: "+format+"\n", a...)
	return exitError
}

type multiFlag []string

func (m *multiFlag) String() string { return strings.Join(*m, ",") }
func (m *multiFlag) Set(v string) error {
	*m = append(*m, v)
	return nil
}

// ---------------------------------------------------------------------------
// addpkg
// ---------------------------------------------------------------------------

// defaultLiveWait is how long addpkg watches for the approver after a
// successful broadcast. An enable usually lands one or two blocks behind the
// submission, a few seconds; 45s means a timeout is a real signal.
const defaultLiveWait = 45 * time.Second

func runAddPkg(args []string) int {
	var o opts
	var pkgPath, pkgDir, deposit string
	var liveWait time.Duration
	fs := newFlagSet("addpkg")
	o.bind(fs)
	fs.StringVar(&pkgPath, "pkgpath", "", "package path on chain (required)")
	fs.StringVar(&pkgDir, "pkgdir", "", "directory holding the .gno files (required)")
	fs.StringVar(&deposit, "deposit", "", "max storage deposit: 1.5, or 1500000ugnot")
	fs.DurationVar(&liveWait, "live-wait", defaultLiveWait, "how long to watch for the approver after broadcasting")
	if code := parseOpts(fs, &o, args); code != exitOK {
		return code
	}
	if pkgPath == "" || pkgDir == "" {
		fmt.Fprintln(os.Stderr, "gnotx addpkg -pkgpath <path> -pkgdir <dir>")
		return exitUsage
	}
	from, err := crypto.AddressFromBech32(o.from)
	if err != nil {
		return errf("-from %q: %v", o.from, err)
	}
	var depositUgnot int64
	if deposit != "" {
		if depositUgnot, err = gnochain.ParseGNOT(deposit); err != nil {
			return errf("-deposit: %v", err)
		}
	}

	// MPUserAll is what gnokey's own addpkg reads with, so the package gnotx
	// measures is byte for byte the one gnokey will send.
	memPkg, err := gno.ReadMemPackage(pkgDir, pkgPath, gno.MPUserAll)
	if err != nil {
		return errf("read %s: %v", pkgDir, err)
	}

	msg := vm.MsgAddPackage{Creator: from, Package: memPkg}
	if depositUgnot > 0 {
		msg.MaxDeposit = std.MustParseCoins(strconv.FormatInt(depositUgnot, 10) + "ugnot")
	}

	// The gnokey argv, minus the two gas flags, which differ between the
	// measuring pass and the real one.
	base := []string{"maketx", "addpkg", "-pkgpath", pkgPath, "-pkgdir", pkgDir}
	if depositUgnot > 0 {
		base = append(base, "-max-deposit", strconv.FormatInt(depositUgnot, 10)+"ugnot")
	}

	fmt.Printf("addpkg %s from %s (%d files, %d bytes)\n",
		pkgPath, pkgDir, len(memPkg.Files), memPkgBytes(memPkg))
	o.printRPC()

	used, how, err := measureAddPkg(&o, msg, base)
	if err != nil {
		fmt.Fprintf(os.Stderr, "gnotx: this deploy could not be measured, so there is no honest number to ship.\n  %v\n", err)
		return exitDegraded
	}

	gasWanted := used * max(o.margin, 100) / 100
	gasFee := gnochain.GasFeeAt(gasWanted, o.feePct)

	fmt.Printf("  measured   %d gas used (%s)\n", used, how)
	fmt.Printf("  gas-wanted %d  (%d%% of measured, a ceiling you are not charged for)\n", gasWanted, o.margin)
	fmt.Printf("  gas-fee    %dugnot = %s GNOT  (%d%% of the ante floor, and paid in full either way)\n",
		gasFee, gnochain.GNOT(gasFee), o.feePct)

	full := append(append([]string{}, base...), tailArgs(&o, gasWanted, gasFee)...)
	if o.dry {
		fmt.Printf("\n  would run  %s\n", displayCommand(&o, full))
		return exitOK
	}
	if o.print {
		printGnokey(&o, full)
		return exitOK
	}
	fmt.Printf("\n  running    %s\n\n", displayCommand(&o, full))
	if err := runGnokey(&o, full, os.Stdout); err != nil {
		return errf("gnokey: %v", err)
	}
	return reportParked(&o, pkgPath, liveWait)
}

// measureAddPkg gets a real gas figure for a deploy, by the cheapest route the
// chain allows, and names which one answered:
//
//  1. the keyless simulate the other verbs use. It works only on a chain that
//     does not verify signatures on simulate for code-carrying messages (an
//     old node, a dev node). Free, prompts for nothing.
//  2. `gnokey maketx addpkg ... -simulate only`, which signs and never
//     broadcasts.
//
// There is deliberately no third tier: a deploy's cost is dominated by what it
// imports and what its init does, not by its size, so a size-derived number
// would look measured and be a guess.
func measureAddPkg(o *opts, msg vm.MsgAddPackage, base []string) (used int64, how string, err error) {
	keyless, keylessErr := measureKeyless(o, msg)
	if keylessErr == nil {
		return keyless, "keyless simulation on " + o.chain + ", nothing was signed", nil
	}

	fmt.Printf("  keyless    refused: %s\n", oneLine(keylessErr))
	fmt.Printf("             expected: a deploy carries code, so the chain verifies a real signature before simulating.\n")

	signed, signedErr := measureSigned(o, base)
	if signedErr == nil {
		return signed, "signed `-simulate only` pass on " + o.chain + ", nothing was broadcast", nil
	}
	return 0, "", fmt.Errorf("keyless simulation refused, which is expected for a message that carries code:\n%s\n"+
		"  and the signed `-simulate only` pass also failed:\n%s",
		indent(firstErrorLines(keylessErr.Error()), "    "),
		indent(firstErrorLines(signedErr.Error()), "    "))
}

// measureKeyless is the send/call trick applied to a deploy. Expected to fail
// on a current chain, tried anyway because when it works it costs nothing.
func measureKeyless(o *opts, msg vm.MsgAddPackage) (int64, error) {
	c, err := o.dial("")
	if err != nil {
		return 0, err
	}
	if pub, perr := gnochain.PubKeyForKeyAt(o.home, o.key); perr == nil {
		c.ProbePubKey = pub
	}
	probe, err := gnoclient.NewAddPackageTx(baseCfg(addPkgProbeGas, gnochain.GasFeeAt(addPkgProbeGas, 100), o.memo), msg)
	if err != nil {
		return 0, fmt.Errorf("compose: %w", err)
	}
	return c.Measure(probe)
}

// measureSigned runs gnokey once with -simulate only and reads the gas the
// chain reports. The fee on this pass is the bare floor: it is never charged,
// and ten times the floor on a 900M ceiling could fail with "insufficient
// funds" on an account that could afford the real transaction.
func measureSigned(o *opts, base []string) (int64, error) {
	args := append(append([]string{}, base...), []string{
		"-gas-wanted", strconv.FormatInt(addPkgProbeGas, 10),
		"-gas-fee", strconv.FormatInt(gnochain.GasFeeAt(addPkgProbeGas, 100), 10) + "ugnot",
	}...)
	args = append(args, o.commonArgs()...)
	args = append(args, "-broadcast", "-simulate", "only", o.key)

	fmt.Printf("  measuring  %s\n", displayCommand(o, args))
	var out bytes.Buffer
	runErr := runGnokey(o, args, &out)
	return parseSimulateOutput(out.String(), runErr)
}

// parseSimulateOutput turns one `-simulate only` run into a gas figure or a
// refusal. The error banner is checked before the number is believed, because
// a FAILED simulation still prints a real looking GAS USED line, and gnokey
// exits 0 on it.
func parseSimulateOutput(text string, runErr error) (int64, error) {
	m := addPkgGasUsed.FindStringSubmatch(text)
	if strings.Contains(text, gnokeyErrorBanner) {
		got := "its"
		if m != nil {
			got = m[1]
		}
		return 0, fmt.Errorf("the chain ran this and it FAILED, so %s gas is not a number to ship:\n%s",
			got, indent(firstErrorLines(text), "    "))
	}
	if m == nil {
		if runErr != nil {
			return 0, fmt.Errorf("%w: %s", runErr, firstLines(text, 6))
		}
		return 0, fmt.Errorf("gnokey printed no GAS USED line: %s", firstLines(text, 6))
	}
	if runErr != nil {
		return 0, fmt.Errorf("%w: %s", runErr, firstLines(text, 6))
	}
	used, err := strconv.ParseInt(m[1], 10, 64)
	if err != nil {
		return 0, fmt.Errorf("unreadable GAS USED %q: %w", m[1], err)
	}
	if used <= 0 {
		return 0, fmt.Errorf("gnokey reported %d gas used, which is not a measurement: %s", used, firstLines(text, 6))
	}
	return used, nil
}

// reportParked says what a successful broadcast actually achieved, which on a
// chain running code_submission_policy "inert" is NOT a deployment: the bytes
// are stored and inert until an approver sends MsgEnablePackage. It watches
// for that, and a timeout is a warning rather than a failure.
func reportParked(o *opts, pkgPath string, wait time.Duration) int {
	c, err := o.dial("")
	if err != nil {
		fmt.Fprintf(os.Stderr, "\ngnotx: broadcast succeeded, but %v\n", err)
		return exitOK
	}
	policy, perr := c.Param("vm:p:code_submission_policy")
	policy = strings.Trim(strings.TrimSpace(policy), `"`)

	fmt.Printf("\n  PARKED     %s\n", pkgPath)
	if perr == nil && policy != "" {
		fmt.Printf("             code_submission_policy is %q on %s: the bytes are stored and inert.\n", policy, c.Chain.ChainID)
	} else {
		fmt.Printf("             the bytes are stored; whether they run depends on this chain's code_submission_policy.\n")
	}
	fmt.Printf("             A package approver enables them with MsgEnablePackage. Until that lands,\n")
	fmt.Printf("             nothing at this path answers.\n")

	fmt.Printf("  watching   up to %s for the approver\n", wait)
	ctx, cancel := context.WithTimeout(context.Background(), wait+30*time.Second)
	defer cancel()
	elapsed, live, err := c.WaitLive(ctx, pkgPath, wait, 2*time.Second)
	switch {
	case err != nil:
		fmt.Fprintf(os.Stderr, "  WARNING    could not tell whether it went live: %v\n", err)
	case live:
		fmt.Printf("  ENABLED    live after %s\n", elapsed.Round(100*time.Millisecond))
	default:
		fmt.Fprintf(os.Stderr, "  WARNING    still parked after %s. The upload succeeded; the approver did not act.\n",
			elapsed.Round(time.Second))
		fmt.Fprintf(os.Stderr, "             Re-check with: gnokey query vm/qfile -data %q -remote %s\n", pkgPath, c.Chain.RPC)
	}
	return exitOK
}

// ---------------------------------------------------------------------------
// running gnokey, with a passphrase that never reaches argv
// ---------------------------------------------------------------------------

// runGnokey runs one gnokey invocation, feeding the passphrase on stdin when
// -password-file is set. Never argv (ps and /proc publish it), never an
// environment variable (/proc/<pid>/environ does): gnokey's own
// -insecure-password-stdin is the one documented way in.
func runGnokey(o *opts, args []string, out io.Writer) error {
	cmd := exec.Command("gnokey", args...)
	cmd.Stdout, cmd.Stderr = out, out
	if o.passFile == "" {
		cmd.Stdin = os.Stdin
		if out == io.Writer(os.Stdout) {
			cmd.Stdout, cmd.Stderr = os.Stdout, os.Stderr
		}
		return cmd.Run()
	}
	feed, err := passphraseFeed(o.passFile)
	if err != nil {
		return err
	}
	cmd.Stdin = strings.NewReader(feed)
	return cmd.Run()
}

// passphraseFeed reads the passphrase file and returns what to write to
// gnokey's stdin.
//
// TWO lines, not one: more than one gnokey path prompts twice, and a single
// line then dies with `unable to get provided passphrase, EOF`, which reads
// like a broken key rather than a short stdin. A trailing newline in the file
// is stripped, or every editor-written file would authenticate as empty.
func passphraseFeed(path string) (string, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return "", fmt.Errorf("-password-file: %w", err)
	}
	if fi, serr := os.Stat(path); serr == nil && fi.Mode().Perm()&0o077 != 0 {
		fmt.Fprintf(os.Stderr, "note: %s is mode %04o, readable beyond its owner. chmod 600 it.\n",
			path, fi.Mode().Perm())
	}
	pass := strings.TrimRight(string(raw), "\r\n")
	if pass == "" {
		return "", errors.New("-password-file " + path + " is empty")
	}
	return pass + "\n" + pass + "\n", nil
}

// displayCommand renders a gnokey invocation for a human to read or paste.
// With -password-file it renders the stdin feed as a pipeline that reads the
// FILE, so the printed line is runnable and carries no secret.
func displayCommand(o *opts, args []string) string {
	cmd := "gnokey " + shellJoin(args)
	if o.passFile == "" {
		return cmd
	}
	q := shellJoin([]string{o.passFile})
	return fmt.Sprintf(`printf '%%s\n%%s\n' "$(cat %s)" "$(cat %s)" | %s`, q, q, cmd)
}

func printGnokey(o *opts, args []string) {
	fmt.Printf("\n%s\n", displayCommand(o, args))
}

// ---------------------------------------------------------------------------
// small helpers
// ---------------------------------------------------------------------------

func memPkgBytes(p *std.MemPackage) int {
	n := 0
	for _, f := range p.Files {
		n += len(f.Name) + len(f.Body)
	}
	return n
}

func firstLines(s string, n int) string {
	lines := strings.Split(strings.TrimSpace(s), "\n")
	if len(lines) > n {
		lines = lines[:n]
	}
	return strings.Join(lines, "\n")
}

// firstErrorLines returns gnokey's output from the error banner on, without
// the node's stack trace.
func firstErrorLines(s string) string {
	i := strings.Index(s, gnokeyErrorBanner)
	if i < 0 {
		return firstLines(s, 6)
	}
	rest := s[i:]
	if j := strings.Index(rest, "Stack Trace:"); j > 0 {
		rest = rest[:j]
	}
	return firstLines(rest, 10)
}

func indent(s, pad string) string {
	lines := strings.Split(strings.TrimRight(s, "\n"), "\n")
	for i, l := range lines {
		lines[i] = pad + l
	}
	return strings.Join(lines, "\n")
}

// oneLine squeezes an error down to the sentence worth printing on a status
// line, without the banner and stack trace glued to it.
func oneLine(err error) string {
	s := err.Error()
	if i := strings.Index(s, gnokeyErrorBanner); i >= 0 {
		s = s[:i]
	}
	s = strings.TrimSpace(strings.SplitN(s, "\n", 2)[0])
	return strings.TrimRight(s, ": ")
}
