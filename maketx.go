package main

// `gnotx maketx` is gnokey maketx's own command line, accepted as is, with
// three things gnokey cannot do on its own: survive a rate-limited RPC by
// moving to another front for the same chain, size the gas from a simulation
// when the command does not give it (or gives too little), and fill in the
// chain id when the command names only a remote.
//
// The design rule is that a command which needs none of that comes out the
// other side byte for byte as it went in: flags are kept as typed, in the
// order typed, and only the four values gnotx owns (-remote, -chainid,
// -gas-wanted, -gas-fee) are ever rewritten, in place.

import (
	"bufio"
	"bytes"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"

	"github.com/gnolang/gno/gno.land/pkg/gnoclient"
	"github.com/gnolang/gno/gno.land/pkg/sdk/vm"
	"github.com/gnolang/gno/tm2/pkg/crypto"
	"github.com/gnolang/gno/tm2/pkg/sdk/bank"
	"github.com/gnolang/gno/tm2/pkg/std"
	"golang.org/x/term"

	"github.com/moul/gnotx/internal/gnochain"
)

type flagKind int

const (
	fString flagKind = iota
	fBool
)

// gnokeyFlags is every flag `gnokey maketx <verb>` registers (BaseCfg,
// MakeTxCfg, and the per-verb configs of call, run, addpkg and send). The kind
// matters: a bool flag never eats the next token, so `-broadcast g1...` keeps
// the key where it is.
var gnokeyFlags = map[string]flagKind{
	// BaseCfg
	"home": fString, "remote": fString, "quiet": fBool, "insecure-password-stdin": fBool, "config": fString,
	// MakeTxCfg
	"gas-wanted": fString, "gas-fee": fString, "memo": fString, "broadcast": fBool, "simulate": fString,
	"gas-fee-margin": fString, "chainid": fString, "master": fString,
	// per verb
	"send": fString, "max-deposit": fString, "pkgpath": fString, "func": fString, "args": fString,
	"pkgdir": fString, "to": fString,
}

// gnotxFlags are this program's own, and gnokey never sees them. None shares a
// name with a gnokey flag.
var gnotxFlags = map[string]flagKind{
	"print": fBool, "n": fBool, "keep-gas": fBool, "margin": fString, "fee-pct": fString,
	"password-file": fString, "chain": fString, "key": fString,
}

var maketxVerbs = map[string]bool{"call": true, "run": true, "addpkg": true, "send": true}

type token struct {
	name  string   // flag name without dashes
	value string   // "true" for a bare bool
	raw   []string // exactly what was typed, replayed to gnokey as is
	own   bool     // a gnotx flag, never forwarded
}

type maketxCmd struct {
	verb string
	toks []token
	pos  []string
}

// parseMaketx reads gnokey's flag syntax (-f v, -f=v, --f, a bare bool) with
// one deliberate leniency: flags may come after positionals.
//
// A newer gnokey grows flags. Those pass through untouched. Their value is the
// next token unless that token starts with a dash or is the last one, which is
// the key.
func parseMaketx(verb string, args []string) (*maketxCmd, error) {
	m := &maketxCmd{verb: verb}
	for i := 0; i < len(args); i++ {
		a := args[i]
		if a == "--" {
			m.pos = append(m.pos, args[i+1:]...)
			break
		}
		if !strings.HasPrefix(a, "-") || a == "-" {
			m.pos = append(m.pos, a)
			continue
		}
		name := strings.TrimLeft(a, "-")
		val, hasVal := "", false
		if j := strings.IndexByte(name, '='); j >= 0 {
			name, val, hasVal = name[:j], name[j+1:], true
		}
		kind, known := gnokeyFlags[name]
		okind, own := gnotxFlags[name]
		if own {
			kind = okind
		}
		t := token{name: name, raw: []string{a}, own: own}
		switch {
		case hasVal:
			t.value = val
		case (known || own) && kind == fBool:
			t.value = "true"
		case known || own:
			if i+1 >= len(args) {
				return nil, fmt.Errorf("flag -%s needs a value", name)
			}
			i++
			t.value = args[i]
			t.raw = append(t.raw, args[i])
		default:
			if i+1 < len(args)-1 && !strings.HasPrefix(args[i+1], "-") {
				i++
				t.value = args[i]
				t.raw = append(t.raw, args[i])
			}
		}
		m.toks = append(m.toks, t)
	}
	return m, nil
}

func (m *maketxCmd) get(name string) string {
	v := ""
	for _, t := range m.toks {
		if t.name == name {
			v = t.value
		}
	}
	return v
}

func (m *maketxCmd) has(name string) bool {
	for _, t := range m.toks {
		if t.name == name {
			return true
		}
	}
	return false
}

func (m *maketxCmd) all(name string) []string {
	var out []string
	for _, t := range m.toks {
		if t.name == name {
			out = append(out, t.value)
		}
	}
	return out
}

func (m *maketxCmd) boolFlag(name string) bool {
	b, _ := strconv.ParseBool(m.get(name))
	return b
}

// set rewrites a flag IN PLACE, keeping the user's position for it, or appends
// it when absent. The spelling is kept when the value did not change, which is
// what makes an untouched command round-trip exactly.
func (m *maketxCmd) set(name, value string) {
	idx := -1
	out := m.toks[:0:0]
	for _, t := range m.toks {
		if t.name != name {
			out = append(out, t)
			continue
		}
		if idx >= 0 {
			continue // a repeated single-valued flag collapses to one
		}
		idx = len(out)
		if t.value != value {
			t = token{name: name, value: value, raw: []string{"-" + name, value}}
		}
		out = append(out, t)
	}
	if idx < 0 {
		out = append(out, token{name: name, value: value, raw: []string{"-" + name, value}})
	}
	m.toks = out
}

func (m *maketxCmd) setBool(name string) {
	if m.boolFlag(name) {
		return
	}
	m.drop(name)
	m.toks = append(m.toks, token{name: name, value: "true", raw: []string{"-" + name}})
}

func (m *maketxCmd) drop(name string) {
	out := m.toks[:0:0]
	for _, t := range m.toks {
		if t.name != name {
			out = append(out, t)
		}
	}
	m.toks = out
}

func (m *maketxCmd) clone() *maketxCmd {
	c := &maketxCmd{verb: m.verb}
	c.toks = append(c.toks, m.toks...)
	c.pos = append(c.pos, m.pos...)
	return c
}

// argv is the gnokey command line: every forwarded flag as typed, then the
// positionals, which gnokey's flag parser needs last.
func (m *maketxCmd) argv() []string {
	a := []string{"maketx", m.verb}
	for _, t := range m.toks {
		if !t.own {
			a = append(a, t.raw...)
		}
	}
	return append(a, m.pos...)
}

// ---------------------------------------------------------------------------
// resolving what the command did not say
// ---------------------------------------------------------------------------

// deps is everything resolution reads from the outside world, injectable so
// tests run without a keybase, a terminal or a chain.
type deps struct {
	cfg    config
	getenv func(string) string
	keys   func(home string) ([]gnochain.Key, error)
	ask    func(label string) (string, error) // nil off a terminal
	isDir  func(string) bool
}

func defaultDeps(cfg config) deps {
	d := deps{
		cfg:    cfg,
		getenv: os.Getenv,
		keys:   gnochain.KeysAt,
		isDir: func(p string) bool {
			fi, err := os.Stat(p)
			return err == nil && fi.IsDir()
		},
	}
	if isTTY(os.Stdin) {
		d.ask = askLine
	}
	return d
}

type resolved struct {
	keyArg    string // what gnokey gets as the key: a local name when there is one
	address   string // the signer, for the keyless simulation
	pubKey    crypto.PubKey
	chainID   string
	endpoints []string
	skipped   []string // private endpoints the probe dropped, and why
	notes     []string
}

func isAddress(s string) bool {
	if !strings.HasPrefix(s, "g1") {
		return false
	}
	_, err := crypto.AddressFromBech32(s)
	return err == nil
}

func isPkgPath(s string) bool { return strings.HasPrefix(s, "gno.land/") }

// splitPkgFunc reads `gno.land/r/demo/foo.Bar` as a path and a function. Only
// a dot in the LAST path element counts, because the domain has one too.
func splitPkgFunc(s string) (pkg, fn string) {
	slash := strings.LastIndexByte(s, '/')
	if dot := strings.IndexByte(s[slash+1:], '.'); dot >= 0 {
		return s[:slash+1+dot], s[slash+1+dot+1:]
	}
	return s, ""
}

var gnomodModule = regexp.MustCompile(`(?m)^\s*module\s*=?\s*"?([^"\s]+)"?`)

func modulePath(dir string) string {
	for _, f := range []string{"gnomod.toml", "gno.mod"} {
		if raw, err := os.ReadFile(filepath.Join(dir, f)); err == nil {
			if m := gnomodModule.FindSubmatch(raw); m != nil {
				return string(m[1])
			}
		}
	}
	return ""
}

// resolve fills what the command left out, in the order a reader would: what
// each positional means, who signs, what is still missing, which chain.
//
// A positional is read by its shape: a gno.land/ path is the package (and
// `path.Func` the function too), a directory is the package dir, a .gno file
// is the script, an address that is not one of your keys is the recipient, and
// whatever is left is the key. So the gnokey form, with the key last, is read
// exactly as gnokey reads it, and the short forms still mean something.
func resolve(m *maketxCmd, d deps) (*resolved, error) {
	r := &resolved{}
	home := m.get("home")
	keys, keysErr := d.keys(home)
	isLocal := func(s string) bool { _, ok := gnochain.FindKey(keys, s); return ok }

	var keyCands, files []string
	for i, p := range m.pos {
		switch {
		case (m.verb == "call" || m.verb == "addpkg") && !m.has("pkgpath") && isPkgPath(p):
			pkg, fn := splitPkgFunc(p)
			m.set("pkgpath", pkg)
			if fn != "" && m.verb == "call" && !m.has("func") {
				m.set("func", fn)
			}
		case m.verb == "addpkg" && !m.has("pkgdir") && d.isDir(p):
			m.set("pkgdir", p)
		case m.verb == "run" && len(files) == 0 && (strings.HasSuffix(p, ".gno") || d.isDir(p)):
			files = append(files, p)
		case m.verb == "send" && !m.has("to") && isAddress(p) && !isLocal(p) && (i < len(m.pos)-1 || len(m.pos) == 1):
			m.set("to", p)
		default:
			keyCands = append(keyCands, p)
		}
	}
	if len(keyCands) > 1 {
		return nil, fmt.Errorf("more than one key given: %s", strings.Join(keyCands, ", "))
	}

	// Who signs: the positional, -key, $GNOTX_KEY, the config, and last the
	// keybase's only key when it holds exactly one.
	key := ""
	if len(keyCands) == 1 {
		key = keyCands[0]
	}
	key = firstNonEmpty(key, m.get("key"), d.getenv("GNOTX_KEY"), d.cfg.Key)
	if key == "" && keysErr == nil && len(keys) == 1 {
		key = keys[0].Name
	}
	if key == "" {
		return nil, fmt.Errorf("no key: name one, or set GNOTX_KEY or key in the config (%d keys in `gnokey list%s`)",
			len(keys), homeFlag(home))
	}
	if k, ok := gnochain.FindKey(keys, key); ok {
		r.keyArg, r.address = k.Name, k.Address
		if pub, err := crypto.PubKeyFromBech32(k.PubKey); err == nil {
			r.pubKey = pub
		}
		if key == k.Address {
			r.notes = append(r.notes, fmt.Sprintf("key        %s is %q in the keybase", key, k.Name))
		}
	} else if isAddress(key) {
		// gnokey signs by address too; keep it, and simulate as it.
		r.keyArg, r.address = key, key
	} else if keysErr != nil {
		return nil, fmt.Errorf("cannot resolve key %q: %w", key, keysErr)
	} else {
		return nil, fmt.Errorf("key %q is not in `gnokey list%s`", key, homeFlag(home))
	}

	// What is still missing, asked for or refused.
	need := func(flag, label string) error {
		if m.get(flag) != "" {
			return nil
		}
		if d.ask == nil {
			return fmt.Errorf("missing -%s (%s); pass it, or run on a terminal to be asked", flag, label)
		}
		v, err := d.ask(label)
		if err != nil || v == "" {
			return fmt.Errorf("missing -%s", flag)
		}
		m.set(flag, v)
		return nil
	}
	switch m.verb {
	case "call":
		if err := need("pkgpath", "package path, e.g. gno.land/r/demo/foo"); err != nil {
			return nil, err
		}
		if err := need("func", "function to call"); err != nil {
			return nil, err
		}
	case "send":
		if err := need("to", "recipient address"); err != nil {
			return nil, err
		}
		if err := need("send", "amount, e.g. 1000000ugnot"); err != nil {
			return nil, err
		}
	case "addpkg":
		if !m.has("pkgdir") && modulePath(".") != "" {
			m.set("pkgdir", ".")
		}
		if err := need("pkgdir", "package directory"); err != nil {
			return nil, err
		}
		if !m.has("pkgpath") {
			if mod := modulePath(m.get("pkgdir")); mod != "" {
				m.set("pkgpath", mod)
			}
		}
		if err := need("pkgpath", "package path, e.g. gno.land/r/demo/foo"); err != nil {
			return nil, err
		}
	case "run":
		if len(files) == 0 {
			if d.ask == nil {
				return nil, errors.New("missing the .gno file to run")
			}
			f, err := d.ask(".gno file to run")
			if err != nil || f == "" {
				return nil, errors.New("missing the .gno file to run")
			}
			files = append(files, f)
		}
	}
	m.pos = append([]string{r.keyArg}, files...)

	// Which chain.
	chainID, remote := m.get("chainid"), m.get("remote")
	if name := m.get("chain"); name != "" && chainID == "" {
		c, err := gnochain.Lookup(name)
		if err != nil {
			return nil, err
		}
		chainID = c.ChainID
	}
	if chainID == "" && remote != "" {
		chainID = chainIDForRemote(remote, d.cfg, d.getenv)
	}
	if chainID == "" && remote == "" {
		chainID = firstNonEmpty(d.getenv("GNOTX_CHAINID"), d.cfg.ChainID)
		if c, err := gnochain.Lookup(chainID); chainID != "" && err == nil {
			chainID = c.ChainID
		}
	}
	if chainID == "" && remote == "" {
		if d.ask == nil {
			return nil, fmt.Errorf("no chain: pass -chainid (%s) or -remote", knownChainIDs())
		}
		v, err := d.ask("chain id (" + knownChainIDs() + ")")
		if err != nil || v == "" {
			return nil, errors.New("no chain")
		}
		if c, err := gnochain.Lookup(v); err == nil {
			v = c.ChainID
		}
		chainID = v
	}
	r.chainID = chainID
	if remote != "" {
		// An explicit -remote is the preference; the private tier is not probed.
		r.endpoints = dedup(append([]string{remote}, knownEndpoints(chainID, d.cfg, d.getenv)...))
	} else {
		r.endpoints, r.skipped = endpointsFor(chainID, d.cfg, d.getenv)
	}
	if len(r.endpoints) == 0 {
		return nil, fmt.Errorf("no RPC endpoint known for %q: pass -remote", chainID)
	}
	return r, nil
}

func knownChainIDs() string {
	var ids []string
	for _, c := range gnochain.Known() {
		ids = append(ids, c.ChainID)
	}
	return strings.Join(ids, ", ")
}

func homeFlag(home string) string {
	if home == "" {
		return ""
	}
	return " -home " + home
}

// ---------------------------------------------------------------------------
// gas
// ---------------------------------------------------------------------------

type gasIn struct {
	wanted int64  // 0 when the command gave none
	fee    string // "" when the command gave none
	used   int64  // 0 when nothing was measured
	margin int64
	feePct int64
	keep   bool
}

type gasOut struct {
	wanted int64
	fee    string
	notes  []string
}

func parseUgnot(s string) (int64, bool) {
	n, err := strconv.ParseInt(strings.TrimSuffix(s, "ugnot"), 10, 64)
	return n, err == nil && strings.HasSuffix(s, "ugnot")
}

// planGas decides the two numbers. The user's values win unless the chain has
// just said they cannot work: gas_wanted under what the simulation used runs
// out of gas, and a fee under gas_wanted/1000 is refused by the ante handler.
// Either is replaced, loudly, unless -keep-gas. When gas_wanted grows, the fee
// grows with it at the user's own price per gas, because the ante compares a
// ratio, not an amount.
func planGas(in gasIn) (gasOut, error) {
	var out gasOut
	measured := int64(0)
	if in.used > 0 {
		measured = in.used * max(in.margin, 100) / 100
	}
	out.wanted = in.wanted
	switch {
	case in.wanted == 0 && measured == 0:
		return out, errors.New("no -gas-wanted given and nothing measured one")
	case in.wanted == 0:
		out.wanted = measured
	case measured > 0 && in.wanted < in.used:
		if in.keep {
			out.notes = append(out.notes, fmt.Sprintf("WARNING    -gas-wanted %d is under the %d gas the simulation used; kept (-keep-gas), expect out of gas",
				in.wanted, in.used))
		} else {
			out.wanted = measured
			out.notes = append(out.notes, fmt.Sprintf("WARNING    -gas-wanted %d is under the %d gas the simulation used; using %d",
				in.wanted, in.used, measured))
		}
	}

	floor := gnochain.GasFeeAt(out.wanted, 100)
	if in.fee == "" {
		out.fee = strconv.FormatInt(gnochain.GasFeeAt(out.wanted, in.feePct), 10) + "ugnot"
		return out, nil
	}
	if in.keep {
		out.fee = in.fee
		if uf, ok := parseUgnot(in.fee); ok && uf < floor {
			out.notes = append(out.notes, fmt.Sprintf("WARNING    -gas-fee %s is under the %dugnot floor for %d gas; kept (-keep-gas)", in.fee, floor, out.wanted))
		}
		return out, nil
	}
	uf, ok := parseUgnot(in.fee)
	if !ok {
		out.fee = in.fee
		out.notes = append(out.notes, fmt.Sprintf("note       -gas-fee %s is not in ugnot, passed through unchecked", in.fee))
		return out, nil
	}
	fee := uf
	if in.wanted > 0 && out.wanted != in.wanted {
		fee = (uf*out.wanted + in.wanted - 1) / in.wanted
		out.notes = append(out.notes, fmt.Sprintf("gas-fee    %s scaled to %dugnot, the same price per gas at the new ceiling", in.fee, fee))
	}
	if fee < floor {
		nf := gnochain.GasFeeAt(out.wanted, in.feePct)
		out.notes = append(out.notes, fmt.Sprintf("WARNING    a %dugnot fee is under the %dugnot floor for %d gas, which the ante refuses; using %dugnot",
			fee, floor, out.wanted, nf))
		fee = nf
	}
	if fee == uf {
		out.fee = in.fee
	} else {
		out.fee = strconv.FormatInt(fee, 10) + "ugnot"
	}
	return out, nil
}

// ---------------------------------------------------------------------------
// measuring
// ---------------------------------------------------------------------------

// measureAt is one keyless simulation against one endpoint. A var so the
// fallback and the gas plan are testable without a chain.
var measureAt = func(url, chainID string, pub crypto.PubKey, tx *std.Tx) (int64, error) {
	c, err := gnochain.DialChain(gnochain.Chain{Name: chainID, ChainID: chainID, RPC: httpURL(url)})
	if err != nil {
		return 0, err
	}
	c.ProbePubKey = pub
	return c.Measure(tx)
}

func parseCoins(flag, s string) (std.Coins, error) {
	if s == "" {
		return nil, nil
	}
	c, err := std.ParseCoins(s)
	if err != nil {
		return nil, fmt.Errorf("-%s %q: %w", flag, s, err)
	}
	return c, nil
}

// keylessTx composes the probe for a call or a send. It returns nil for what
// the chain will not simulate without a real signature (run and addpkg carry
// code) or what gnotx cannot compose as the chain would see it (a -master
// session call).
func keylessTx(m *maketxCmd, r *resolved) (*std.Tx, error) {
	if m.get("master") != "" || (m.verb != "call" && m.verb != "send") {
		return nil, nil
	}
	from, err := crypto.AddressFromBech32(r.address)
	if err != nil {
		return nil, fmt.Errorf("signer %q: %w", r.address, err)
	}
	send, err := parseCoins("send", m.get("send"))
	if err != nil {
		return nil, err
	}
	cfg := baseCfg(probeGas, gnochain.GasFeeAt(probeGas, 100), m.get("memo"))
	if m.verb == "send" {
		to, err := crypto.AddressFromBech32(m.get("to"))
		if err != nil {
			return nil, fmt.Errorf("-to %q: %w", m.get("to"), err)
		}
		return gnoclient.NewSendTx(cfg, bank.MsgSend{FromAddress: from, ToAddress: to, Amount: send})
	}
	dep, err := parseCoins("max-deposit", m.get("max-deposit"))
	if err != nil {
		return nil, err
	}
	return gnoclient.NewCallTx(cfg, vm.MsgCall{
		Caller: from, PkgPath: m.get("pkgpath"), Func: m.get("func"),
		Args: m.all("args"), Send: send, MaxDeposit: dep,
	})
}

// ---------------------------------------------------------------------------
// running gnokey, with the endpoint rotation
// ---------------------------------------------------------------------------

var execGnokey = func(args []string, stdin io.Reader, stdout, stderr io.Writer) error {
	cmd := exec.Command("gnokey", args...)
	cmd.Stdin, cmd.Stdout, cmd.Stderr = stdin, stdout, stderr
	return cmd.Run()
}

type syncBuf struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuf) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuf) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

type gnokeyRun struct {
	pool   *pool
	feed   []byte // replayed on every attempt; nil means the terminal
	stdin  io.Reader
	stdout io.Writer
	stderr io.Writer
	print  func(m *maketxCmd) string
}

// run executes m, moving to the next endpoint when gnokey's own RPC calls are
// refused before anything could have landed. Each endpoint gets one attempt.
func (g *gnokeyRun) run(m *maketxCmd) (string, error) {
	var last error
	var out string
	for attempt := 0; attempt < len(g.pool.urls); attempt++ {
		if attempt > 0 {
			g.pool.cur = (g.pool.cur + 1) % len(g.pool.urls)
			d := backoff(attempt)
			fmt.Fprintf(g.pool.log, "  rpc        waiting %s, then retrying on %s\n", d, g.pool.url())
			g.pool.sleep(d)
			m.set("remote", g.pool.url())
			if g.feed == nil {
				fmt.Fprintf(g.pool.log, "             gnokey will ask for the password again: nothing was signed on the last try\n")
			}
			fmt.Fprintf(g.stdout, "\n  running    %s\n\n", g.print(m))
		}
		stdin := g.stdin
		if g.feed != nil {
			stdin = bytes.NewReader(g.feed)
		}
		var buf syncBuf
		err := execGnokey(m.argv(), stdin, io.MultiWriter(g.stdout, &buf), io.MultiWriter(g.stderr, &buf))
		out = buf.String()
		if err == nil {
			return out, nil
		}
		last = err
		switch classifyGnokey(out) {
		case gnokeyRetry:
			fmt.Fprintf(g.pool.log, "  rpc        %s refused gnokey before anything was broadcast\n", g.pool.url())
			continue
		case gnokeyTooOld:
			return out, fmt.Errorf("the chain refused this gnokey build's encoding (non-canonical). "+
				"A gno v1.7.1+ chain needs gnokey %s or newer; `gnokey version` shows yours", minGnokey)
		case gnokeyMaybeLanded:
			return out, fmt.Errorf("the broadcast failed in a way that may still have landed (%v). "+
				"Check the account's sequence or an explorer before running it again", err)
		}
		return out, err
	}
	return out, fmt.Errorf("every endpoint refused gnokey (%s): %w", strings.Join(g.pool.urls, ", "), last)
}

// ---------------------------------------------------------------------------
// the command
// ---------------------------------------------------------------------------

type maketxOpts struct {
	print, dry, keep bool
	margin, feePct   int64
	passFile         string
}

func ownOpts(m *maketxCmd) (maketxOpts, error) {
	o := maketxOpts{
		print: m.boolFlag("print"), dry: m.boolFlag("n"), keep: m.boolFlag("keep-gas"),
		margin: 150, feePct: 1000, passFile: m.get("password-file"),
	}
	for _, f := range []struct {
		name string
		dst  *int64
	}{{"margin", &o.margin}, {"fee-pct", &o.feePct}} {
		if v := m.get(f.name); v != "" {
			n, err := strconv.ParseInt(v, 10, 64)
			if err != nil {
				return o, fmt.Errorf("-%s %q: %w", f.name, v, err)
			}
			*f.dst = n
		}
	}
	return o, nil
}

// prepared is a maketx with every value settled and nothing run yet.
type prepared struct {
	m     *maketxCmd
	r     *resolved
	o     maketxOpts
	pool  *pool
	used  int64
	how   string
	gas   gasOut
	feed  []byte
	notes []string
}

// prepare does everything short of signing: parse, resolve, pick a live
// endpoint, measure, size. It is the testable half of runMaketx.
func prepare(args []string, d deps, stdin *os.File) (*prepared, error) {
	if len(args) == 0 || !maketxVerbs[args[0]] {
		return nil, errUsage
	}
	m, err := parseMaketx(args[0], args[1:])
	if err != nil {
		return nil, err
	}
	o, err := ownOpts(m)
	if err != nil {
		return nil, err
	}
	r, err := resolve(m, d)
	if err != nil {
		return nil, err
	}
	p := &prepared{m: m, r: r, o: o, pool: newPool(r.endpoints), notes: r.notes}
	if o.dry {
		p.notes = append(p.notes, r.skipped...)
	}

	if p.feed, err = stdinFeed(m, o.passFile, stdin); err != nil {
		return nil, err
	}

	// One /status per endpoint until one answers: the health check, and the
	// chain id when the command named only a remote.
	err = p.pool.do("status", func(url string) error {
		id, err := probeStatus(url)
		if err != nil {
			return err
		}
		if r.chainID == "" {
			r.chainID = id
			p.pool.add(knownEndpoints(id, d.cfg, d.getenv)...)
			p.notes = append(p.notes, fmt.Sprintf("chainid    %s, from %s/status", id, url))
			return nil
		}
		if id != r.chainID {
			return wrongChain{url: url, got: id, want: r.chainID}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	m.set("remote", p.pool.url())
	m.set("chainid", r.chainID)

	in := gasIn{fee: m.get("gas-fee"), margin: o.margin, feePct: o.feePct, keep: o.keep}
	if v := m.get("gas-wanted"); v != "" {
		if in.wanted, err = strconv.ParseInt(v, 10, 64); err != nil {
			return nil, fmt.Errorf("-gas-wanted %q: %w", v, err)
		}
	}

	tx, err := keylessTx(m, r)
	if err != nil {
		return nil, err
	}
	switch {
	case tx != nil:
		err = p.pool.do("the simulation", func(url string) error {
			used, err := measureAt(url, r.chainID, r.pubKey, tx)
			p.used = used
			return err
		})
		if err != nil && !retryable(err) {
			return p, &chainRefusal{err}
		}
		if err != nil {
			if in.wanted == 0 {
				return nil, err
			}
			p.notes = append(p.notes, "WARNING    could not measure ("+oneLine(err)+"); using your gas as given")
		} else {
			p.how = fmt.Sprintf("simulated on %s, nothing was signed", r.chainID)
		}
		if err == nil {
			m.set("remote", p.pool.url())
		}
	case in.wanted == 0:
		// run, addpkg and session calls need a real signature to simulate.
		used, err := p.measureSigned()
		if err != nil {
			return nil, err
		}
		p.used, p.how = used, fmt.Sprintf("signed `-simulate only` pass on %s, nothing was broadcast", r.chainID)
	default:
		p.notes = append(p.notes, fmt.Sprintf("note       not measured: a %s needs a signed simulate pass, and the command gave its gas", m.verb))
	}

	if p.gas, err = planGas(gasIn{wanted: in.wanted, fee: in.fee, used: p.used, margin: o.margin, feePct: o.feePct, keep: o.keep}); err != nil {
		return nil, err
	}
	m.set("gas-wanted", strconv.FormatInt(p.gas.wanted, 10))
	m.set("gas-fee", p.gas.fee)
	return p, nil
}

type chainRefusal struct{ err error }

func (c *chainRefusal) Error() string { return c.err.Error() }

var errUsage = errors.New("usage")

// measureSigned is the addpkg measuring pass, generalised: the same command,
// at a probe ceiling and the bare floor fee, with -simulate only.
func (p *prepared) measureSigned() (int64, error) {
	mm := p.m.clone()
	mm.drop("quiet")
	ceiling := int64(probeGas)
	if mm.verb == "addpkg" {
		ceiling = addPkgProbeGas
	}
	mm.set("gas-wanted", strconv.FormatInt(ceiling, 10))
	mm.set("gas-fee", strconv.FormatInt(gnochain.GasFeeAt(ceiling, 100), 10)+"ugnot")
	mm.setBool("broadcast")
	mm.set("simulate", "only")
	fmt.Printf("  measuring  %s\n", p.display(mm))
	g := &gnokeyRun{pool: p.pool, feed: p.feed, stdin: os.Stdin, stdout: os.Stderr, stderr: os.Stderr, print: p.display}
	out, err := g.run(mm)
	used, perr := parseSimulateOutput(out, err)
	if perr == nil {
		p.m.set("remote", p.pool.url())
	}
	return used, perr
}

func (p *prepared) display(m *maketxCmd) string {
	cmd := "gnokey " + shellJoin(m.argv())
	if p.o.passFile == "" {
		return cmd
	}
	q := shellJoin([]string{p.o.passFile})
	return fmt.Sprintf(`printf '%%s\n%%s\n' "$(cat %s)" "$(cat %s)" | %s`, q, q, cmd)
}

func (p *prepared) what() string {
	m := p.m
	switch m.verb {
	case "call":
		var args []string
		for _, a := range m.all("args") {
			if len(a) > 20 {
				a = a[:16] + "..."
			}
			args = append(args, a)
		}
		return fmt.Sprintf("call %s.%s(%s)", m.get("pkgpath"), m.get("func"), strings.Join(args, ", "))
	case "send":
		return fmt.Sprintf("send %s to %s", m.get("send"), m.get("to"))
	case "addpkg":
		return fmt.Sprintf("addpkg %s from %s", m.get("pkgpath"), m.get("pkgdir"))
	}
	return "run " + strings.Join(m.pos[1:], " ")
}

// stdinFeed decides what gnokey reads its password from, once, so every
// attempt can be fed the same bytes. A terminal stays a terminal (nil). A pipe
// with -insecure-password-stdin is read whole up front: a retry on the next
// endpoint would otherwise find stdin already drained.
func stdinFeed(m *maketxCmd, passFile string, stdin *os.File) ([]byte, error) {
	if passFile != "" {
		feed, err := passphraseFeed(passFile)
		if err != nil {
			return nil, err
		}
		m.setBool("insecure-password-stdin")
		return []byte(feed), nil
	}
	if !m.boolFlag("insecure-password-stdin") || stdin == nil || isTTY(stdin) {
		return nil, nil
	}
	raw, err := io.ReadAll(stdin)
	if err != nil {
		return nil, fmt.Errorf("reading the password from stdin: %w", err)
	}
	pass := strings.TrimRight(string(raw), "\r\n")
	if pass == "" {
		return nil, errors.New("-insecure-password-stdin given and stdin is empty")
	}
	if !strings.Contains(pass, "\n") {
		return []byte(pass + "\n" + pass + "\n"), nil // see passphraseFeed: some paths prompt twice
	}
	return raw, nil
}

func isTTY(f *os.File) bool {
	if f == nil {
		return false
	}
	// A char device is not enough: /dev/null is one, and a job run with
	// </dev/null would then wait on a prompt nobody can answer.
	return term.IsTerminal(int(f.Fd()))
}

var stdinLines = bufio.NewReader(os.Stdin)

func askLine(label string) (string, error) {
	fmt.Fprintf(os.Stderr, "%s: ", label)
	s, err := stdinLines.ReadString('\n')
	if err != nil && s == "" {
		return "", err
	}
	return strings.TrimSpace(s), nil
}

func runMaketx(args []string) int {
	for i, a := range args {
		if (i < 2 && (a == "-h" || a == "--help")) || (i == 0 && a == "help") {
			maketxUsage()
			return exitOK
		}
	}
	cfg, err := loadConfig(configPath())
	if err != nil {
		return errf("config: %v", err)
	}
	p, err := prepare(args, defaultDeps(cfg), os.Stdin)
	var refused *chainRefusal
	switch {
	case errors.Is(err, errUsage):
		maketxUsage()
		return exitUsage
	case errors.As(err, &refused):
		fmt.Fprintf(os.Stderr, "gnotx: the chain would not run this, so there is nothing to size.\n  %v\n", refused.err)
		return exitDegraded
	case err != nil:
		return errf("%v", err)
	}

	fmt.Printf("%s, signed by %s\n", p.what(), p.r.keyArg)
	fmt.Printf("  rpc        %s (%s, %s)\n", p.pool.url(), p.r.chainID, rpcKind(p.pool.url(), p.r.chainID))
	for _, n := range p.notes {
		fmt.Printf("  %s\n", n)
	}
	if p.used > 0 {
		fmt.Printf("  measured   %d gas used (%s)\n", p.used, p.how)
	}
	for _, n := range p.gas.notes {
		fmt.Printf("  %s\n", n)
	}
	fmt.Printf("  gas-wanted %d\n", p.gas.wanted)
	if uf, ok := parseUgnot(p.gas.fee); ok {
		fmt.Printf("  gas-fee    %s = %s GNOT\n", p.gas.fee, gnochain.GNOT(uf))
	} else {
		fmt.Printf("  gas-fee    %s\n", p.gas.fee)
	}

	if p.o.dry {
		fmt.Printf("\n  would run  %s\n", p.display(p.m))
		return exitOK
	}
	if p.o.print {
		fmt.Printf("\n%s\n", p.display(p.m))
		return exitOK
	}
	fmt.Printf("\n  running    %s\n\n", p.display(p.m))
	g := &gnokeyRun{pool: p.pool, feed: p.feed, stdin: os.Stdin, stdout: os.Stdout, stderr: os.Stderr, print: p.display}
	if _, err := g.run(p.m); err != nil {
		return errf("gnokey: %v", err)
	}
	return exitOK
}

func maketxUsage() {
	fmt.Fprint(os.Stderr, `gnotx maketx - gnokey maketx, with RPC fallback, measured gas and an inferred chain id

  gnotx maketx call   [gnokey flags] <key>
  gnotx maketx send   [gnokey flags] <key>
  gnotx maketx addpkg [gnokey flags] <key>
  gnotx maketx run    [gnokey flags] <key> <file.gno>

Every gnokey maketx flag works, same name, same meaning; unknown ones go to
gnokey untouched. Replace "gnokey" with "gnotx" in a command and it runs.

What it adds:
  -remote is the preferred endpoint, not the only one: on 429, 403, 5xx or a
    dead connection it backs off and moves to the next known front for the chain.
  -gas-wanted and -gas-fee are measured when absent; an explicit gas-wanted
    below what the simulation used is replaced, loudly (-keep-gas to keep it).
  -chainid is read from the table or the node when absent.
  the key may be a name or a g1 address; an address is resolved to its name.

gnotx's own flags: -print, -n, -keep-gas, -margin 150, -fee-pct 1000,
  -password-file F, -chain onyx, -key K.

Key when none is named: $GNOTX_KEY, then key in the config, then the only key
in the keybase. Chain when neither -chainid nor -remote is given:
$GNOTX_CHAINID, then chainid in the config.

Endpoints per chain: built in, then $XDG_CONFIG_HOME/gnotx/config.toml [rpcs],
then GNOTX_RPCS_<CHAINID> (e.g. GNOTX_RPCS_ONYX_1=url1,url2), each replacing
the one before. With none of those and no -remote, the table's private
endpoints are probed once (300 ms, in parallel) and go first when they serve
the chain, in sync, with a block under 2 minutes old. GNOTX_PRIVATE=0 skips it.
`)
}

// routeLone reads a first argument that is not a verb by its shape, so
// `gnotx gno.land/r/demo/foo.Bar` or `gnotx g1...` mean something.
func routeLone(a string, isDir func(string) bool) string {
	switch {
	case isPkgPath(a):
		return "call"
	case strings.HasSuffix(a, ".gno"):
		return "run"
	case isAddress(a):
		return "send"
	case isDir(a):
		return "addpkg"
	}
	return ""
}
