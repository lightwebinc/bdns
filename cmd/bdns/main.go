// Command bdns is a zone publisher's tool: it mints a zone's chains, changes
// their records, and reads them back from an overlay host, verified here.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"syscall"
	"time"
)

var version = "dev"

// The exit codes (docs/command.md).
const (
	exitFailed  = 1 // anything not named below
	exitUsage   = 2 // a command line that cannot be run
	exitUnmined = 3 // a transaction this command needs mined has no block yet
	exitPool    = 4 // the pool of ready outputs is too shallow
	exitCheck   = 5 // a static check refused the state; nothing was signed
	exitVerify  = 6 // what a host answered does not verify
	exitHosts   = 7 // an overlay host did not take what was published
)

// exitError is an error with its exit code.
type exitError struct {
	code int
	err  error
}

func (e *exitError) Error() string { return e.err.Error() }
func (e *exitError) Unwrap() error { return e.err }

func failf(code int, format string, args ...any) error {
	return &exitError{code: code, err: fmt.Errorf(format, args...)}
}

func usagef(format string, args ...any) error { return failf(exitUsage, format, args...) }

const usage = `bdns <command> [flags]

  init      create a home: the identity's wallet and config.json
  fund      take a payment into the wallet and build the pool of ready outputs
  pool      the pool's depths
  withdraw  pay the wallet's free coin back to the home's BRC-100 wallet
  create    mint a record set and one origin over it
  origin    add: a second origin over a record set
  set       write one record set (name, TTL, type, records)
  delete    remove a record set, or every record of a name
  import    replace the records with an RFC 1035 master file's
  cut       delegate a name to a child zone: NS and DS
  grant     grant a name to writers' keys: its member rule
  advert    open a name to bweb adverts: the unprotected mode
  bind      bind a name to a bweb site (_bweb)
  guard     new, set or drop the second key that protects names
  host      write this home's host record, a web host's
  member    offer this home's host for a granted name
  challenge _acme-challenge texts for a name this home is a member of
  finding   say that a host behind a name fails
  keep      renew this home's records before they lapse (a daemon)
  confirm   take a mined state's proof and send its mined form to the hosts
  show      the latest state and its records, verified
  log       the chain's states and what each changed
  follow    stream changes as JSON lines
  prove     a proof that a name is there, or is not, verified
  render    follow zones and write a DNS server's configuration (a daemon)
  profile   what a reader should observe at a name, computed (docs/profile.md)
  probe     compare what a name's servers answer with its profile
  explain   for a URL, the record behind each thing a reader sees
  plan      run a write command as far as its difference; sign nothing
  key       show, ksk, bundle: the home's DNSSEC keys (DNSKEY and DS), and signatures made ahead
  sign      sign what an origin answers: a signed origin state (DNSSEC)
  roll      zsk, ksk, status: roll a DNSSEC key in three timed steps
  version   print the version

Every command but render, profile, probe and explain takes -home DIR (default $BDNS_HOME, else
~/.bdns), -take-lease and -host-id ID (default $BDNS_HOST_ID; the home's
lease, docs/command.md) and -h for its own flags. docs/command.md has the whole of it;
docs/render.md has render.`

// cli is one run of the command: where it reads and writes, its clock and
// how often a wait asks again.
type cli struct {
	stdin  io.Reader
	out    io.Writer
	errw   io.Writer
	now    func() time.Time
	poll   time.Duration
	random io.Reader // nil is crypto/rand
	// takeLease and hostID are -take-lease and -host-id: how the home's
	// lease is taken (homelock).
	takeLease bool
	hostID    string
	// plan is bdns plan: a write prints its difference and signs nothing.
	plan *planMode
	// warned is when each repeated warning was last given (warnEvery).
	warned map[string]time.Time
}

// warnEvery gives a warning of a key at most once each every, for a loop
// whose every pass would repeat it.
func (c *cli) warnEvery(key string, every time.Duration, format string, args ...any) {
	now := c.now()
	if last, ok := c.warned[key]; ok && now.Sub(last) < every {
		return
	}
	if c.warned == nil {
		c.warned = map[string]time.Time{}
	}
	c.warned[key] = now
	c.notef(format, args...)
}

func (c *cli) printf(format string, args ...any) { _, _ = fmt.Fprintf(c.out, format+"\n", args...) }
func (c *cli) notef(format string, args ...any)  { _, _ = fmt.Fprintf(c.errw, format+"\n", args...) }

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	c := &cli{stdin: os.Stdin, out: os.Stdout, errw: os.Stderr, now: time.Now, poll: 5 * time.Second}
	code := c.run(ctx, os.Args[1:])
	stop()
	os.Exit(code)
}

// run runs one command line and returns its exit code.
func (c *cli) run(ctx context.Context, args []string) int {
	err := c.dispatch(ctx, args)
	if err == nil || errors.Is(err, errHelp) {
		return 0
	}
	_, _ = fmt.Fprintln(c.errw, "bdns:", err)
	var e *exitError
	if errors.As(err, &e) {
		return e.code
	}
	return exitFailed
}

func (c *cli) dispatch(ctx context.Context, args []string) error {
	if len(args) == 0 {
		return usagef("no command\n%s", usage)
	}
	switch args[0] {
	case "help", "-h", "-help", "--help":
		c.printf("%s", usage)
		return nil
	case "version", "-version", "--version":
		c.printf("bdns %s", version)
		return nil
	case "init":
		return c.cmdInit(ctx, args[1:])
	case "fund":
		return c.cmdFund(ctx, args[1:])
	case "pool":
		return c.cmdPool(ctx, args[1:])
	case "withdraw":
		return c.cmdWithdraw(ctx, args[1:])
	case "create":
		return c.cmdCreate(ctx, args[1:])
	case "origin":
		if len(args) < 2 || args[1] != "add" {
			return usagef("origin takes one command: bdns origin add")
		}
		return c.cmdOriginAdd(ctx, args[2:])
	case "set":
		return c.cmdSet(ctx, args[1:])
	case "cut":
		return c.cmdCut(ctx, args[1:])
	case "delete":
		return c.cmdDelete(ctx, args[1:])
	case "import":
		return c.cmdImport(ctx, args[1:])
	case "grant":
		return c.cmdGrant(ctx, args[1:])
	case "advert":
		return c.cmdAdvert(ctx, args[1:])
	case "bind":
		return c.cmdBind(ctx, args[1:])
	case "guard":
		return c.cmdGuard(ctx, args[1:])
	case "host":
		return c.cmdHost(ctx, args[1:])
	case "member":
		return c.cmdMember(ctx, args[1:])
	case "challenge":
		return c.cmdChallenge(ctx, args[1:])
	case "finding":
		return c.cmdFinding(ctx, args[1:])
	case "keep":
		return c.cmdKeep(ctx, args[1:])
	case "confirm":
		return c.cmdConfirm(ctx, args[1:])
	case "show":
		return c.cmdShow(ctx, args[1:])
	case "log":
		return c.cmdLog(ctx, args[1:])
	case "follow":
		return c.cmdFollow(ctx, args[1:])
	case "prove":
		return c.cmdProve(ctx, args[1:])
	case "render":
		return c.cmdRender(ctx, args[1:])
	case "profile":
		return c.cmdProfile(ctx, args[1:])
	case "probe":
		return c.cmdProbe(ctx, args[1:])
	case "explain":
		return c.cmdExplain(ctx, args[1:])
	case "plan":
		return c.cmdPlan(ctx, args[1:])
	case "key":
		return c.cmdKey(ctx, args[1:])
	case "sign":
		return c.cmdSign(ctx, args[1:])
	case "roll":
		return c.cmdRoll(ctx, args[1:])
	}
	return usagef("unknown command %q\n%s", args[0], usage)
}

// flags is a command's flag set, with the home every command takes.
type flags struct {
	*flag.FlagSet
	home *string
}

func defaultHome() string {
	if h := os.Getenv("BDNS_HOME"); h != "" {
		return h
	}
	if d, err := os.UserHomeDir(); err == nil {
		return filepath.Join(d, ".bdns")
	}
	return ".bdns"
}

func (c *cli) flagSet(name, synopsis string) *flags {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(c.errw)
	fs.Usage = func() {
		_, _ = fmt.Fprintf(c.errw, "usage: bdns %s\n", synopsis)
		fs.PrintDefaults()
	}
	f := &flags{FlagSet: fs, home: fs.String("home", defaultHome(), "the home directory")}
	fs.StringVar(&c.hostID, "host-id", os.Getenv("BDNS_HOST_ID"), "this host's identity for the home's lease, for a host with no lasting\nidentity of its own (a container); keep it the same across restarts\n($BDNS_HOST_ID)")
	fs.BoolVar(&c.takeLease, "take-lease", false, "move the home's lease to this host: once, after nothing on the host\nthat holds it uses the home")
	return f
}

// errHelp ends a command that printed its usage.
var errHelp = errors.New("help")

// parse reads the flags and returns what follows them.
func (f *flags) parse(args []string) ([]string, error) {
	if err := f.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil, errHelp
		}
		return nil, &exitError{code: exitUsage, err: err}
	}
	return f.Args(), nil
}
