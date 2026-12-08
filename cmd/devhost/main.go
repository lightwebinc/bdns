// Command devhost is a development overlay host for trying bdns on one
// machine: bdns's module with an overlay engine's part played over HTTP,
// everything in memory (internal/devhost). It carries every zone it is
// sent, keeps nothing across a restart, and has no peers and no access
// control. It is for a laptop, never for a network: a real host is an
// overlay engine that mounts this repository's module.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/lightwebinc/bcommon/headers"

	"github.com/lightwebinc/bdns/internal/devhost"
)

var version = "dev"

func main() {
	os.Exit(run(os.Args[1:]))
}

func run(args []string) int {
	fs := flag.NewFlagSet("devhost", flag.ContinueOnError)
	listen := fs.String("listen", "127.0.0.1:8481", "address to serve on; loopback unless you say otherwise")
	hdr := fs.String("headers", "", "the header source proofs are checked against, as bdns init -headers takes (required)")
	network := fs.String("network", "regtest", "main, test or regtest")
	ver := fs.Bool("version", false, "print the version and exit")
	fs.Usage = func() {
		_, _ = fmt.Fprintln(fs.Output(), "usage: devhost -headers SPEC [-listen ADDR] [-network NAME]")
		_, _ = fmt.Fprintln(fs.Output(), "A development overlay host for bdns, in memory. For a laptop, never for a network.")
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if *ver {
		fmt.Println(version)
		return 0
	}
	if *hdr == "" || fs.NArg() != 0 {
		fs.Usage()
		return 2
	}
	hc, err := headers.NewSource(*hdr)
	if err != nil {
		fmt.Fprintln(os.Stderr, "devhost:", err)
		return 2
	}
	hc.Network = *network
	h, err := devhost.New(hc, time.Now, log.Printf)
	if err != nil {
		fmt.Fprintln(os.Stderr, "devhost:", err)
		return 1
	}
	ln, err := net.Listen("tcp", *listen)
	if err != nil {
		fmt.Fprintln(os.Stderr, "devhost:", err)
		return 1
	}
	srv := &http.Server{Handler: h, ReadHeaderTimeout: 10 * time.Second}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	go func() {
		t := time.NewTicker(10 * time.Second)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
				h.Prune()
			}
		}
	}()
	go func() {
		<-ctx.Done()
		sd, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		_ = srv.Shutdown(sd)
	}()
	log.Printf("devhost %s: a development host, in memory, on http://%s (never for a network)", version, ln.Addr())
	if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
		fmt.Fprintln(os.Stderr, "devhost:", err)
		return 1
	}
	return 0
}
