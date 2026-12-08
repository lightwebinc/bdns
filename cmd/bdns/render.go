package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"log"
	"sort"
	"strings"

	"github.com/lightwebinc/bdns/internal/render"
)

const renderSynopsis = `render -config FILE [-once]

Follow the zones the configuration names on an overlay host, verify every
state here as bdns show does, and write each zone for the DNS servers the
configuration names (Knot DNS master files and a catalog zone, dnsmasq
hosts files). It runs until it is stopped. -once renders every zone once
and exits 1 when a zone was not rendered. docs/render.md has the whole of
it. render takes no -home: it holds no key and spends nothing.`

func (c *cli) cmdRender(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("render", flag.ContinueOnError)
	fs.SetOutput(c.errw)
	fs.Usage = func() {
		_, _ = fmt.Fprintf(c.errw, "usage: bdns %s\n", renderSynopsis)
		fs.PrintDefaults()
	}
	path := fs.String("config", "", "the configuration file")
	once := fs.Bool("once", false, "render every zone once and stop")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return errHelp
		}
		return &exitError{code: exitUsage, err: err}
	}
	if fs.NArg() > 0 || *path == "" {
		return usagef("render -config FILE [-once]")
	}
	cfg, err := render.LoadConfig(*path)
	if err != nil {
		return usagef("%v", err)
	}
	r, err := render.New(cfg)
	if err != nil {
		return err
	}
	r.Now = c.now
	r.Logf = log.New(c.errw, "", log.LstdFlags|log.LUTC).Printf
	if cfg.Listen != "" {
		r.Metrics = render.NewMetrics(version)
	}
	if !*once {
		r.Logf("bdns render %s: %d zone(s), %d back end(s), asking %s", version, len(cfg.Zones), len(cfg.Backends), strings.Join(cfg.Hosts, ", "))
		return r.Run(ctx)
	}
	not, err := r.Once(ctx)
	if err != nil {
		return err
	}
	if n := r.ListProblems(); n > 0 {
		return failf(exitFailed, "%d line(s) of the refusal list %s are not entries and refuse nothing", n, cfg.RefuseFile)
	}
	if len(not) == 0 {
		return nil
	}
	lines := make([]string, 0, len(not))
	for domain, reason := range not {
		lines = append(lines, domain+" ("+reason+")")
	}
	sort.Strings(lines)
	return failf(exitFailed, "%d zone(s) not rendered: %s", len(not), strings.Join(lines, ", "))
}
