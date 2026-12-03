package cli

// logs (design-cli §6.5): the CLI is the SSE-over-HTTP/2 consumer of Core's
// log stream (D-core §5.7). event: log → {"offset","ts","line"} rendered as
// "<ts> <line>"; event: status → progress line; event: error → problem+json,
// exit 1. Reconnects carry Last-Event-ID into the 256 KiB replay buffer;
// gaps beyond it warn and continue; 5 failed reconnect attempts exit 1.

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/spf13/cobra"

	"github.com/weftplane/weftplane-cli/internal/coreclient"
	"github.com/weftplane/weftplane-cli/internal/output"
)

// sseMaxAttempts is the §6.5 reconnect budget; sseBackoffBase the 1 s→10 s
// backoff. Both are test seams.
var (
	sseMaxAttempts  = 5
	sseBackoffBase  = 1 * time.Second
	sseBackoffCap   = 10 * time.Second
	errStreamFailed = errors.New("log stream failed")
	errLogNotServed = errors.New("log streaming is not served by this hub yet")
)

type logsOpts struct {
	Namespace  string
	Follow     bool
	Since      string
	Tail       int
	TimeoutSet bool
}

func newLogsCmd() *cobra.Command {
	o := logsOpts{}
	cmd := &cobra.Command{
		Use:   "logs <release> [--follow]",
		Short: "Stream release logs (SSE)",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			o.TimeoutSet = cmd.Flags().Changed("timeout")
			return Run(func(rt *Runtime) error {
				return runLogs(rt, cmd.Context(), args[0], o)
			})
		},
	}
	cmd.Flags().StringVarP(&o.Namespace, "namespace", "n", "", "release namespace")
	cmd.Flags().BoolVar(&o.Follow, "follow", false, "keep the stream open (reconnect with Last-Event-ID)")
	cmd.Flags().StringVar(&o.Since, "since", "", "only lines newer than this duration or RFC3339 time")
	cmd.Flags().IntVar(&o.Tail, "tail", 0, "best-effort last N lines within Core's replay buffer")
	return cmd
}

func runLogs(rt *Runtime, ctx context.Context, refArg string, o logsOpts) error {
	if err := requireServer(rt); err != nil {
		return err
	}
	ws, err := workspaceOrErr(rt)
	if err != nil {
		return err
	}
	ns, name, err := parseReleaseRef(refArg, o.Namespace)
	if err != nil {
		return exitErr(output.ExitError, err)
	}
	if !o.Follow {
		d := 30 * time.Second
		if o.TimeoutSet {
			d = flags.Timeout
		}
		cctx, cancel := context.WithTimeout(ctx, d)
		defer cancel()
		ctx = cctx
	}
	q := url.Values{}
	if o.Follow {
		q.Set("follow", "true")
	}
	if o.Since != "" {
		q.Set("since", o.Since)
	}
	path := fmt.Sprintf(coreclient.PathReleaseLogs, ws, ns, name)

	c := &logConsumer{rt: rt, o: o, path: path, query: q, accept: "text/event-stream"}
	return c.run(ctx)
}

// logEvent is the SSE log payload shape (D-core §5.7). Raw keeps the
// verbatim data line for --output json (NDJSON passthrough, §6.5).
type logEvent struct {
	Offset int64  `json:"offset"`
	TS     string `json:"ts"`
	Line   string `json:"line"`
	Raw    string `json:"-"`
}

// logConsumer owns the stream lifecycle: connect, consume, reconnect with
// Last-Event-ID, gap detection, --tail buffering.
type logConsumer struct {
	rt     *Runtime
	o      logsOpts
	path   string
	query  url.Values
	accept string

	lastID   int64 // last seen offset; -1 = none yet
	haveID   bool
	ring     []logEvent // --tail buffer
	ringLive bool       // --follow: replay phase ended (status event seen)
}

func (c *logConsumer) run(ctx context.Context) error {
	attempts := 0
	for {
		body, res, err := c.rt.Client.Stream(ctx, "GET", c.path, c.query, c.accept, c.lastIDHeader())
		if err != nil {
			if logRouteMissing(res) {
				return exitErr(output.ExitError, errLogNotServed)
			}
			if !c.o.Follow {
				return PrintProblem(c.rt, err)
			}
			if ctx.Err() != nil {
				return nil // user cancel (Ctrl-C) is a clean exit
			}
			attempts++
			if attempts > sseMaxAttempts {
				return exitErr(output.ExitError, fmt.Errorf("log stream failed after %d reconnect attempts (last error: %v)", sseMaxAttempts, err))
			}
			sleepFunc(reconnectBackoff(attempts))
			continue
		}
		attempts = 0
		cerr := c.consume(body)
		body.Close()
		if errors.Is(cerr, errStreamFailed) {
			return exitErr(output.ExitError, cerr) // event: error → exit 1 (§6.5)
		}
		if c.o.Follow && ctx.Err() == nil {
			// A live stream never ends cleanly: EOF and read errors are both
			// drops → reconnect (§6.5 step 3).
			continue
		}
		if !c.o.Follow && ctx.Err() != nil {
			cerr = nil // deadline reached; flush what arrived
		}
		c.flushTail()
		if cerr != nil {
			return exitErr(output.ExitError, cerr)
		}
		return nil
	}
}

func (c *logConsumer) lastIDHeader() string {
	if c.haveID {
		return fmt.Sprint(c.lastID)
	}
	return ""
}

// logRouteMissing reports a 404 no Core handler produced: the router's
// plain-text not-found (or a proxy's) means this hub does not mount the
// log-stream route at all — a capability statement, not a transient error,
// so neither the problem renderer nor the reconnect loop applies. A handler
// 404 (missing release) is typed problem+json and renders as today, so the
// discriminator stays valid once the hub ships the route.
func logRouteMissing(res *coreclient.Result) bool {
	if res == nil || res.Status != http.StatusNotFound {
		return false
	}
	return !strings.Contains(res.Header.Get("Content-Type"), "json")
}

// reconnectBackoff: 1 s→10 s doubling (§6.5).
func reconnectBackoff(attempt int) time.Duration {
	d := sseBackoffBase
	for i := 1; i < attempt; i++ {
		d *= 2
	}
	if d > sseBackoffCap {
		d = sseBackoffCap
	}
	return d
}

// consume parses the SSE frames until the stream ends. A nil return is a
// clean end; the caller decides reconnect vs exit.
func (c *logConsumer) consume(r io.Reader) error {
	return parseSSE(r, func(e sseEvent) error { return c.handleEvent(e) })
}

func (c *logConsumer) handleEvent(e sseEvent) error {
	switch e.Event {
	case "log":
		var le logEvent
		if err := json.Unmarshal(e.Data, &le); err != nil {
			// Unparseable payload renders verbatim, never swallowed.
			if !c.rt.Out.Machine() {
				outfln(c.rt, "%s", string(e.Data))
			} else {
				outflnRaw(c.rt, string(e.Data))
			}
			return nil
		}
		if c.haveID && le.Offset > c.lastID+1 {
			fmt.Fprintf(c.rt.Out.ErrOut, "warning: log gap between offset %d and %d (buffer exhausted)\n", c.lastID, le.Offset)
		}
		c.haveID = true
		c.lastID = le.Offset
		le.Raw = string(e.Data)
		if c.o.Tail > 0 && !c.ringLive {
			c.ring = append(c.ring, le)
			if !c.o.Follow || len(c.ring) >= c.o.Tail {
				// Keep only the last Tail entries.
				if len(c.ring) > c.o.Tail {
					c.ring = c.ring[len(c.ring)-c.o.Tail:]
				}
			}
			return nil
		}
		c.emitLog(le)
	case "status":
		// Status events end the --tail replay phase (§6.5 item 4) and render
		// as progress lines.
		if c.o.Tail > 0 && !c.ringLive {
			c.ringLive = true
			c.flushTail()
		}
		if !c.rt.Out.Machine() {
			outfln(c.rt, "status   %s", string(e.Data))
		} else {
			outflnRaw(c.rt, string(e.Data))
		}
	case "error":
		p := output.ParseProblem(e.Data, 500)
		if err := output.RenderProblem(c.rt.Out, p); err != nil {
			return err
		}
		return errStreamFailed
	default:
		// Unknown event types render verbatim (never swallowed).
		if !c.rt.Out.Machine() {
			outfln(c.rt, "%s %s", e.Event, string(e.Data))
		} else {
			outflnRaw(c.rt, string(e.Data))
		}
	}
	return nil
}

func (c *logConsumer) emitLog(le logEvent) {
	if c.rt.Out.Machine() {
		outflnRaw(c.rt, le.Raw) // NDJSON verbatim (§6.5)
		return
	}
	outfln(c.rt, "%s %s", le.TS, le.Line)
}

// flushTail prints buffered --tail lines (last N) — non-follow at stream end
// (§6.5 item 4), follow when the replay phase ends.
func (c *logConsumer) flushTail() {
	if c.o.Tail <= 0 || len(c.ring) == 0 {
		return
	}
	if c.o.Follow && c.ringLive {
		// Replay phase over: the buffered lines print once.
		for _, le := range c.ring {
			c.emitLog(le)
		}
		c.ring = nil
		return
	}
	if !c.o.Follow {
		for _, le := range c.ring {
			c.emitLog(le)
		}
		c.ring = nil
	}
}

// outflnRaw writes a raw machine line (NDJSON events verbatim).
func outflnRaw(rt *Runtime, s string) {
	fmt.Fprintln(rt.Out.Out, s)
}

// sseEvent is one parsed Server-Sent Events frame (§5.7).
type sseEvent struct {
	ID    string
	Event string
	Data  []byte
}

// parseSSE frames an event-stream body: "id:", "event:", "data:" fields,
// blank-line delimited (RFC 9110 text/event-stream conventions). Comments
// (":" prefix) are skipped.
func parseSSE(r io.Reader, fn func(sseEvent) error) error {
	sc := bufio.NewScanner(r)
	sc.Buffer(make([]byte, 0, 64*1024), 1<<20)
	var id, ev string
	var data []byte
	flush := func() error {
		if id == "" && ev == "" && len(data) == 0 {
			return nil
		}
		e := sseEvent{ID: id, Event: ev, Data: data}
		id, ev, data = "", "", nil
		return fn(e)
	}
	for sc.Scan() {
		line := sc.Text()
		switch {
		case line == "":
			if err := flush(); err != nil {
				return err
			}
		case strings.HasPrefix(line, ":"):
			// comment
		case strings.HasPrefix(line, "id:"):
			id = strings.TrimSpace(line[len("id:"):])
		case strings.HasPrefix(line, "event:"):
			ev = strings.TrimSpace(line[len("event:"):])
		case strings.HasPrefix(line, "data:"):
			d := strings.TrimPrefix(line[len("data:"):], " ")
			if len(data) > 0 {
				data = append(data, '\n')
			}
			data = append(data, d...)
		}
	}
	if err := sc.Err(); err != nil {
		return err
	}
	return flush()
}
