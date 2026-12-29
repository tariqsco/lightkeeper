/*
 * File: cmd/lightkeeper/main.go
 * Author: Tariq Scott
 * Description: Thin CLI over pkg/certscan. Scans endpoints concurrently
 *              and prints certificates soonest-expiry first, as a table
 *              for humans or JSON for cron jobs and pipelines.
 */

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/signal"
	"sort"
	"sync"
	"syscall"
	"text/tabwriter"
	"time"

	"github.com/tariqsco/lightkeeper/pkg/alert"
	"github.com/tariqsco/lightkeeper/pkg/certscan"
	"github.com/tariqsco/lightkeeper/pkg/store"
)

type result struct {
	endpoint string
	summary  certscan.CertSummary
	err      error
}

func main() {
	timeout := flag.Duration("timeout", 10*time.Second, "per-endpoint dial timeout")
	file := flag.String("f", "", "endpoint file, one host[:port] per line (# comments allowed); - reads stdin")
	jsonOut := flag.Bool("json", false, "print results as JSON instead of a table")
	statePath := flag.String("state", "", "state file for alert dedupe and scan history (created if missing)")
	watch := flag.Duration("watch", 0, "rescan on this interval instead of running once, e.g. -watch 24h")
	webhook := flag.String("webhook", "", "POST alert notifications as JSON {\"text\": ...} to this URL (Slack-compatible)")
	flag.Usage = func() {
		fmt.Fprintf(os.Stderr, "Usage: lightkeeper [flags] <host[:port]> [host[:port]...]\n")
		fmt.Fprintf(os.Stderr, "       lightkeeper -f endpoints.txt\n\n")
		fmt.Fprintf(os.Stderr, "Scans TLS endpoints and prints certificates soonest-expiry first,\n")
		fmt.Fprintf(os.Stderr, "classified against the alert ladder (OK, WARN-30D, WARN-14D,\n")
		fmt.Fprintf(os.Stderr, "ALERT-3D, PAGE-1D, PAGE-12H, PAGE-1H, EXPIRED).\n\n")
		fmt.Fprintf(os.Stderr, "Exit status: 0 all healthy, 1 any warning/alert or scan error,\n")
		fmt.Fprintf(os.Stderr, "2 any page-level or expired certificate.\n\n")
		flag.PrintDefaults()
	}
	flag.Parse()

	endpoints, err := collectEndpoints(flag.Args(), *file)
	if err != nil {
		fmt.Fprintln(os.Stderr, "lightkeeper:", err)
		os.Exit(2)
	}
	if len(endpoints) == 0 {
		flag.Usage()
		os.Exit(2)
	}

	var st *store.Store
	if *statePath != "" {
		var err error
		st, err = store.Load(*statePath)
		if err != nil {
			fmt.Fprintln(os.Stderr, "lightkeeper:", err)
			os.Exit(2)
		}
	}

	run := func() int {
		results := scanAll(endpoints, *timeout)
		now := time.Now()
		if st != nil {
			notify(results, st, *webhook, now)
			if err := st.Save(); err != nil {
				fmt.Fprintln(os.Stderr, "lightkeeper: save state:", err)
			}
		}
		if *jsonOut {
			return reportJSON(os.Stdout, results, now)
		}
		return report(os.Stdout, results, now)
	}

	if *watch <= 0 {
		os.Exit(run())
	}

	// Scheduled mode: scan now, then on every interval until
	// interrupted. Pair with -state so repeat scans dedupe alerts
	// instead of re-notifying the same rung every cycle.
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	run()
	ticker := time.NewTicker(*watch)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			run()
		}
	}
}

// notify applies alert dedupe against the persisted state, records
// history, and sends notifications for the scans that earned one.
// Alert lines go to stderr so -json stdout stays machine-readable.
func notify(results []result, st *store.Store, webhook string, now time.Time) {
	for _, r := range results {
		key := r.endpoint
		if r.err == nil {
			key = r.summary.Endpoint
		}
		decision := alert.Decide(st.Endpoints[key], r.summary, r.err, now)
		st.Endpoints[key] = decision.Next

		record := store.Record{Time: now, Endpoint: key, Notified: decision.Notify}
		if r.err != nil {
			record.Level = "ERROR"
			record.Error = r.err.Error()
		} else {
			record.Level = r.summary.Level(now).String()
			record.NotAfter = r.summary.NotAfter.Format(time.RFC3339)
		}
		st.Append(record)

		if !decision.Notify {
			continue
		}
		message := alertMessage(decision.Kind, r, now)
		fmt.Fprintln(os.Stderr, message)
		if webhook != "" {
			if err := postWebhook(webhook, message); err != nil {
				fmt.Fprintln(os.Stderr, "lightkeeper: webhook:", err)
			}
		}
	}
}

func alertMessage(kind alert.Kind, r result, now time.Time) string {
	switch kind {
	case alert.KindError:
		return fmt.Sprintf("[ERROR] %s: scan failed: %v", r.endpoint, r.err)
	case alert.KindResolved:
		return fmt.Sprintf("[RESOLVED] %s: certificate healthy again, expires %s",
			r.summary.Endpoint, r.summary.NotAfter.Format("2006-01-02"))
	default:
		return fmt.Sprintf("[%s] %s: certificate expires %s (%s remaining), issuer %s",
			r.summary.Level(now), r.summary.Endpoint,
			r.summary.NotAfter.Format("2006-01-02"),
			formatRemaining(r.summary.Remaining(now)), r.summary.Issuer)
	}
}

// postWebhook sends a Slack-compatible {"text": ...} payload, which
// most chat and paging tools accept as-is.
func postWebhook(url, message string) error {
	payload, err := json.Marshal(map[string]string{"text": message})
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(payload))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	io.Copy(io.Discard, resp.Body)
	if resp.StatusCode >= 300 {
		return fmt.Errorf("webhook returned %s", resp.Status)
	}
	return nil
}

// scanAll fetches every endpoint concurrently. A fleet scan is bounded
// by the slowest endpoint, not the sum of all of them.
func scanAll(endpoints []string, timeout time.Duration) []result {
	results := make([]result, len(endpoints))
	var wg sync.WaitGroup
	for i, endpoint := range endpoints {
		wg.Add(1)
		go func() {
			defer wg.Done()
			ctx, cancel := context.WithTimeout(context.Background(), timeout)
			defer cancel()
			summary, err := certscan.Fetch(ctx, endpoint)
			results[i] = result{endpoint: endpoint, summary: summary, err: err}
		}()
	}
	wg.Wait()
	return results
}

// sortResults orders soonest-expiry first, scan errors last.
func sortResults(results []result) {
	sort.Slice(results, func(i, j int) bool {
		if (results[i].err == nil) != (results[j].err == nil) {
			return results[i].err == nil
		}
		return results[i].summary.NotAfter.Before(results[j].summary.NotAfter)
	})
}

// exitCode maps the worst result to the process exit status.
func exitCode(results []result, now time.Time) int {
	code := 0
	for _, r := range results {
		if r.err != nil {
			if code < 1 {
				code = 1
			}
			continue
		}
		switch level := r.summary.Level(now); {
		case level >= certscan.LevelPage1d:
			code = 2
		case level >= certscan.LevelWarn30 && code < 1:
			code = 1
		}
	}
	return code
}

func report(out io.Writer, results []result, now time.Time) int {
	sortResults(results)
	w := tabwriter.NewWriter(out, 0, 0, 2, ' ', 0)
	fmt.Fprintln(w, "LEVEL\tENDPOINT\tEXPIRES\tREMAINING\tISSUER")
	for _, r := range results {
		if r.err != nil {
			fmt.Fprintf(w, "ERROR\t%s\t-\t-\t%v\n", r.endpoint, r.err)
			continue
		}
		fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\n",
			r.summary.Level(now),
			r.summary.Endpoint,
			r.summary.NotAfter.Format("2006-01-02"),
			formatRemaining(r.summary.Remaining(now)),
			r.summary.Issuer,
		)
		if r.summary.VerifyError != "" {
			fmt.Fprintf(w, "\tverify: %s\n", r.summary.VerifyError)
		}
	}
	w.Flush()
	return exitCode(results, now)
}

// jsonResult is the machine-readable form of one scan result. Level and
// remainingSeconds are computed at scan time so consumers do not have
// to reimplement the ladder.
type jsonResult struct {
	Endpoint         string   `json:"endpoint"`
	Level            string   `json:"level"`
	Subject          string   `json:"subject,omitempty"`
	DNSNames         []string `json:"dnsNames,omitempty"`
	Issuer           string   `json:"issuer,omitempty"`
	NotBefore        string   `json:"notBefore,omitempty"`
	NotAfter         string   `json:"notAfter,omitempty"`
	RemainingSeconds int64    `json:"remainingSeconds"`
	SerialNumber     string   `json:"serialNumber,omitempty"`
	VerifyError      string   `json:"verifyError,omitempty"`
	Error            string   `json:"error,omitempty"`
}

func reportJSON(out io.Writer, results []result, now time.Time) int {
	sortResults(results)
	rows := make([]jsonResult, 0, len(results))
	for _, r := range results {
		if r.err != nil {
			rows = append(rows, jsonResult{
				Endpoint: r.endpoint,
				Level:    "ERROR",
				Error:    r.err.Error(),
			})
			continue
		}
		rows = append(rows, jsonResult{
			Endpoint:         r.summary.Endpoint,
			Level:            r.summary.Level(now).String(),
			Subject:          r.summary.Subject,
			DNSNames:         r.summary.DNSNames,
			Issuer:           r.summary.Issuer,
			NotBefore:        r.summary.NotBefore.Format(time.RFC3339),
			NotAfter:         r.summary.NotAfter.Format(time.RFC3339),
			RemainingSeconds: int64(r.summary.Remaining(now).Seconds()),
			SerialNumber:     r.summary.SerialNumber,
			VerifyError:      r.summary.VerifyError,
		})
	}
	encoder := json.NewEncoder(out)
	encoder.SetIndent("", "  ")
	if err := encoder.Encode(rows); err != nil {
		fmt.Fprintln(os.Stderr, "lightkeeper: encode JSON:", err)
		return 2
	}
	return exitCode(results, now)
}

func formatRemaining(d time.Duration) string {
	if d < 0 {
		return "-" + formatRemaining(-d)
	}
	switch {
	case d >= 48*time.Hour:
		return fmt.Sprintf("%dd", int(d.Hours())/24)
	case d >= time.Hour:
		return fmt.Sprintf("%dh", int(d.Hours()))
	case d >= time.Minute:
		return fmt.Sprintf("%dm", int(d.Minutes()))
	default:
		return fmt.Sprintf("%ds", int(d.Seconds()))
	}
}
