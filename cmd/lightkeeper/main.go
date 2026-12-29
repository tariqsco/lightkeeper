/*
 * File: cmd/lightkeeper/main.go
 * Author: Tariq Scott
 * Description: Thin CLI over pkg/certscan. Scans endpoints concurrently
 *              and prints certificates soonest-expiry first, as a table
 *              for humans or JSON for cron jobs and pipelines.
 */

package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"sort"
	"sync"
	"text/tabwriter"
	"time"

	"github.com/tariqsco/lightkeeper/pkg/certscan"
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

	results := scanAll(endpoints, *timeout)
	now := time.Now()
	if *jsonOut {
		os.Exit(reportJSON(os.Stdout, results, now))
	}
	os.Exit(report(os.Stdout, results, now))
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
