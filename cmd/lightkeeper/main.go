/*
 * File: cmd/lightkeeper/main.go
 * Author: Tariq Scott
 * Description: Thin CLI over pkg/certscan. Scans endpoints concurrently
 *              and prints certificates soonest-expiry first.
 */

package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"sort"
	"sync"
	"text/tabwriter"
	"time"

	"github.com/tariqsco/lightkeeper/pkg/certscan"
)

type result struct {
	summary certscan.CertSummary
	err     error
}

func main() {
	timeout := flag.Duration("timeout", 10*time.Second, "per-endpoint dial timeout")
	flag.Usage = func() {
		fmt.Fprintf(os.Stderr, "Usage: lightkeeper [flags] <host[:port]> [host[:port]...]\n\n")
		fmt.Fprintf(os.Stderr, "Scans TLS endpoints and prints certificates soonest-expiry first,\n")
		fmt.Fprintf(os.Stderr, "classified against the alert ladder (OK, WARN-30D, WARN-14D,\n")
		fmt.Fprintf(os.Stderr, "ALERT-3D, PAGE-1D, PAGE-12H, PAGE-1H, EXPIRED).\n\n")
		fmt.Fprintf(os.Stderr, "Exit status: 0 all healthy, 1 any warning/alert or scan error,\n")
		fmt.Fprintf(os.Stderr, "2 any page-level or expired certificate.\n\n")
		flag.PrintDefaults()
	}
	flag.Parse()

	endpoints := flag.Args()
	if len(endpoints) == 0 {
		flag.Usage()
		os.Exit(2)
	}

	results := scanAll(endpoints, *timeout)
	os.Exit(report(results, time.Now()))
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
			results[i] = result{summary: summary, err: err}
		}()
	}
	wg.Wait()
	return results
}

// report prints results soonest-expiry first (errors last) and returns
// the process exit code.
func report(results []result, now time.Time) int {
	sort.Slice(results, func(i, j int) bool {
		if (results[i].err == nil) != (results[j].err == nil) {
			return results[i].err == nil
		}
		return results[i].summary.NotAfter.Before(results[j].summary.NotAfter)
	})

	exitCode := 0
	w := tabwriter.NewWriter(os.Stdout, 0, 0, 2, ' ', 0)
	fmt.Fprintln(w, "LEVEL\tENDPOINT\tEXPIRES\tREMAINING\tISSUER")
	for _, r := range results {
		if r.err != nil {
			fmt.Fprintf(w, "ERROR\t-\t-\t-\t%v\n", r.err)
			if exitCode < 1 {
				exitCode = 1
			}
			continue
		}
		level := r.summary.Level(now)
		switch {
		case level >= certscan.LevelPage1d:
			exitCode = 2
		case level >= certscan.LevelWarn30 && exitCode < 1:
			exitCode = 1
		}
		fmt.Fprintf(w, "%s\t%s\t%s\t%s\t%s\n",
			level,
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
	return exitCode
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
