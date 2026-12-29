package main

import (
	"bufio"
	"fmt"
	"io"
	"os"
	"strings"
)

// Target is one endpoint to scan plus its ownership routing. Owner and
// Webhook come from the endpoint file; positional args have neither.
// This is the local stand-in for inventory lookup: the file is the
// CMDB until a real one exists.
type Target struct {
	Endpoint string
	Owner    string
	// Webhook overrides the global -webhook for this endpoint, so each
	// team's alerts land in their own channel.
	Webhook string
}

// collectTargets merges positional args with an optional endpoint
// file. Duplicates are dropped by endpoint, first occurrence wins, so
// the same host listed in both places is scanned once.
func collectTargets(args []string, file string) ([]Target, error) {
	targets := make([]Target, 0, len(args))
	seen := make(map[string]bool)
	add := func(target Target) {
		target.Endpoint = strings.TrimSpace(target.Endpoint)
		if target.Endpoint == "" || seen[target.Endpoint] {
			return
		}
		seen[target.Endpoint] = true
		targets = append(targets, target)
	}
	for _, arg := range args {
		add(Target{Endpoint: arg})
	}

	if file == "" {
		return targets, nil
	}

	var reader io.Reader
	if file == "-" {
		reader = os.Stdin
	} else {
		f, err := os.Open(file)
		if err != nil {
			return nil, fmt.Errorf("open endpoint file: %w", err)
		}
		defer f.Close()
		reader = f
	}

	fromFile, err := parseTargets(reader)
	if err != nil {
		return nil, err
	}
	for _, target := range fromFile {
		add(target)
	}
	return targets, nil
}

// parseTargets reads one target per line:
//
//	api.example.com owner=platform webhook=https://hooks.slack.com/services/...
//	web.example.com owner=web-team
//	plain.example.com
//
// Blank lines and # comments are ignored. Unknown attributes are an
// error with a line number: a typo'd owner= that silently did nothing
// would route alerts to nobody, which is worse than failing loudly.
func parseTargets(reader io.Reader) ([]Target, error) {
	var targets []Target
	scanner := bufio.NewScanner(reader)
	lineNo := 0
	for scanner.Scan() {
		lineNo++
		line := scanner.Text()
		if i := strings.Index(line, "#"); i >= 0 {
			line = line[:i]
		}
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		target := Target{Endpoint: fields[0]}
		for _, field := range fields[1:] {
			key, value, ok := strings.Cut(field, "=")
			if !ok || value == "" {
				return nil, fmt.Errorf("endpoint file line %d: %q is not key=value", lineNo, field)
			}
			switch key {
			case "owner":
				target.Owner = value
			case "webhook":
				target.Webhook = value
			default:
				return nil, fmt.Errorf("endpoint file line %d: unknown attribute %q (want owner or webhook)", lineNo, key)
			}
		}
		targets = append(targets, target)
	}
	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("read endpoint file: %w", err)
	}
	return targets, nil
}

// webhookFor picks the alert destination for a target: its own webhook
// if it has one, otherwise the global -webhook.
func webhookFor(target Target, global string) string {
	if target.Webhook != "" {
		return target.Webhook
	}
	return global
}
