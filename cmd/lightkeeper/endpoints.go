package main

import (
	"bufio"
	"fmt"
	"io"
	"os"
	"strings"
)

// collectEndpoints merges positional args with an optional endpoint
// file. Duplicates are dropped, first occurrence wins, so the same
// host listed in both places is scanned once.
func collectEndpoints(args []string, file string) ([]string, error) {
	endpoints := make([]string, 0, len(args))
	seen := make(map[string]bool)
	add := func(endpoint string) {
		endpoint = strings.TrimSpace(endpoint)
		if endpoint == "" || seen[endpoint] {
			return
		}
		seen[endpoint] = true
		endpoints = append(endpoints, endpoint)
	}
	for _, arg := range args {
		add(arg)
	}

	if file == "" {
		return endpoints, nil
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

	fromFile, err := parseEndpoints(reader)
	if err != nil {
		return nil, err
	}
	for _, endpoint := range fromFile {
		add(endpoint)
	}
	return endpoints, nil
}

// parseEndpoints reads one endpoint per line. Blank lines and lines
// starting with # are ignored, and a trailing # comment is stripped,
// so the file can carry notes next to each host:
//
//	# production
//	api.example.com        # owned by platform
//	example.com:8443
func parseEndpoints(reader io.Reader) ([]string, error) {
	var endpoints []string
	scanner := bufio.NewScanner(reader)
	for scanner.Scan() {
		line := scanner.Text()
		if i := strings.Index(line, "#"); i >= 0 {
			line = line[:i]
		}
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		endpoints = append(endpoints, line)
	}
	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("read endpoint file: %w", err)
	}
	return endpoints, nil
}
