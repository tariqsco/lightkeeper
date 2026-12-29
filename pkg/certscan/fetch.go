/*
 * File: pkg/certscan/fetch.go
 * Author: Tariq Scott
 * Description: Fetches the TLS certificate an endpoint presents and maps
 *              it to a CertSummary DTO.
 */

package certscan

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net"
	"strings"
	"time"
)

// CertSummary is everything the ladder and the CLI need to know about
// one endpoint's certificate. Raw x509 types stop at this boundary.
type CertSummary struct {
	Endpoint     string
	Subject      string
	DNSNames     []string
	Issuer       string
	NotBefore    time.Time
	NotAfter     time.Time
	SerialNumber string
	// VerifyError is empty when the chain verifies for the endpoint's
	// hostname. A cert can be unexpired and still broken (wrong name,
	// untrusted issuer), and that is worth reporting separately from
	// the expiry level.
	VerifyError string
}

// Level classifies the certificate against the alert ladder as of now.
func (c CertSummary) Level(now time.Time) Level {
	return Classify(now, c.NotAfter)
}

// Remaining is how long the certificate has left as of now. Negative
// means it already expired.
func (c CertSummary) Remaining(now time.Time) time.Duration {
	return c.NotAfter.Sub(now)
}

// Fetch dials endpoint (host or host:port, port defaults to 443) and
// returns the leaf certificate it presents.
//
// The dial deliberately uses InsecureSkipVerify. Lightkeeper exists to
// inspect certificates that are expired, self-signed, or otherwise
// broken, and a verifying dial would refuse to complete the handshake
// for exactly those endpoints. Inspecting is not validating, so
// validation still happens, just afterwards and separately: the chain
// is verified against the system roots and the result lands in
// VerifyError instead of aborting the scan.
func Fetch(ctx context.Context, endpoint string) (CertSummary, error) {
	host, port, err := splitEndpoint(endpoint)
	if err != nil {
		return CertSummary{}, err
	}

	dialer := &tls.Dialer{
		NetDialer: &net.Dialer{},
		Config: &tls.Config{
			InsecureSkipVerify: true, // inspect, then verify separately below
			ServerName:         host,
			MinVersion:         tls.VersionTLS12,
		},
	}

	conn, err := dialer.DialContext(ctx, "tcp", net.JoinHostPort(host, port))
	if err != nil {
		return CertSummary{}, fmt.Errorf("dial %s: %w", endpoint, err)
	}
	defer conn.Close()

	tlsConn, ok := conn.(*tls.Conn)
	if !ok {
		return CertSummary{}, fmt.Errorf("dial %s: not a TLS connection", endpoint)
	}
	peerCerts := tlsConn.ConnectionState().PeerCertificates
	if len(peerCerts) == 0 {
		return CertSummary{}, fmt.Errorf("%s presented no certificate", endpoint)
	}
	leaf := peerCerts[0]

	summary := CertSummary{
		Endpoint:     net.JoinHostPort(host, port),
		Subject:      leaf.Subject.String(),
		DNSNames:     leaf.DNSNames,
		Issuer:       leaf.Issuer.String(),
		NotBefore:    leaf.NotBefore,
		NotAfter:     leaf.NotAfter,
		SerialNumber: leaf.SerialNumber.Text(16),
	}

	if err := verifyChain(host, peerCerts); err != nil {
		summary.VerifyError = err.Error()
	}
	return summary, nil
}

// verifyChain checks the presented chain against the system roots for
// hostname, the way a normal client would.
func verifyChain(hostname string, peerCerts []*x509.Certificate) error {
	intermediates := x509.NewCertPool()
	for _, cert := range peerCerts[1:] {
		intermediates.AddCert(cert)
	}
	_, err := peerCerts[0].Verify(x509.VerifyOptions{
		DNSName:       hostname,
		Intermediates: intermediates,
	})
	return err
}

func splitEndpoint(endpoint string) (host, port string, err error) {
	endpoint = strings.TrimSpace(endpoint)
	if endpoint == "" {
		return "", "", fmt.Errorf("empty endpoint")
	}
	if h, p, err := net.SplitHostPort(endpoint); err == nil {
		return h, p, nil
	}
	// No port given. A bare hostname (or IPv6 literal without brackets
	// is ambiguous, so treat the whole thing as the host) gets 443.
	return endpoint, "443", nil
}
