package certscan

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"math/big"
	"net"
	"testing"
	"time"
)

// serveTLS starts a TLS listener presenting a self-signed cert with the
// given validity window and returns its host:port endpoint.
func serveTLS(t *testing.T, notBefore, notAfter time.Time) string {
	t.Helper()

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(42),
		Subject:      pkix.Name{CommonName: "localhost"},
		DNSNames:     []string{"localhost"},
		NotBefore:    notBefore,
		NotAfter:     notAfter,
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		IsCA:         true,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert := tls.Certificate{
		Certificate: [][]byte{der},
		PrivateKey:  key,
	}

	listener, err := tls.Listen("tcp", "127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   tls.VersionTLS12,
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { listener.Close() })
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			// Complete the handshake so the client can read the cert,
			// then hang up. The scan never sends application data.
			if tlsConn, ok := conn.(*tls.Conn); ok {
				tlsConn.Handshake()
			}
			conn.Close()
		}
	}()
	return listener.Addr().String()
}

func TestFetchHealthyCert(t *testing.T) {
	now := time.Now()
	endpoint := serveTLS(t, now.Add(-time.Hour), now.Add(90*24*time.Hour))

	summary, err := Fetch(context.Background(), endpoint)
	if err != nil {
		t.Fatal(err)
	}
	if summary.Level(now) != LevelOK {
		t.Errorf("level = %v, want OK", summary.Level(now))
	}
	if len(summary.DNSNames) != 1 || summary.DNSNames[0] != "localhost" {
		t.Errorf("DNSNames = %v, want [localhost]", summary.DNSNames)
	}
	// Self-signed, so chain verification must fail even though the
	// fetch itself succeeded. Inspecting is not validating.
	if summary.VerifyError == "" {
		t.Error("VerifyError is empty for a self-signed cert")
	}
}

func TestFetchExpiredCert(t *testing.T) {
	now := time.Now()
	endpoint := serveTLS(t, now.Add(-48*time.Hour), now.Add(-time.Hour))

	// A verifying dial would refuse this handshake. Fetch must not:
	// expired certs are the entire reason this tool exists.
	summary, err := Fetch(context.Background(), endpoint)
	if err != nil {
		t.Fatal(err)
	}
	if summary.Level(now) != LevelExpired {
		t.Errorf("level = %v, want EXPIRED", summary.Level(now))
	}
	if summary.Remaining(now) >= 0 {
		t.Errorf("Remaining = %v, want negative", summary.Remaining(now))
	}
}

func TestFetchUnreachable(t *testing.T) {
	// Reserve a port, then close it so nothing is listening there.
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	endpoint := listener.Addr().String()
	listener.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if _, err := Fetch(ctx, endpoint); err == nil {
		t.Fatal("Fetch to a closed port succeeded, want error")
	}
}

func TestSplitEndpoint(t *testing.T) {
	tests := []struct {
		endpoint string
		host     string
		port     string
	}{
		{"google.com", "google.com", "443"},
		{"google.com:8443", "google.com", "8443"},
		{"127.0.0.1:8080", "127.0.0.1", "8080"},
		{"[::1]:443", "::1", "443"},
	}
	for _, tt := range tests {
		host, port, err := splitEndpoint(tt.endpoint)
		if err != nil {
			t.Errorf("splitEndpoint(%q): %v", tt.endpoint, err)
			continue
		}
		if host != tt.host || port != tt.port {
			t.Errorf("splitEndpoint(%q) = %q:%q, want %q:%q", tt.endpoint, host, port, tt.host, tt.port)
		}
	}
	if _, _, err := splitEndpoint("  "); err == nil {
		t.Error("splitEndpoint of blank succeeded, want error")
	}
}
