package decision

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestDecisionEndpoint(t *testing.T) {
	for network, endpoints := range map[string][]string{
		"local":   {"http://127.0.0.1:11435/v1", "https://[::1]", "http://localhost", "https://LOCALHOST.:443"},
		"private": {"https://10.1.0.4", "https://192.168.1.10", "https://[fd12::5]:8443"},
		"remote":  {"https://8.8.8.8", "https://[2606:4700:4700::1111]"},
	} {
		for _, endpoint := range endpoints {
			for _, testNetwork := range []string{"local", "private", "remote", "invalid"} {
				if _, err := endpointURL(endpoint, testNetwork); (err == nil) != (network == testNetwork) {
					t.Errorf("%s %s: %v", testNetwork, endpoint, err)
				}
			}
		}
	}
	for _, network := range []string{"local", "private", "remote"} {
		for _, endpoint := range []string{
			"", "file:///secret", "https://", "https://[localhost]", "https://127.0.0.1:", "http://[::1%25zone]",
			"https://localhost:0", "https://host:99999", "http://127.0.0.1:bad", "https://[127.0.0.1]",
			"https://127.0.0.1?token=secret", "https://localhost?", "http://127.0.0.1#", "https://user:secret@host",
			"https://localhost#secret", "https://host/path?key=secret", "https://[::]", "https://0.0.0.0",
			"https://[ff02::1]", "https://[fe80::123]", "https://224.1.1.1", "https://198.18.0.1",
			"https://[::ffff:169.254.169.254]", "https://169.254.169.254", "https://100.100.100.200",
			"https://[fd00:ec2::254]", "https://168.63.129.16", "https://metadata.google.internal.",
			"https://[64:ff9b::7f00:1]", "http://api.example.org", "http://10.0.0.2", "https://bad..host",
		} {
			if _, err := endpointURL(endpoint, network); !errors.Is(err, errEndpoint) || strings.Contains(err.Error(), "secret") {
				t.Errorf("%s %s: %v", network, endpoint, err)
			}
		}
		_, err := endpointURL("https://api.example.org:443/v1", network)
		if (err != nil) != (network == "local") {
			t.Errorf("hostname on %s: %v", network, err)
		}
	}
}

func TestDecisionDNS(t *testing.T) {
	srv := httptest.NewServer(http.NotFoundHandler())
	defer srv.Close()
	_, port, err := net.SplitHostPort(srv.Listener.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	local := netip.MustParseAddr("127.0.0.1")
	private := netip.MustParseAddr("192.168.1.4")
	public := netip.MustParseAddr("8.8.8.8")
	metadata := netip.MustParseAddr("169.254.169.254")
	var calls int
	var answer []netip.Addr
	d := endpointDialer{network: "local", lookup: func(ctx context.Context, network, host string) ([]netip.Addr, error) {
		calls++
		if network != "ip" || host != "localhost" {
			t.Errorf("unexpected lookup: %s %s", network, host)
		}
		return answer, nil
	}}
	answer = []netip.Addr{local}
	conn, err := d.dial(t.Context(), "tcp", "localhost:"+port)
	if err != nil {
		t.Fatal(err)
	}
	if err := conn.Close(); err != nil {
		t.Fatal(err)
	}
	if calls != 1 {
		t.Fatalf("got %d lookups", calls)
	}
	for _, tc := range []struct {
		network string
		ips     []netip.Addr
	}{
		{"local", []netip.Addr{local, private}},
		{"local", []netip.Addr{metadata}},
		{"local", nil},
		{"private", []netip.Addr{private, public}},
		{"remote", []netip.Addr{public, private}},
		{"remote", []netip.Addr{metadata}},
	} {
		d.network, answer = tc.network, tc.ips
		if conn, err := d.dial(t.Context(), "tcp", "localhost:"+port); conn != nil || !errors.Is(err, errEndpoint) {
			t.Fatalf("accepted %s %v: %v", d.network, answer, err)
		}
	}
}

func TestDecisionTransportSettings(t *testing.T) {
	t.Setenv("HTTPS_PROXY", "https://proxy.invalid")
	client, err := newTransport(Config{URL: "https://api.example.org", Network: "remote", Timeout: time.Second})
	if err != nil {
		t.Fatal(err)
	}
	tr := client.Transport.(*http.Transport)
	if tr.Proxy != nil || client.Jar != nil || tr.MaxResponseHeaderBytes != 64<<10 || tr.TLSClientConfig.InsecureSkipVerify {
		t.Error("unsafe HTTP transport settings")
	}
	if !errors.Is(client.CheckRedirect(nil, nil), http.ErrUseLastResponse) {
		t.Error("redirects enabled")
	}
	for _, cfg := range []Config{
		{URL: "https://localhost", CertFile: "secret"},
		{URL: "https://localhost", KeyFile: "secret"},
		{URL: "https://localhost", CAFile: "secret"},
		{URL: "https://localhost", KeyFile: "secret", CertFile: "secret"},
		{URL: "http://localhost", CAFile: "secret"},
	} {
		if _, err := newTransport(cfg); err == nil || strings.Contains(err.Error(), "secret") {
			t.Errorf("bad TLS configuration: %v", err)
		}
	}
}

func TestTLSFileLimits(t *testing.T) {
	dir := t.TempDir()
	name := filepath.Join(dir, "private.pem")
	if err := os.WriteFile(name, nil, 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.Truncate(name, (4<<20)+1); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{dir, name, os.DevNull} {
		if _, err := readTLSFile(path); err == nil || strings.Contains(err.Error(), path) {
			t.Errorf("unexpected TLS file result: %v", err)
		}
	}
}

func TestDecisionMutualTLS(t *testing.T) {
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		NotBefore:    time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		DNSNames: []string{"localhost"},
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, pub, key)
	if err != nil {
		t.Fatal(err)
	}
	pk, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	writePEM := func(name, kind string, data []byte) string {
		t.Helper()
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, pem.EncodeToMemory(&pem.Block{Type: kind, Bytes: data}), 0600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	certPath := writePEM("cert.pem", "CERTIFICATE", der)
	keyPath := writePEM("key.pem", "PRIVATE KEY", pk)
	roots := x509.NewCertPool()
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	roots.AddCert(cert)
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.TLS.ServerName != "localhost" || len(r.TLS.VerifiedChains) == 0 {
			t.Error("missing SNI or client certificate")
		}
		w.WriteHeader(http.StatusNoContent)
	}))
	srv.TLS = &tls.Config{
		ClientAuth: tls.RequireAndVerifyClientCert, ClientCAs: roots,
		Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}},
	}
	srv.StartTLS()
	defer srv.Close()
	cfg := Config{URL: strings.Replace(srv.URL, "127.0.0.1", "localhost", 1), Network: "local", Timeout: 3 * time.Second, CAFile: certPath, CertFile: certPath, KeyFile: keyPath}
	t.Chdir(dir)
	for _, field := range []string{"ca", "cert", "key"} {
		relative := cfg
		switch field {
		case "ca":
			relative.CAFile = filepath.Base(certPath)
		case "cert":
			relative.CertFile = filepath.Base(certPath)
		case "key":
			relative.KeyFile = filepath.Base(keyPath)
		}
		if _, err := newTransport(relative); err == nil || !strings.Contains(err.Error(), "absolute") {
			t.Errorf("relative %s path: %v", field, err)
		}
	}
	client, err := newTransport(cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer client.CloseIdleConnections()
	client.Timeout = cfg.Timeout
	resp, err := client.Get(cfg.URL)
	if err != nil {
		t.Fatal(err)
	}
	if err := resp.Body.Close(); err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusNoContent {
		t.Error(resp.StatusCode)
	}
	if _, err := client.Get(srv.URL); err == nil {
		t.Error("accepted a certificate for the wrong hostname")
	}
}

func FuzzDecisionEndpoint(f *testing.F) {
	f.Add("https://localhost", "local")
	f.Add("https://[fd00:ec2::254]/", "private")
	f.Add("https://example.org/v1", "remote")
	f.Add("http://user:secret@127.0.0.1", "local")
	f.Fuzz(func(t *testing.T, raw, network string) {
		u, err := endpointURL(raw, network)
		if err != nil {
			return
		}
		if u.User != nil || u.Hostname() == "" || strings.ContainsAny(raw, "?#") || u.Scheme != "https" && !(network == "local" && u.Scheme == "http") {
			t.Fatal("unsafe endpoint")
		}
		if _, err := http.NewRequest(http.MethodPost, raw, nil); err != nil {
			t.Fatal("malformed HTTP endpoint")
		}
	})
}
