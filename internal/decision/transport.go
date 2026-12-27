package decision

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
)

// A scan may run inside an untrusted checkout. Resolve trust material
// independently of that directory and never report paths or PEM data.
func readTLSFile(path string) ([]byte, error) {
	if !filepath.IsAbs(path) {
		return nil, errors.New("decision TLS files require absolute paths")
	}
	const limit = 4 << 20
	invalid := errors.New("expected a readable regular decision TLS file up to 4 MiB")
	f, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, invalid
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Size() > limit {
		return nil, invalid
	}
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil || len(data) > limit {
		return nil, invalid
	}
	return data, nil
}

func newTransport(cfg Config) (*http.Client, error) {
	if cfg.Network == "" {
		cfg.Network = "local"
	}
	u, err := endpointURL(cfg.URL, cfg.Network)
	if err != nil {
		return nil, err
	}
	tlsConfig := &tls.Config{MinVersion: tls.VersionTLS12}
	if u.Scheme != "https" && (cfg.CAFile != "" || cfg.CertFile != "" || cfg.KeyFile != "") {
		return nil, errors.New("decision TLS settings require HTTPS")
	}
	if cfg.CAFile != "" {
		pem, err := readTLSFile(cfg.CAFile)
		if err != nil {
			return nil, err
		}
		tlsConfig.RootCAs = x509.NewCertPool()
		if !tlsConfig.RootCAs.AppendCertsFromPEM(pem) {
			return nil, errors.New("invalid decision CA file")
		}
	}
	if cfg.CertFile != "" || cfg.KeyFile != "" {
		if cfg.CertFile == "" || cfg.KeyFile == "" {
			return nil, errors.New("decision client certificate and key must be set together")
		}
		certPEM, err := readTLSFile(cfg.CertFile)
		if err != nil {
			return nil, err
		}
		keyPEM, err := readTLSFile(cfg.KeyFile)
		if err != nil {
			return nil, err
		}
		cert, err := tls.X509KeyPair(certPEM, keyPEM)
		if err != nil {
			return nil, errors.New("invalid decision client certificate or key")
		}
		tlsConfig.Certificates = []tls.Certificate{cert}
	}

	// Keep the original URL hostname for TLS verification and SNI. A fresh
	// transport has no proxy, cookie jar or ambient client credentials.
	d := endpointDialer{network: cfg.Network, lookup: net.DefaultResolver.LookupNetIP}
	tr := &http.Transport{
		TLSClientConfig:        tlsConfig,
		TLSHandshakeTimeout:    cfg.Timeout,
		IdleConnTimeout:        cfg.Timeout,
		MaxResponseHeaderBytes: 64 << 10,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			// net/http can continue a dial after the request is canceled.
			ctx, cancel := context.WithTimeout(ctx, cfg.Timeout)
			defer cancel()
			return d.dial(ctx, network, addr)
		},
	}
	return &http.Client{
		Transport:     tr,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}, nil
}

var (
	errEndpoint = errors.New("invalid decision URL for selected network")
	dnsLabel    = regexp.MustCompile(`^[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?$`)
)

func endpointURL(raw, network string) (*url.URL, error) {
	u, err := url.Parse(raw)
	if err != nil || u.User != nil || u.Host == "" || strings.ContainsAny(raw, "?#") || strings.HasSuffix(u.Host, ":") {
		return nil, errEndpoint
	}
	if network != "local" && network != "private" && network != "remote" {
		return nil, errEndpoint
	}
	if u.Scheme != "https" && !(network == "local" && u.Scheme == "http") {
		return nil, errEndpoint
	}
	if port := u.Port(); port != "" {
		if p, err := strconv.ParseUint(port, 10, 16); err != nil || p == 0 {
			return nil, errEndpoint
		}
	}
	host := u.Hostname()
	if ip, err := netip.ParseAddr(host); err == nil {
		if ip.Is6() != strings.HasPrefix(u.Host, "[") || !allowedIP(ip, network) {
			return nil, errEndpoint
		}
		return u, nil
	}
	host = strings.TrimSuffix(host, ".")
	if strings.HasPrefix(u.Host, "[") || len(host) > 253 || strings.Trim(host, "0123456789.") == "" {
		return nil, errEndpoint
	}
	for label := range strings.SplitSeq(host, ".") {
		if !dnsLabel.MatchString(label) {
			return nil, errEndpoint
		}
	}
	if strings.EqualFold(host, "localhost") != (network == "local") {
		return nil, errEndpoint
	}
	switch strings.ToLower(host) {
	case "metadata", "metadata.google.internal", "metadata.goog", "instance-data", "instance-data.ec2.internal":
		return nil, errEndpoint
	}
	return u, nil
}

// IsGlobalUnicast includes private, shared, documentation and other special
// addresses. Exclude those explicitly, including cloud infrastructure IPs.
var reservedNetworks = []netip.Prefix{
	netip.MustParsePrefix("0.0.0.0/8"),
	netip.MustParsePrefix("100.64.0.0/10"),
	netip.MustParsePrefix("168.63.129.16/32"),
	netip.MustParsePrefix("192.0.0.0/24"),
	netip.MustParsePrefix("192.0.2.0/24"),
	netip.MustParsePrefix("192.88.99.0/24"),
	netip.MustParsePrefix("198.18.0.0/15"),
	netip.MustParsePrefix("198.51.100.0/24"),
	netip.MustParsePrefix("203.0.113.0/24"),
	netip.MustParsePrefix("240.0.0.0/4"),
	netip.MustParsePrefix("2001::/23"),
	netip.MustParsePrefix("2001:db8::/32"),
	netip.MustParsePrefix("2002::/16"),
	netip.MustParsePrefix("3fff::/20"),
	netip.MustParsePrefix("fd00:ec2::254/128"),
	netip.MustParsePrefix("fd20:ce::254/128"),
}

var publicIPv6 = netip.MustParsePrefix("2000::/3")

func allowedIP(ip netip.Addr, network string) bool {
	if !ip.IsValid() || ip.Zone() != "" {
		return false
	}
	ip = ip.Unmap()
	if network == "local" {
		return ip.IsLoopback()
	}
	if !ip.IsGlobalUnicast() {
		return false
	}
	for _, prefix := range reservedNetworks {
		if prefix.Contains(ip) {
			return false
		}
	}
	switch network {
	case "private":
		return ip.IsPrivate()
	case "remote":
		return !ip.IsPrivate() && (ip.Is4() || publicIPv6.Contains(ip))
	default:
		return false
	}
}

type endpointDialer struct {
	network string
	lookup  func(context.Context, string, string) ([]netip.Addr, error)
}

func (d endpointDialer) dial(ctx context.Context, network, addr string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, errEndpoint
	}
	ips, err := d.lookup(ctx, "ip", host)
	if err != nil || len(ips) == 0 {
		return nil, errEndpoint
	}
	// Reject mixed answers before making any connection. Dial numeric IPs
	// directly so a second DNS lookup cannot change the destination.
	for _, ip := range ips {
		if !allowedIP(ip, d.network) {
			return nil, errEndpoint
		}
	}
	var dialer net.Dialer
	for _, ip := range ips {
		conn, err := dialer.DialContext(ctx, network, net.JoinHostPort(ip.Unmap().String(), port))
		if err == nil {
			return conn, nil
		}
	}
	return nil, ErrUnavailable
}
