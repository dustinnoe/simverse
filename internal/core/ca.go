package core

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

// CA manages the auto-generated Simverse Root CA and on-the-fly leaf certificates
// for *.simverse domains and virtual device IP addresses.
type CA struct {
	rootCert *x509.Certificate
	rootKey  *ecdsa.PrivateKey
	rootPEM  []byte
	tld      string

	mu    sync.RWMutex
	cache map[string]*tls.Certificate
}

// LoadOrCreateCA loads a persisted Root CA from dataDir (if non-empty and present)
// or generates a fresh ECDSA P-256 Root CA and persists it.
func LoadOrCreateCA(dataDir, tld string) (*CA, error) {
	if tld == "" {
		tld = "simverse"
	}
	var certPath, keyPath string
	if dataDir != "" {
		if err := os.MkdirAll(dataDir, 0o755); err != nil {
			return nil, fmt.Errorf("create CA data dir: %w", err)
		}
		certPath = filepath.Join(dataDir, "ca.pem")
		keyPath = filepath.Join(dataDir, "ca-key.pem")
		if certBytes, err := os.ReadFile(certPath); err == nil {
			if keyBytes, err := os.ReadFile(keyPath); err == nil {
				ca, err := parseCA(certBytes, keyBytes, tld)
				if err == nil {
					return ca, nil
				}
			}
		}
	}

	rootKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generate root CA key: %w", err)
	}

	serial, err := randomSerial()
	if err != nil {
		return nil, err
	}

	now := time.Now().UTC()
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName:   fmt.Sprintf("Simverse Root CA (.%s)", tld),
			Organization: []string{"Simverse Simulation Engine"},
		},
		NotBefore:             now.Add(-5 * time.Minute),
		NotAfter:              now.AddDate(10, 0, 0),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLenZero:        true,
	}

	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &rootKey.PublicKey, rootKey)
	if err != nil {
		return nil, fmt.Errorf("create root CA cert: %w", err)
	}
	rootCert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, fmt.Errorf("parse generated root CA cert: %w", err)
	}

	rootPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyDER, err := x509.MarshalECPrivateKey(rootKey)
	if err != nil {
		return nil, fmt.Errorf("marshal root CA key: %w", err)
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})

	if certPath != "" && keyPath != "" {
		_ = os.WriteFile(certPath, rootPEM, 0o644)
		_ = os.WriteFile(keyPath, keyPEM, 0o600)
	}

	return &CA{
		rootCert: rootCert,
		rootKey:  rootKey,
		rootPEM:  rootPEM,
		tld:      tld,
		cache:    make(map[string]*tls.Certificate),
	}, nil
}

func parseCA(certPEM, keyPEM []byte, tld string) (*CA, error) {
	certBlock, _ := pem.Decode(certPEM)
	if certBlock == nil {
		return nil, fmt.Errorf("invalid CA cert PEM")
	}
	rootCert, err := x509.ParseCertificate(certBlock.Bytes)
	if err != nil {
		return nil, err
	}
	keyBlock, _ := pem.Decode(keyPEM)
	if keyBlock == nil {
		return nil, fmt.Errorf("invalid CA key PEM")
	}
	rootKey, err := x509.ParseECPrivateKey(keyBlock.Bytes)
	if err != nil {
		return nil, err
	}
	return &CA{
		rootCert: rootCert,
		rootKey:  rootKey,
		rootPEM:  certPEM,
		tld:      tld,
		cache:    make(map[string]*tls.Certificate),
	}, nil
}

// RootCertPEM returns the Root CA certificate encoded as PEM for GET /_admin/ca.pem.
func (c *CA) RootCertPEM() []byte {
	out := make([]byte, len(c.rootPEM))
	copy(out, c.rootPEM)
	return out
}

// RootCertPool returns an x509.CertPool trusting this CA (useful for Go clients and tests).
func (c *CA) RootCertPool() *x509.CertPool {
	pool := x509.NewCertPool()
	pool.AppendCertsFromPEM(c.rootPEM)
	return pool
}

// TLSConfig returns a server *tls.Config using dynamic on-the-fly certificate minting.
func (c *CA) TLSConfig() *tls.Config {
	return &tls.Config{
		MinVersion:     tls.VersionTLS12,
		GetCertificate: c.GetCertificate,
	}
}

// GetCertificate satisfies tls.Config.GetCertificate, minting and caching a leaf
// certificate for the requested SNI server name or local socket IP address.
func (c *CA) GetCertificate(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
	name := strings.TrimSpace(strings.ToLower(hello.ServerName))
	if name == "" && hello.Conn != nil && hello.Conn.LocalAddr() != nil {
		if host, _, err := net.SplitHostPort(hello.Conn.LocalAddr().String()); err == nil {
			name = host
		}
	}
	if name == "" {
		name = "localhost"
	}
	return c.CertForHost(name)
}

// CertForHost mints or returns a cached leaf TLS certificate for a DNS name or IP literal.
func (c *CA) CertForHost(host string) (*tls.Certificate, error) {
	host = normalizeHost(host)
	if host == "" {
		host = "localhost"
	}

	c.mu.RLock()
	if cert, ok := c.cache[host]; ok {
		c.mu.RUnlock()
		return cert, nil
	}
	c.mu.RUnlock()

	c.mu.Lock()
	defer c.mu.Unlock()
	if cert, ok := c.cache[host]; ok {
		return cert, nil
	}

	leafKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, fmt.Errorf("generate leaf key for %s: %w", host, err)
	}
	serial, err := randomSerial()
	if err != nil {
		return nil, err
	}

	now := time.Now().UTC()
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName:   host,
			Organization: []string{"Simverse Twin"},
		},
		NotBefore:             now.Add(-5 * time.Minute),
		NotAfter:              now.AddDate(1, 0, 0),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}

	if ip := net.ParseIP(host); ip != nil {
		tmpl.IPAddresses = []net.IP{ip}
	} else {
		tmpl.DNSNames = []string{host}
		if host != "localhost" && !strings.HasPrefix(host, "*.") {
			tmpl.DNSNames = append(tmpl.DNSNames, "*."+c.tld)
		}
	}

	der, err := x509.CreateCertificate(rand.Reader, tmpl, c.rootCert, &leafKey.PublicKey, c.rootKey)
	if err != nil {
		return nil, fmt.Errorf("sign leaf cert for %s: %w", host, err)
	}

	tlsCert := &tls.Certificate{
		Certificate: [][]byte{der, c.rootCert.Raw},
		PrivateKey:  leafKey,
	}
	c.cache[host] = tlsCert
	return tlsCert, nil
}

// Evict removes any cached leaf certificates for the given hostnames or IP literals.
func (c *CA) Evict(hosts ...string) {
	if c == nil || len(hosts) == 0 {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	for _, h := range hosts {
		norm := normalizeHost(h)
		if norm != "" {
			delete(c.cache, norm)
		}
	}
}

// CacheHas reports whether a leaf certificate for host is currently cached.
func (c *CA) CacheHas(host string) bool {
	if c == nil {
		return false
	}
	norm := normalizeHost(host)
	c.mu.RLock()
	defer c.mu.RUnlock()
	_, ok := c.cache[norm]
	return ok
}

func randomSerial() (*big.Int, error) {
	limit := new(big.Int).Lsh(big.NewInt(1), 128)
	n, err := rand.Int(rand.Reader, limit)
	if err != nil {
		return nil, fmt.Errorf("generate certificate serial: %w", err)
	}
	return n, nil
}
