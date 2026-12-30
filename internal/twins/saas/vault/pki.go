package vault

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"sort"
	"strings"
	"time"

	"github.com/dustinnoe/simverse/internal/store"
	"github.com/dustinnoe/simverse/internal/twins/saas/saasutil"
)

func (t *Twin) ensurePKICALocked(ctx context.Context) (PKICARecord, error) {
	var ca PKICARecord
	err := t.db.Get(ctx, kindPKICA, "root", &ca)
	if err == nil && ca.CertificatePEM != "" && ca.PrivateKeyPEM != "" {
		return ca, nil
	}
	if err != nil && !errors.Is(err, store.ErrNotFound) {
		return PKICARecord{}, err
	}

	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return PKICARecord{}, fmt.Errorf("generate pki ca key: %w", err)
	}

	serial, err := randomSerialNumber()
	if err != nil {
		return PKICARecord{}, err
	}

	now := time.Now().UTC()
	notAfter := now.AddDate(10, 0, 0)
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName:   "Simverse Vault Root CA",
			Organization: []string{"Simverse"},
		},
		NotBefore:             now.Add(-time.Minute),
		NotAfter:              notAfter,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign | x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
		IsCA:                  true,
		MaxPathLen:            1,
	}

	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &priv.PublicKey, priv)
	if err != nil {
		return PKICARecord{}, fmt.Errorf("sign pki ca cert: %w", err)
	}
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})

	keyDER, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		return PKICARecord{}, fmt.Errorf("marshal pki ca key: %w", err)
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})

	ca = PKICARecord{
		SerialNumber:   formatVaultSerial(serial),
		CommonName:     tmpl.Subject.CommonName,
		CertificatePEM: string(certPEM),
		PrivateKeyPEM:  string(keyPEM),
		Expiration:     notAfter.Unix(),
		CreatedAt:      now.Format(time.RFC3339),
	}
	if err := t.db.Put(ctx, kindPKICA, "root", ca); err != nil {
		return PKICARecord{}, err
	}
	return ca, nil
}

func parsePKICA(ca PKICARecord) (*x509.Certificate, crypto.Signer, error) {
	block, _ := pem.Decode([]byte(ca.CertificatePEM))
	if block == nil {
		return nil, nil, fmt.Errorf("invalid CA certificate PEM")
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, nil, err
	}
	kBlock, _ := pem.Decode([]byte(ca.PrivateKeyPEM))
	if kBlock == nil {
		return nil, nil, fmt.Errorf("invalid CA private key PEM")
	}
	priv, err := x509.ParseECPrivateKey(kBlock.Bytes)
	if err != nil {
		return nil, nil, err
	}
	return cert, priv, nil
}

func randomSerialNumber() (*big.Int, error) {
	limit := new(big.Int).Lsh(big.NewInt(1), 128)
	n, err := rand.Int(rand.Reader, limit)
	if err != nil {
		return nil, err
	}
	if n.Sign() <= 0 {
		n = big.NewInt(1)
	}
	return n, nil
}

func formatVaultSerial(serial *big.Int) string {
	b := serial.Bytes()
	if len(b) == 0 {
		return "00"
	}
	hx := hex.EncodeToString(b)
	parts := make([]string, 0, len(hx)/2)
	for i := 0; i < len(hx); i += 2 {
		parts = append(parts, hx[i:i+2])
	}
	return strings.Join(parts, ":")
}

func normalizeVaultSerial(s string) string {
	s = strings.TrimSpace(strings.ToLower(s))
	s = strings.ReplaceAll(s, "-", ":")
	return s
}

func (t *Twin) issuePKICertLocked(ctx context.Context, role, commonName string, altNames []string, ipSANs []string, ttl time.Duration, keyType string) (PKICertRecord, string, error) {
	caRec, err := t.ensurePKICALocked(ctx)
	if err != nil {
		return PKICertRecord{}, "", err
	}
	caCert, caSigner, err := parsePKICA(caRec)
	if err != nil {
		return PKICertRecord{}, "", err
	}

	if ttl <= 0 {
		ttl = 30 * 24 * time.Hour
	}

	keyType = strings.ToLower(strings.TrimSpace(keyType))
	if keyType == "" {
		keyType = "ec"
	}

	var (
		pubKey     crypto.PublicKey
		privKeyPEM string
	)
	switch keyType {
	case "rsa":
		k, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			return PKICertRecord{}, "", err
		}
		pubKey = &k.PublicKey
		privKeyPEM = string(pem.EncodeToMemory(&pem.Block{
			Type:  "RSA PRIVATE KEY",
			Bytes: x509.MarshalPKCS1PrivateKey(k),
		}))
	default:
		keyType = "ec"
		k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			return PKICertRecord{}, "", err
		}
		kDER, err := x509.MarshalECPrivateKey(k)
		if err != nil {
			return PKICertRecord{}, "", err
		}
		pubKey = &k.PublicKey
		privKeyPEM = string(pem.EncodeToMemory(&pem.Block{
			Type:  "EC PRIVATE KEY",
			Bytes: kDER,
		}))
	}

	serial, err := randomSerialNumber()
	if err != nil {
		return PKICertRecord{}, "", err
	}

	dnsSeen := make(map[string]bool)
	dnsNames := make([]string, 0, len(altNames)+1)
	ips := make([]net.IP, 0, len(ipSANs)+1)

	addName := func(raw string) {
		n := strings.TrimSpace(raw)
		if n == "" {
			return
		}
		if ip := net.ParseIP(n); ip != nil {
			ips = append(ips, ip)
			return
		}
		if !dnsSeen[n] {
			dnsSeen[n] = true
			dnsNames = append(dnsNames, n)
		}
	}

	addName(commonName)
	for _, a := range altNames {
		addName(a)
	}
	for _, rawIP := range ipSANs {
		if ip := net.ParseIP(strings.TrimSpace(rawIP)); ip != nil {
			ips = append(ips, ip)
		}
	}

	now := time.Now().UTC()
	notAfter := now.Add(ttl)
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName:   commonName,
			Organization: []string{"Simverse"},
		},
		DNSNames:              dnsNames,
		IPAddresses:           ips,
		NotBefore:             now.Add(-time.Minute),
		NotAfter:              notAfter,
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
		BasicConstraintsValid: true,
		IsCA:                  false,
	}

	der, err := x509.CreateCertificate(rand.Reader, tmpl, caCert, pubKey, caSigner)
	if err != nil {
		return PKICertRecord{}, "", fmt.Errorf("sign leaf certificate: %w", err)
	}
	leafPEM := string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))

	serialStr := formatVaultSerial(serial)
	rec := PKICertRecord{
		SerialNumber:   serialStr,
		Role:           role,
		CommonName:     commonName,
		AltNames:       dnsNames,
		CertificatePEM: leafPEM,
		IssuingCAPEM:   caRec.CertificatePEM,
		PrivateKeyType: keyType,
		Expiration:     notAfter.Unix(),
		CreatedAt:      now.Format(time.RFC3339),
	}
	if err := t.db.Put(ctx, kindPKICert, serialStr, rec); err != nil {
		return PKICertRecord{}, "", err
	}
	return rec, privKeyPEM, nil
}

func (t *Twin) handlePKICAPEM(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		writeVaultError(w, http.StatusMethodNotAllowed, "unsupported method")
		return
	}
	t.mu.Lock()
	ca, err := t.ensurePKICALocked(r.Context())
	t.mu.Unlock()
	if err != nil {
		writeVaultError(w, http.StatusInternalServerError, err.Error())
		return
	}
	w.Header().Set("Content-Type", "application/x-pem-file")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte(ca.CertificatePEM))
}

func (t *Twin) handlePKI(w http.ResponseWriter, r *http.Request, subPath string, tok TokenRecord) {
	subPath = strings.TrimPrefix(subPath, "/")

	switch {
	case strings.HasPrefix(subPath, "issue/"):
		role := strings.Trim(strings.TrimPrefix(subPath, "issue/"), "/")
		if role == "" {
			writeVaultError(w, http.StatusBadRequest, "PKI role name is required")
			return
		}
		if r.Method != http.MethodPost && r.Method != http.MethodPut {
			writeVaultError(w, http.StatusMethodNotAllowed, "unsupported method")
			return
		}
		t.handlePKIIssue(w, r, role, tok)

	case subPath == "revoke":
		if r.Method != http.MethodPost && r.Method != http.MethodPut {
			writeVaultError(w, http.StatusMethodNotAllowed, "unsupported method")
			return
		}
		t.handlePKIRevoke(w, r, tok)

	case subPath == "certs" || subPath == "certs/":
		if r.Method != http.MethodGet && r.Method != "LIST" {
			writeVaultError(w, http.StatusMethodNotAllowed, "unsupported method")
			return
		}
		t.handlePKIListCerts(w, r)

	case strings.HasPrefix(subPath, "cert/"):
		serial := strings.Trim(strings.TrimPrefix(subPath, "cert/"), "/")
		if r.Method != http.MethodGet {
			writeVaultError(w, http.StatusMethodNotAllowed, "unsupported method")
			return
		}
		t.handlePKIGetCert(w, r, serial)

	default:
		writeVaultError(w, http.StatusNotFound, "unsupported PKI path")
	}
}

func (t *Twin) handlePKIIssue(w http.ResponseWriter, r *http.Request, role string, tok TokenRecord) {
	params, err := saasutil.ParseFormOrJSON(r)
	if err != nil {
		writeVaultError(w, http.StatusBadRequest, "failed to parse JSON input")
		return
	}
	commonName := saasutil.StringParam(params, "common_name")
	if commonName == "" {
		writeVaultError(w, http.StatusBadRequest, "common_name is required")
		return
	}
	altNames := parseStringListParam(params["alt_names"])
	ipSANs := parseStringListParam(params["ip_sans"])
	keyType := saasutil.StringParam(params, "key_type")
	ttl := parseVaultDuration(params["ttl"], 30*24*time.Hour)

	t.mu.Lock()
	rec, privKeyPEM, err := t.issuePKICertLocked(r.Context(), role, commonName, altNames, ipSANs, ttl, keyType)
	t.mu.Unlock()
	if err != nil {
		writeVaultError(w, http.StatusInternalServerError, err.Error())
		return
	}

	t.emitSecurityEvent("info", fmt.Sprintf("Vault PKI certificate issued for %s (serial %s)", rec.CommonName, rec.SerialNumber), map[string]any{
		"action":        "pki_issue",
		"role":          role,
		"common_name":   rec.CommonName,
		"alt_names":     rec.AltNames,
		"serial_number": rec.SerialNumber,
		"actor":         tok.DisplayName,
	})

	writeVaultData(w, http.StatusOK, map[string]any{
		"certificate":      rec.CertificatePEM,
		"issuing_ca":       rec.IssuingCAPEM,
		"ca_chain":         []string{rec.IssuingCAPEM},
		"private_key":      privKeyPEM,
		"private_key_type": rec.PrivateKeyType,
		"serial_number":    rec.SerialNumber,
		"expiration":       rec.Expiration,
	})
}

func (t *Twin) handlePKIRevoke(w http.ResponseWriter, r *http.Request, tok TokenRecord) {
	params, err := saasutil.ParseFormOrJSON(r)
	if err != nil {
		writeVaultError(w, http.StatusBadRequest, "failed to parse JSON input")
		return
	}
	serial := normalizeVaultSerial(saasutil.StringParam(params, "serial_number"))
	if serial == "" {
		writeVaultError(w, http.StatusBadRequest, "serial_number is required")
		return
	}

	t.mu.Lock()
	var rec PKICertRecord
	err = t.db.Get(r.Context(), kindPKICert, serial, &rec)
	if errors.Is(err, store.ErrNotFound) {
		t.mu.Unlock()
		writeVaultError(w, http.StatusNotFound, "certificate not found")
		return
	}
	if err != nil {
		t.mu.Unlock()
		writeVaultError(w, http.StatusInternalServerError, err.Error())
		return
	}

	now := time.Now().UTC()
	if !rec.Revoked {
		rec.Revoked = true
		rec.RevocationTime = now.Unix()
		rec.RevocationTimeRFC3339 = now.Format(time.RFC3339)
		if err := t.db.Put(r.Context(), kindPKICert, serial, rec); err != nil {
			t.mu.Unlock()
			writeVaultError(w, http.StatusInternalServerError, err.Error())
			return
		}
	}
	t.mu.Unlock()

	t.emitSecurityEvent("warn", fmt.Sprintf("Vault PKI certificate revoked (serial %s)", rec.SerialNumber), map[string]any{
		"action":        "pki_revoke",
		"serial_number": rec.SerialNumber,
		"common_name":   rec.CommonName,
		"actor":         tok.DisplayName,
	})

	writeVaultData(w, http.StatusOK, map[string]any{
		"revocation_time":         rec.RevocationTime,
		"revocation_time_rfc3339": rec.RevocationTimeRFC3339,
	})
}

func (t *Twin) handlePKIListCerts(w http.ResponseWriter, r *http.Request) {
	t.mu.Lock()
	recs, err := t.db.List(r.Context(), kindPKICert)
	t.mu.Unlock()
	if err != nil {
		writeVaultError(w, http.StatusInternalServerError, err.Error())
		return
	}

	keys := make([]string, 0, len(recs))
	for _, rec := range recs {
		var c PKICertRecord
		if err := json.Unmarshal(rec.Payload, &c); err == nil && c.SerialNumber != "" {
			keys = append(keys, c.SerialNumber)
		}
	}
	sort.Strings(keys)

	writeVaultData(w, http.StatusOK, map[string]any{
		"keys": keys,
	})
}

func (t *Twin) handlePKIGetCert(w http.ResponseWriter, r *http.Request, serial string) {
	if strings.EqualFold(serial, "ca") {
		t.mu.Lock()
		ca, err := t.ensurePKICALocked(r.Context())
		t.mu.Unlock()
		if err != nil {
			writeVaultError(w, http.StatusInternalServerError, err.Error())
			return
		}
		writeVaultData(w, http.StatusOK, map[string]any{
			"certificate":             ca.CertificatePEM,
			"revocation_time":         0,
			"revocation_time_rfc3339": "",
			"serial_number":           ca.SerialNumber,
		})
		return
	}

	norm := normalizeVaultSerial(serial)
	t.mu.Lock()
	var rec PKICertRecord
	err := t.db.Get(r.Context(), kindPKICert, norm, &rec)
	t.mu.Unlock()
	if errors.Is(err, store.ErrNotFound) {
		writeVaultError(w, http.StatusNotFound, "certificate not found")
		return
	}
	if err != nil {
		writeVaultError(w, http.StatusInternalServerError, err.Error())
		return
	}

	writeVaultData(w, http.StatusOK, map[string]any{
		"certificate":             rec.CertificatePEM,
		"revocation_time":         rec.RevocationTime,
		"revocation_time_rfc3339": rec.RevocationTimeRFC3339,
		"serial_number":           rec.SerialNumber,
		"common_name":             rec.CommonName,
		"revoked":                 rec.Revoked,
	})
}

func parseStringListParam(raw any) []string {
	if raw == nil {
		return nil
	}
	switch v := raw.(type) {
	case string:
		parts := strings.Split(v, ",")
		out := make([]string, 0, len(parts))
		for _, p := range parts {
			if s := strings.TrimSpace(p); s != "" {
				out = append(out, s)
			}
		}
		return out
	case []string:
		out := make([]string, 0, len(v))
		for _, p := range v {
			if s := strings.TrimSpace(p); s != "" {
				out = append(out, s)
			}
		}
		return out
	case []any:
		out := make([]string, 0, len(v))
		for _, item := range v {
			if s := strings.TrimSpace(fmt.Sprint(item)); s != "" {
				out = append(out, s)
			}
		}
		return out
	default:
		return nil
	}
}
