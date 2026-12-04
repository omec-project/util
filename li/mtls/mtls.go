// SPDX-FileCopyrightText: 2026 Forsway Scandinavia AB
// SPDX-License-Identifier: Apache-2.0

// Package mtls loads the Lawful Interception PKI credentials and builds the
// mutual-TLS configurations for the X1/X2/X3 interfaces.
//
// LI requires mutual TLS with certificate verification on every interface
// (ETSI TS 103 221-1), using credentials from the operator's LI PKI — kept
// separate from the general SBI certificates for isolation. The credentials
// (this network element's LI certificate + key, and the LI CA trust anchor)
// are pre-provisioned out of band before any X1 tasking, corresponding to the
// ETSI TS 104 000 (X0) step; here that means the deployment places them at
// configured file paths (e.g. a dedicated, access-restricted Kubernetes
// Secret). Unlike SD-Core's SBI TLS, verification is never skipped.
//
// There is no reload. Load reads the files once and the configurations it returns
// hold what it read, so rotating the certificate or the trust anchor takes effect only
// when the network function restarts. A certificate that expires in service makes every
// X1, X2 and X3 handshake fail, and the failure is visible only at the peer.
//
// The configurations require TLS 1.3 unless the deployment lowers the floor to TLS 1.2
// with WithMinVersion. See DefaultMinVersion for why.
package mtls

import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"os"
	"strings"
	"time"
)

// DefaultMinVersion is the lowest TLS version the X1, X2 and X3 configurations accept
// unless WithMinVersion says otherwise.
//
// TS 103 221-1 clause 8.2.2 and TS 103 221-2 clause 6.2.2 require "at least version 1.2"
// and add that new implementations should support TLS 1.3, so either floor conforms.
// TLS 1.3 is the default because it is the only version in which Go negotiates its
// hybrid post-quantum key exchanges (X25519MLKEM768 and, depending on the Go version the
// network function is built with, the others in crypto/tls's default preferences). With a
// TLS 1.2 floor, a peer that offers nothing newer gets a classical key exchange, which
// leaves intercept product recorded off the wire open to later decryption by a quantum
// computer. With a TLS 1.3 floor, the same peer fails the handshake instead, so a mediation
// function or ADMF that only speaks TLS 1.2 needs WithMinVersion(tls.VersionTLS12) to
// interwork. The floor does not require the hybrid: a TLS 1.3 peer that does not offer one
// negotiates a classical key exchange.
//
// Lowering the floor does not let an attacker downgrade two peers that both speak TLS 1.3:
// TLS 1.3's downgrade protection (RFC 8446 section 4.1.3) refuses that. It only admits peers
// that cannot do better.
const DefaultMinVersion uint16 = tls.VersionTLS13

// Material holds the loaded LI PKI credentials for one network element, and the lowest
// TLS version the configurations built from them accept.
type Material struct {
	cert       tls.Certificate
	caPool     *x509.CertPool
	minVersion uint16
}

// Option adjusts what Load builds.
type Option func(*Material) error

// WithMinVersion sets the lowest TLS version the X1, X2 and X3 configurations accept:
// tls.VersionTLS12 or tls.VersionTLS13. Anything else makes Load fail, since the
// specifications allow nothing below TLS 1.2 and there is nothing above TLS 1.3. Zero
// means DefaultMinVersion, so a configuration value left unset and parsed with
// ParseVersion can be passed as it is.
func WithMinVersion(v uint16) Option {
	return func(m *Material) error {
		switch v {
		case 0:
			m.minVersion = DefaultMinVersion
		case tls.VersionTLS12, tls.VersionTLS13:
			m.minVersion = v
		default:
			return fmt.Errorf("mtls: minimum TLS version %#04x is not TLS 1.2 or TLS 1.3", v)
		}

		return nil
	}
}

// ParseVersion reads a TLS version as a configuration file spells it: "1.2" or "1.3",
// with or without a "TLS" or "TLSv" prefix ("TLS1.3", "TLSv1.2", "tls 1.3"). An empty
// string returns 0, which WithMinVersion reads as DefaultMinVersion. Anything else is an
// error, so a network function can refuse a typo in its configuration at start rather than
// silently leave the default in force.
func ParseVersion(s string) (uint16, error) {
	if strings.TrimSpace(s) == "" {
		return 0, nil
	}

	v := strings.ToLower(strings.TrimSpace(s))
	if rest, ok := strings.CutPrefix(v, "tls"); ok {
		v = strings.TrimSpace(rest)
		v = strings.TrimSpace(strings.TrimPrefix(v, "v"))
	}

	switch v {
	case "1.2":
		return tls.VersionTLS12, nil
	case "1.3":
		return tls.VersionTLS13, nil
	}

	return 0, fmt.Errorf("mtls: TLS version %q is not 1.2 or 1.3", s)
}

// MinVersion returns the lowest TLS version the configurations built from m accept.
func (m *Material) MinVersion() uint16 { return m.minVersion }

// Load reads this network element's LI certificate and key, and the LI CA
// trust anchor, from the given file paths (X0-pre-provisioned). All three are
// required, and the configurations built from them never skip verification. Running X1
// with no TLS material at all is possible, but then the X1 server refuses every message
// (see x1.NewListener); there is no mode that authenticates without verifying.
//
// A certificate outside its validity period — expired, or not valid yet — is refused
// here, where the operator is looking, rather than discovered handshake by handshake
// at every peer.
//
// Two properties of this element's own certificate are checked: its validity period, here,
// and that the private key matches the certificate's public key, which tls.LoadX509KeyPair
// refuses otherwise. Load does not verify that the certificate chains to the trust anchor it
// loads, nor that its
// extended key usage admits the roles it is put to (serverAuth where it serves X1,
// clientAuth where it connects as a client); the anchor is used only to verify peers. A
// certificate wrong in either way loads, and fails at the peer's handshake.
//
// Nor does it warn ahead of expiry. TS 103 221-1 clause 5.3 says warnings "should include
// that keys/certificates are about to expire"; Load reads the certificate once at start,
// and nothing here reports over X1, so an approaching expiry is the deployment's to
// monitor.
//
// The key file's permissions are not checked. A Kubernetes Secret volume mounts its
// files 0644 unless the deployment sets defaultMode, so a check would refuse an
// ordinary deployment; access to the key is the volume's to restrict.
//
// The configurations require DefaultMinVersion, TLS 1.3, unless an option says otherwise.
func Load(certPath, keyPath, caCertPath string, opts ...Option) (*Material, error) {
	m := &Material{minVersion: DefaultMinVersion}
	for _, opt := range opts {
		if err := opt(m); err != nil {
			return nil, err
		}
	}

	cert, err := tls.LoadX509KeyPair(certPath, keyPath)
	if err != nil {
		return nil, fmt.Errorf("mtls: load LI certificate/key: %w", err)
	}
	// LoadX509KeyPair fills Leaf unless GODEBUG x509keypairleaf=0 turns that off.
	leaf := cert.Leaf
	if leaf == nil {
		if leaf, err = x509.ParseCertificate(cert.Certificate[0]); err != nil {
			return nil, fmt.Errorf("mtls: parse LI certificate: %w", err)
		}
	}
	if invalid := withinValidity(leaf, time.Now()); invalid != nil {
		return nil, fmt.Errorf("mtls: LI certificate %q %w", leaf.Subject.CommonName, invalid)
	}
	caPEM, err := os.ReadFile(caCertPath)
	if err != nil {
		return nil, fmt.Errorf("mtls: read LI CA certificate: %w", err)
	}
	pool, err := caPool(caPEM, time.Now())
	if err != nil {
		return nil, fmt.Errorf("mtls: LI CA file %q: %w", caCertPath, err)
	}
	m.cert, m.caPool = cert, pool

	return m, nil
}

// withinValidity reports, as an error completing "certificate X …", why c is not valid
// at now, or nil when it is.
func withinValidity(c *x509.Certificate, now time.Time) error {
	switch {
	case now.After(c.NotAfter):
		return fmt.Errorf("expired at %s", c.NotAfter.UTC().Format(time.RFC3339))
	case now.Before(c.NotBefore):
		return fmt.Errorf("is not valid until %s", c.NotBefore.UTC().Format(time.RFC3339))
	}

	return nil
}

// pemBlockOpenings counts the lines that open a PEM block, recognised as pem.Decode
// recognises them: "-----BEGIN " at the start of the data or of a line.
func pemBlockOpenings(data []byte) int {
	n := bytes.Count(data, []byte("\n-----BEGIN "))
	if bytes.HasPrefix(data, []byte("-----BEGIN ")) {
		n++
	}

	return n
}

// caPool builds the trust anchors from a PEM bundle, admitting only CA certificates that
// are within their validity period.
//
// x509.CertPool.AppendCertsFromPEM admits any certificate, and a certificate in the
// pool is trusted as it stands: verification accepts a peer presenting it as a
// complete chain of one. A bundle carrying a leaf — a misassembled ca.crt, say —
// would make that leaf's holder trusted on every LI interface without any CA having
// issued it for that, so only certificates marked CA by basicConstraints are anchors.
// An anchor outside its validity period verifies no chain, so it is left out too, and
// a bundle that is left with none is refused with the count of what was skipped and
// why. A CERTIFICATE block that does not parse is an error: the bundle is damaged, and
// the anchor it should have carried may be the one the peers use. So is a block that does
// not decode at all, which pem.Decode passes over without saying so: it skips a block
// whose body is not valid base64 and goes on to the next, and stops at one that ends the
// bundle, so either way the bundle would load with that block missing.
func caPool(bundle []byte, now time.Time) (*x509.CertPool, error) {
	pool := x509.NewCertPool()

	var anchors, notCA, outOfDate, otherBlocks int

	for rest := bundle; ; {
		var block *pem.Block
		if block, rest = pem.Decode(rest); block == nil {
			break
		}
		if block.Type != "CERTIFICATE" {
			otherBlocks++
			continue
		}
		c, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, fmt.Errorf("certificate %d does not parse: %w", anchors+notCA+outOfDate+1, err)
		}
		// IsCA is only set when basicConstraints is present, so this is the
		// basicConstraints CA:TRUE test.
		if !c.IsCA {
			notCA++
			continue
		}
		if withinValidity(c, now) != nil {
			outOfDate++
			continue
		}
		pool.AddCert(c)
		anchors++
	}

	if undecoded := pemBlockOpenings(bundle) - (anchors + notCA + outOfDate + otherBlocks); undecoded > 0 {
		return nil, fmt.Errorf("%d PEM block(s) do not decode", undecoded)
	}
	if anchors == 0 {
		return nil, fmt.Errorf("contains no usable CA certificate: %d without basicConstraints "+
			"CA:TRUE, %d outside their validity period, %d PEM block(s) that are not "+
			"certificates", notCA, outOfDate, otherBlocks)
	}
	return pool, nil
}

// ServerTLS returns the TLS config for the X1 listener: it presents this NE's
// LI certificate and requires and verifies a client (ADMF) certificate issued
// by the LI CA. A peer without a valid LI certificate is rejected at handshake.
//
// The floor is the Material's minimum version, TLS 1.3 unless Load was told otherwise;
// the cipher suites and key exchanges are Go's defaults, which exclude the suites Go
// considers insecure and put the hybrid post-quantum key exchanges first, so none are
// configured here.
func (m *Material) ServerTLS() *tls.Config {
	return &tls.Config{
		Certificates: []tls.Certificate{m.cert},
		ClientCAs:    m.caPool,
		ClientAuth:   tls.RequireAndVerifyClientCert,
		MinVersion:   m.minVersion,
	}
}

// ClientTLS returns the TLS config for delivering X2 (xIRI) and X3 (xCC) to an
// MDF: it presents this NE's LI certificate and verifies the MDF's server
// certificate against the LI CA (verification is never skipped).
func (m *Material) ClientTLS() *tls.Config {
	return &tls.Config{
		Certificates: []tls.Certificate{m.cert},
		RootCAs:      m.caPool,
		MinVersion:   m.minVersion,
	}
}
