// SPDX-FileCopyrightText: 2026 Forsway Scandinavia AB
// SPDX-License-Identifier: Apache-2.0

package mtls

import (
	"crypto/tls"
	"errors"
	"net"
	"testing"
)

// handshake runs one TLS handshake between a server and a client config over a loopback TCP
// connection and returns the client's view of it, or the first error either side met.
func handshake(t *testing.T, server, client *tls.Config) (tls.ConnectionState, error) {
	t.Helper()

	// The leaves newLeaf issues name localhost.
	client = client.Clone()
	client.ServerName = "localhost"

	// Loopback TCP rather than net.Pipe: Close writes close_notify, which an unbuffered
	// pipe would hold until the other side reads it.
	ln, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()

	srvErr := make(chan error, 1)
	go func() {
		conn, acceptErr := ln.Accept()
		if acceptErr != nil {
			srvErr <- acceptErr
			return
		}
		srv := tls.Server(conn, server)
		hsErr := srv.HandshakeContext(t.Context())
		// Close so a client still waiting on a refused handshake is released.
		_ = srv.Close()
		srvErr <- hsErr
	}()

	conn, err := (&net.Dialer{}).DialContext(t.Context(), "tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	cli := tls.Client(conn, client)
	cliErr := cli.HandshakeContext(t.Context())
	state := cli.ConnectionState()
	_ = cli.Close()

	return state, errors.Join(cliErr, <-srvErr)
}

// pair loads a server and a client Material from one LI CA, both with opts.
func pair(t *testing.T, opts ...Option) (server, client *Material) {
	t.Helper()

	ca, caKey, caPEM := newCA(t, "LI Test CA")
	serverCert, serverKey := newLeaf(t, "network-element", ca, caKey)
	clientCert, clientKey := newLeaf(t, "admf", ca, caKey)

	load := func(cert, key []byte) *Material {
		c, k, a := writeTriple(t, t.TempDir(), cert, key, caPEM)
		m, err := Load(c, k, a, opts...)
		if err != nil {
			t.Fatalf("Load: %v", err)
		}

		return m
	}

	return load(serverCert, serverKey), load(clientCert, clientKey)
}

// capped returns a copy of cfg that offers nothing newer than TLS 1.2, standing in for
// an ADMF or mediation function that only speaks TLS 1.2.
func capped(cfg *tls.Config) *tls.Config {
	c := cfg.Clone()
	c.MinVersion = tls.VersionTLS12
	c.MaxVersion = tls.VersionTLS12

	return c
}

func TestDefaultMinVersionIsTLS13(t *testing.T) {
	server, client := pair(t)

	if got := server.MinVersion(); got != tls.VersionTLS13 {
		t.Errorf("default MinVersion = %#04x, want TLS 1.3", got)
	}
	if got := server.ServerTLS().MinVersion; got != tls.VersionTLS13 {
		t.Errorf("ServerTLS().MinVersion = %#04x, want TLS 1.3", got)
	}
	if got := client.ClientTLS().MinVersion; got != tls.VersionTLS13 {
		t.Errorf("ClientTLS().MinVersion = %#04x, want TLS 1.3", got)
	}

	// Two elements on the defaults negotiate TLS 1.3 with a hybrid post-quantum key
	// exchange: the reason the floor is TLS 1.3.
	state, err := handshake(t, server.ServerTLS(), client.ClientTLS())
	if err != nil {
		t.Fatalf("handshake on defaults: %v", err)
	}
	if state.Version != tls.VersionTLS13 {
		t.Errorf("negotiated version %#04x, want TLS 1.3", state.Version)
	}
	if state.CurveID != tls.X25519MLKEM768 {
		t.Errorf("negotiated key exchange %v, want X25519MLKEM768", state.CurveID)
	}

	// A TLS 1.2-only peer is refused in either role, rather than given a classical key
	// exchange.
	if _, err := handshake(t, server.ServerTLS(), capped(client.ClientTLS())); err == nil {
		t.Error("X1 server on the default floor accepted a TLS 1.2-only client")
	}
	if _, err := handshake(t, capped(server.ServerTLS()), client.ClientTLS()); err == nil {
		t.Error("X2/X3 client on the default floor accepted a TLS 1.2-only mediation function")
	}
}

func TestWithMinVersionTLS12AdmitsLegacyPeers(t *testing.T) {
	server, client := pair(t, WithMinVersion(tls.VersionTLS12))

	if got := server.ServerTLS().MinVersion; got != tls.VersionTLS12 {
		t.Fatalf("ServerTLS().MinVersion = %#04x, want TLS 1.2", got)
	}

	for name, tc := range map[string]struct{ server, client *tls.Config }{
		"TLS 1.2-only client":             {server.ServerTLS(), capped(client.ClientTLS())},
		"TLS 1.2-only mediation function": {capped(server.ServerTLS()), client.ClientTLS()},
	} {
		state, err := handshake(t, tc.server, tc.client)
		if err != nil {
			t.Errorf("%s with a TLS 1.2 floor: %v", name, err)
			continue
		}
		if state.Version != tls.VersionTLS12 {
			t.Errorf("%s: negotiated %#04x, want TLS 1.2", name, state.Version)
		}
	}

	// Lowering the floor does not lower what two capable peers negotiate.
	state, err := handshake(t, server.ServerTLS(), client.ClientTLS())
	if err != nil {
		t.Fatalf("handshake with a TLS 1.2 floor: %v", err)
	}
	if state.Version != tls.VersionTLS13 || state.CurveID != tls.X25519MLKEM768 {
		t.Errorf("two TLS 1.3 peers on a TLS 1.2 floor negotiated %#04x/%v, want TLS 1.3/X25519MLKEM768",
			state.Version, state.CurveID)
	}
}

func TestWithMinVersion(t *testing.T) {
	ca, caKey, caPEM := newCA(t, "LI Test CA")
	cert, key := newLeaf(t, "ne", ca, caKey)
	c, k, a := writeTriple(t, t.TempDir(), cert, key, caPEM)

	for _, tc := range []struct {
		in      uint16
		want    uint16
		wantErr bool
	}{
		{0, DefaultMinVersion, false},
		{tls.VersionTLS12, tls.VersionTLS12, false},
		{tls.VersionTLS13, tls.VersionTLS13, false},
		{tls.VersionTLS10, 0, true},
		{tls.VersionTLS11, 0, true},
		{0x0305, 0, true},
	} {
		m, err := Load(c, k, a, WithMinVersion(tc.in))
		if tc.wantErr {
			if err == nil {
				t.Errorf("WithMinVersion(%#04x): Load succeeded, want an error", tc.in)
			}
			continue
		}
		if err != nil {
			t.Errorf("WithMinVersion(%#04x): %v", tc.in, err)
			continue
		}
		if m.MinVersion() != tc.want {
			t.Errorf("WithMinVersion(%#04x): MinVersion = %#04x, want %#04x", tc.in, m.MinVersion(), tc.want)
		}
	}
}

func TestParseVersion(t *testing.T) {
	for _, tc := range []struct {
		in      string
		want    uint16
		wantErr bool
	}{
		{"", 0, false},
		{"  ", 0, false},
		{"1.2", tls.VersionTLS12, false},
		{"1.3", tls.VersionTLS13, false},
		{"TLS1.3", tls.VersionTLS13, false},
		{"TLSv1.2", tls.VersionTLS12, false},
		{"tls 1.3", tls.VersionTLS13, false},
		{" 1.3 ", tls.VersionTLS13, false},
		{"1.1", 0, true},
		{"1.0", 0, true},
		{"1.4", 0, true},
		{"13", 0, true},
		{"TLS", 0, true},
		{"TLS v1.3", tls.VersionTLS13, false},
		{"tlsv 1.2", tls.VersionTLS12, false},
		{"v1.3", 0, true},
	} {
		got, err := ParseVersion(tc.in)
		if (err != nil) != tc.wantErr {
			t.Errorf("ParseVersion(%q): err = %v, wantErr %v", tc.in, err, tc.wantErr)
			continue
		}
		if got != tc.want {
			t.Errorf("ParseVersion(%q) = %#04x, want %#04x", tc.in, got, tc.want)
		}
	}
}
