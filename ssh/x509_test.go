// Copyright 2026 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package ssh

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/fips140"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"slices"
	"strings"
	"testing"
	"time"
)

// x509TestPKI is a CA with one leaf certificate per key type, generated once
// per test binary.
type x509TestPKI struct {
	roots    *x509.CertPool
	otherCA  *x509.CertPool
	caCert   *x509.Certificate
	caKey    *ecdsa.PrivateKey
	leafKeys map[string]crypto.Signer     // by KeyAlgoX509* name
	leafs    map[string]*x509.Certificate // by KeyAlgoX509* name
	keys     map[string]*X509Key          // by KeyAlgoX509* name
	signers  map[string]Signer            // by KeyAlgoX509* name
}

var testX509 *x509TestPKI

func getTestX509(t *testing.T) *x509TestPKI {
	t.Helper()
	if testX509 != nil {
		return testX509
	}
	pki := &x509TestPKI{
		leafKeys: map[string]crypto.Signer{},
		leafs:    map[string]*x509.Certificate{},
		keys:     map[string]*X509Key{},
		signers:  map[string]Signer{},
	}
	var err error
	pki.caKey, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pki.caCert = x509SelfSign(t, "Test SSH CA", pki.caKey)
	pki.roots = x509.NewCertPool()
	pki.roots.AddCert(pki.caCert)

	otherKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	pki.otherCA = x509.NewCertPool()
	pki.otherCA.AddCert(x509SelfSign(t, "Unrelated CA", otherKey))

	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	p256Key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	p384Key, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	p521Key, err := ecdsa.GenerateKey(elliptic.P521(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	for algo, key := range map[string]crypto.Signer{
		KeyAlgoX509RSA:           rsaKey,
		KeyAlgoX509RSA2048SHA256: rsaKey,
		KeyAlgoX509ECDSA256:      p256Key,
		KeyAlgoX509ECDSA384:      p384Key,
		KeyAlgoX509ECDSA521:      p521Key,
	} {
		leaf := x509Issue(t, pki.caCert, pki.caKey, "testuser", key.Public())
		xk, err := NewX509Key(algo, []*x509.Certificate{leaf}, nil)
		if err != nil {
			t.Fatalf("NewX509Key(%s): %v", algo, err)
		}
		pki.leafKeys[algo] = key
		pki.leafs[algo] = leaf
		pki.keys[algo] = xk
		plain, err := NewSignerFromSigner(key)
		if err != nil {
			t.Fatal(err)
		}
		signer, err := NewX509KeySigner(xk, plain)
		if err != nil {
			if algo == KeyAlgoX509RSA && fips140.Enabled() {
				// SHA-1 signatures are not allowed.
				continue
			}
			t.Fatalf("NewX509KeySigner(%s): %v", algo, err)
		}
		pki.signers[algo] = signer
	}
	testX509 = pki
	return pki
}

func x509SelfSign(t *testing.T, cn string, key *ecdsa.PrivateKey) *x509.Certificate {
	t.Helper()
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: cn},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return cert
}

// x509Issue issues a leaf certificate usable both as a host certificate for
// 127.0.0.1 / localhost and as a user certificate for cn.
func x509Issue(t *testing.T, ca *x509.Certificate, caKey crypto.Signer, cn string, pub crypto.PublicKey) *x509.Certificate {
	t.Helper()
	return x509IssueTmpl(t, ca, caKey, &x509.Certificate{
		Subject:            pkix.Name{CommonName: cn},
		KeyUsage:           x509.KeyUsageDigitalSignature,
		UnknownExtKeyUsage: []asn1.ObjectIdentifier{OIDExtKeyUsageSecureShellServer, OIDExtKeyUsageSecureShellClient},
	}, pub)
}

// x509IssueTmpl issues a leaf certificate for 127.0.0.1 / localhost from tmpl,
// filling in serial number and validity.
func x509IssueTmpl(t *testing.T, ca *x509.Certificate, caKey crypto.Signer, tmpl *x509.Certificate, pub crypto.PublicKey) *x509.Certificate {
	t.Helper()
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 64))
	if err != nil {
		t.Fatal(err)
	}
	tmpl.SerialNumber = serial
	tmpl.NotBefore = time.Now().Add(-time.Hour)
	tmpl.NotAfter = time.Now().Add(24 * time.Hour)
	tmpl.DNSNames = []string{"localhost"}
	tmpl.IPAddresses = []net.IP{net.IPv4(127, 0, 0, 1), net.IPv6loopback}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca, pub, caKey)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return cert
}

func TestX509KeyRoundTrip(t *testing.T) {
	pki := getTestX509(t)
	for algo, key := range pki.keys {
		t.Run(algo, func(t *testing.T) {
			line := MarshalAuthorizedKey(key)
			if !strings.HasPrefix(string(line), algo+" ") {
				t.Fatalf("authorized key line %q does not start with %q", line, algo)
			}
			parsed, _, _, _, err := ParseAuthorizedKey(line)
			if err != nil {
				t.Fatalf("ParseAuthorizedKey: %v", err)
			}
			if parsed.Type() != algo {
				t.Errorf("Type() = %q, want %q", parsed.Type(), algo)
			}
			if !bytes.Equal(parsed.Marshal(), key.Marshal()) {
				t.Error("Marshal round trip mismatch")
			}
			xk := parsed.(*X509Key)
			if len(xk.Chain) != 1 || !bytes.Equal(xk.Chain[0].Raw, pki.leafs[algo].Raw) {
				t.Error("certificate chain mismatch after parsing")
			}
			if _, err := ParsePublicKey(key.Marshal()[:len(key.Marshal())-1]); err == nil {
				t.Error("truncated key parsed without error")
			}
		})
	}
	t.Run("chain and OCSP responses", func(t *testing.T) {
		base := pki.keys[KeyAlgoX509ECDSA256]
		key, err := NewX509Key(KeyAlgoX509ECDSA256, []*x509.Certificate{base.Leaf(), pki.caCert}, [][]byte{[]byte("ocsp1"), []byte("ocsp2")})
		if err != nil {
			t.Fatal(err)
		}
		parsed, err := ParsePublicKey(key.Marshal())
		if err != nil {
			t.Fatal(err)
		}
		xk := parsed.(*X509Key)
		if len(xk.Chain) != len(key.Chain) {
			t.Fatalf("chain length = %d, want %d", len(xk.Chain), len(key.Chain))
		}
		for i := range key.Chain {
			if !bytes.Equal(xk.Chain[i].Raw, key.Chain[i].Raw) {
				t.Errorf("certificate %d changed after parsing", i)
			}
		}
		if !slices.EqualFunc(xk.OCSPResponses, key.OCSPResponses, bytes.Equal) {
			t.Errorf("OCSP responses = %q, want %q", xk.OCSPResponses, key.OCSPResponses)
		}

		// RFC 6187, Section 2.1: no more OCSP responses than certificates.
		if _, err := NewX509Key(KeyAlgoX509ECDSA256, []*x509.Certificate{base.Leaf()}, [][]byte{[]byte("a"), []byte("b")}); err == nil {
			t.Error("NewX509Key accepted more OCSP responses than certificates")
		}
		tooMany := *key
		tooMany.OCSPResponses = append(tooMany.OCSPResponses, []byte("ocsp3"))
		if _, err := ParsePublicKey(tooMany.Marshal()); err == nil {
			t.Error("ParsePublicKey accepted more OCSP responses than certificates")
		}
	})
}

func TestX509Algorithms(t *testing.T) {
	supported, insecure := SupportedAlgorithms(), InsecureAlgorithms()
	for _, list := range [][2][]string{{supported.HostKeys, insecure.HostKeys}, {supported.PublicKeyAuths, insecure.PublicKeyAuths}} {
		if !slices.Contains(list[1], KeyAlgoX509RSA) || slices.Contains(list[0], KeyAlgoX509RSA) {
			t.Error("x509v3-ssh-rsa must be listed as insecure, not supported")
		}
		for _, algo := range []string{KeyAlgoX509RSA2048SHA256, KeyAlgoX509ECDSA256, KeyAlgoX509ECDSA384, KeyAlgoX509ECDSA521} {
			if !slices.Contains(list[0], algo) {
				t.Errorf("%s is not listed as supported", algo)
			}
		}
	}
	if slices.Contains(supported.PublicKeyAuths, KeyAlgoRSA2048SHA256) || slices.Contains(insecure.PublicKeyAuths, KeyAlgoRSA2048SHA256) {
		t.Error("rsa2048-sha256 is a signature format and must not be a public key auth algorithm")
	}
}

func TestX509FIPS(t *testing.T) {
	if !fips140.Enabled() {
		t.Skip("run with GODEBUG=fips140=on for the FIPS checks")
	}

	pki := getTestX509(t)
	plain, err := NewSignerFromSigner(pki.leafKeys[KeyAlgoX509RSA])
	if err != nil {
		t.Fatal(err)
	}
	const want = `ssh: hash algorithm for format "ssh-rsa" not allowed in FIPS 140 mode`
	if _, err := NewX509KeySigner(pki.keys[KeyAlgoX509RSA], plain); err == nil || err.Error() != want {
		t.Errorf("NewX509KeySigner error = %v, want %q", err, want)
	}
	if _, ok := pki.signers[KeyAlgoX509RSA]; ok {
		t.Error("x509v3-ssh-rsa signer exists in FIPS mode")
	}
	// Require a policy rejection.
	sig := &Signature{Format: KeyAlgoRSA}
	if err := pki.keys[KeyAlgoX509RSA].Verify([]byte("H"), sig); err == nil || err.Error() != want {
		t.Errorf("Verify error = %v, want %q", err, want)
	}
	if _, ok := pki.signers[KeyAlgoX509RSA2048SHA256]; !ok {
		t.Error("x509v3-rsa2048-sha256 signer missing in FIPS mode")
	}
}

// An intermediate's usage restrictions apply to the leaf as well.
func TestX509IntermediateRestrictions(t *testing.T) {
	pki := getTestX509(t)
	leafKey := pki.leafKeys[KeyAlgoX509ECDSA256]
	checker := &X509Checker{Roots: pki.roots}

	newIntermediate := func(t *testing.T, tmpl x509.Certificate) (*x509.Certificate, *ecdsa.PrivateKey) {
		t.Helper()
		key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		tmpl.SerialNumber = big.NewInt(77)
		tmpl.Subject = pkix.Name{CommonName: "intermediate"}
		tmpl.NotBefore = time.Now().Add(-time.Hour)
		tmpl.NotAfter = time.Now().Add(24 * time.Hour)
		tmpl.IsCA = true
		tmpl.BasicConstraintsValid = true
		if tmpl.KeyUsage == 0 {
			// Default to a proper CA key usage; an ExtraExtensions entry for
			// KeyUsage, if any, overrides it.
			tmpl.KeyUsage = x509.KeyUsageCertSign
		}
		der, err := x509.CreateCertificate(rand.Reader, &tmpl, pki.caCert, &key.PublicKey, pki.caKey)
		if err != nil {
			t.Fatal(err)
		}
		cert, err := x509.ParseCertificate(der)
		if err != nil {
			t.Fatal(err)
		}
		return cert, key
	}

	for _, tc := range []struct {
		name         string
		intermediate x509.Certificate
		host, client bool
	}{
		{
			name:   "unrestricted intermediate",
			host:   true,
			client: true,
		},
		{
			name:         "intermediate restricted to SSH server",
			intermediate: x509.Certificate{UnknownExtKeyUsage: []asn1.ObjectIdentifier{OIDExtKeyUsageSecureShellServer}},
			host:         true,
			client:       false,
		},
		{
			name:         "intermediate restricted to SSH client",
			intermediate: x509.Certificate{UnknownExtKeyUsage: []asn1.ObjectIdentifier{OIDExtKeyUsageSecureShellClient}},
			host:         false,
			client:       true,
		},
		{
			name:         "intermediate restricted to TLS serverAuth",
			intermediate: x509.Certificate{ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}},
			host:         false,
			client:       false,
		},
		{
			name:         "intermediate with anyExtendedKeyUsage",
			intermediate: x509.Certificate{ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageAny}},
			host:         true,
			client:       true,
		},
		{
			name: "intermediate with empty ExtendedKeyUsage",
			intermediate: x509.Certificate{ExtraExtensions: []pkix.Extension{{
				Id: asn1.ObjectIdentifier{2, 5, 29, 37}, Value: []byte{0x30, 0x00},
			}}},
			host:   false,
			client: false,
		},
		{
			name:         "intermediate restricted to code signing",
			intermediate: x509.Certificate{ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning}},
			host:         false,
			client:       false,
		},
		{
			name:         "intermediate KeyUsage without keyCertSign",
			intermediate: x509.Certificate{KeyUsage: x509.KeyUsageDigitalSignature},
			host:         false,
			client:       false,
		},
		{
			name: "intermediate KeyUsage present with no bits set",
			intermediate: x509.Certificate{ExtraExtensions: []pkix.Extension{{
				Id: asn1.ObjectIdentifier{2, 5, 29, 15}, Critical: true, Value: []byte{0x03, 0x01, 0x00},
			}}},
			host:   false,
			client: false,
		},
		{
			name:         "intermediate KeyUsage with keyCertSign and more",
			intermediate: x509.Certificate{KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign | x509.KeyUsageDigitalSignature},
			host:         true,
			client:       true,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			inter, interKey := newIntermediate(t, tc.intermediate)
			// The leaf itself allows both roles; only the intermediate restricts.
			leaf := x509IssueTmpl(t, inter, interKey, &x509.Certificate{
				Subject:            pkix.Name{CommonName: "testuser"},
				UnknownExtKeyUsage: []asn1.ObjectIdentifier{OIDExtKeyUsageSecureShellServer, OIDExtKeyUsageSecureShellClient},
			}, leafKey.Public())
			key, err := NewX509Key(KeyAlgoX509ECDSA256, []*x509.Certificate{leaf, inter}, nil)
			if err != nil {
				t.Fatal(err)
			}
			err = checker.CheckHostKey("127.0.0.1:22", nil, key)
			if (err == nil) != tc.host {
				t.Errorf("CheckHostKey: accepted=%v, want %v (err: %v)", err == nil, tc.host, err)
			}
			_, err = checker.Authenticate(&sshConn{user: "testuser"}, key)
			if (err == nil) != tc.client {
				t.Errorf("Authenticate: accepted=%v, want %v (err: %v)", err == nil, tc.client, err)
			}
		})
	}
}

func TestX509KeyLeafMismatch(t *testing.T) {
	pki := getTestX509(t)
	rsaLeaf := pki.leafs[KeyAlgoX509RSA]
	ecLeaf := pki.leafs[KeyAlgoX509ECDSA256]
	for _, tc := range []struct {
		algo string
		leaf *x509.Certificate
	}{
		{KeyAlgoX509ECDSA256, rsaLeaf},
		{KeyAlgoX509ECDSA384, ecLeaf},
		{KeyAlgoX509RSA, ecLeaf},
		{"x509v3-ssh-dss", rsaLeaf},
	} {
		if _, err := NewX509Key(tc.algo, []*x509.Certificate{tc.leaf}, nil); err == nil {
			t.Errorf("NewX509Key(%s, %s leaf) succeeded, want error", tc.algo, tc.leaf.PublicKeyAlgorithm)
		}
	}
	small, err := rsa.GenerateKey(rand.Reader, 1024)
	if err != nil {
		t.Fatal(err)
	}
	leaf := x509Issue(t, pki.caCert, pki.caKey, "small", small.Public())
	if _, err := NewX509Key(KeyAlgoX509RSA2048SHA256, []*x509.Certificate{leaf}, nil); err == nil {
		t.Error("1024-bit key accepted for x509v3-rsa2048-sha256")
	}
	if _, err := NewX509Key(KeyAlgoX509RSA, []*x509.Certificate{leaf}, nil); err != nil {
		t.Errorf("1024-bit key rejected for x509v3-ssh-rsa: %v", err)
	}
}

func TestX509SignatureCompatibility(t *testing.T) {
	// X.509 RSA algorithms must not inherit the legacy RSA exceptions in
	// isAlgoCompatible, even when both names identify RSA signatures.
	for _, tc := range []struct {
		algo       string
		sigFormat  string
		compatible bool
	}{
		{KeyAlgoX509RSA, KeyAlgoRSA, true},
		{KeyAlgoX509RSA, KeyAlgoRSASHA256, false},
		{KeyAlgoX509RSA, KeyAlgoRSASHA512, false},
		{KeyAlgoX509RSA2048SHA256, KeyAlgoRSA2048SHA256, true},
		{KeyAlgoX509RSA2048SHA256, KeyAlgoRSASHA256, false},
		{KeyAlgoX509RSA2048SHA256, KeyAlgoRSA, false},
	} {
		t.Run(tc.algo+"/"+tc.sigFormat, func(t *testing.T) {
			if got := isAlgoCompatible(tc.algo, tc.sigFormat); got != tc.compatible {
				t.Errorf("isAlgoCompatible(%q, %q) = %t, want %t", tc.algo, tc.sigFormat, got, tc.compatible)
			}
		})
	}
}

func TestX509SignVerify(t *testing.T) {
	pki := getTestX509(t)
	data := []byte("exchange hash")
	for algo, signer := range pki.signers {
		t.Run(algo, func(t *testing.T) {
			want := x509KeyAlgoNames[algo]
			ms := signer.(MultiAlgorithmSigner)
			if algs := ms.Algorithms(); len(algs) != 1 || algs[0] != want {
				t.Errorf("Algorithms() = %v, want [%s]", algs, want)
			}
			sig, err := signer.Sign(rand.Reader, data)
			if err != nil {
				t.Fatal(err)
			}
			if sig.Format != want {
				t.Errorf("signature format %q, want %q", sig.Format, want)
			}
			if err := signer.PublicKey().Verify(data, sig); err != nil {
				t.Errorf("Verify: %v", err)
			}
			if err := signer.PublicKey().Verify([]byte("other"), sig); err == nil {
				t.Error("Verify accepted a signature over other data")
			}
			// The key algorithm name is not a signature format.
			bad := *sig
			bad.Format = algo
			if err := signer.PublicKey().Verify(data, &bad); err == nil {
				t.Error("Verify accepted the x509v3 name as signature format")
			}
			if _, err := ms.SignWithAlgorithm(rand.Reader, data, KeyAlgoRSASHA512); err == nil {
				t.Error("SignWithAlgorithm accepted an unrelated algorithm")
			}
		})
	}
}

// RFC 6187 permits RSA signatures with leading zero bytes omitted.
func TestX509ShortRSASignature(t *testing.T) {
	pki := getTestX509(t)
	leaf := x509Issue(t, pki.caCert, pki.caKey, "testuser", testPrivateKeys["rsa"].(*rsa.PrivateKey).Public())
	// These messages produce a leading zero byte with the fixed RSA test key.
	for _, tc := range []struct{ algo, message string }{
		{KeyAlgoX509RSA, "message 208"},
		{KeyAlgoX509RSA2048SHA256, "message 124"},
	} {
		t.Run(tc.algo, func(t *testing.T) {
			if tc.algo == KeyAlgoX509RSA && fips140.Enabled() {
				t.Skip("SHA-1 signatures are not allowed in FIPS mode")
			}
			key, err := NewX509Key(tc.algo, []*x509.Certificate{leaf}, nil)
			if err != nil {
				t.Fatal(err)
			}
			signer, err := NewX509KeySigner(key, testSigners["rsa"])
			if err != nil {
				t.Fatal(err)
			}
			data := []byte(tc.message)
			sig, err := signer.Sign(rand.Reader, data)
			if err != nil {
				t.Fatal(err)
			}
			if len(sig.Blob) != 256 || sig.Blob[0] != 0 {
				t.Fatal("fixture must produce a 256-byte signature with a leading zero")
			}
			short := &Signature{Format: sig.Format, Blob: sig.Blob[1:]}
			if err := key.Verify(data, short); err != nil {
				t.Fatalf("short signature (%d bytes) rejected: %v", len(short.Blob), err)
			}
			if err := key.Verify([]byte("other"), short); err == nil {
				t.Fatal("short signature accepted for other data")
			}
			long := &Signature{Format: sig.Format, Blob: append([]byte{0}, sig.Blob...)}
			if err := key.Verify(data, long); err == nil {
				t.Fatal("signature longer than the modulus accepted")
			}
		})
	}
}

func TestX509SignatureRejectedByPlainRSA(t *testing.T) {
	pki := getTestX509(t)
	sig, err := pki.signers[KeyAlgoX509RSA2048SHA256].Sign(rand.Reader, []byte("data"))
	if err != nil {
		t.Fatal(err)
	}
	plain, err := NewPublicKey(pki.leafKeys[KeyAlgoX509RSA].Public())
	if err != nil {
		t.Fatal(err)
	}
	if err := plain.Verify([]byte("data"), sig); err == nil {
		t.Error("plain ssh-rsa key accepted an rsa2048-sha256 signature")
	}
}

func TestX509Checker(t *testing.T) {
	pki := getTestX509(t)
	key := pki.keys[KeyAlgoX509ECDSA256]
	good := &X509Checker{Roots: pki.roots}
	if err := good.CheckHostKey("127.0.0.1:22", nil, key); err != nil {
		t.Errorf("CheckHostKey: %v", err)
	}
	if err := good.CheckHostKey("localhost", nil, key); err != nil {
		t.Errorf("CheckHostKey without port: %v", err)
	}
	if err := good.CheckHostKey("example.com:22", nil, key); err == nil {
		t.Error("CheckHostKey accepted a host not in the certificate")
	}
	for _, addr := range []string{"", ":22", "[]:22"} {
		if err := good.CheckHostKey(addr, nil, key); err == nil {
			t.Errorf("CheckHostKey(%q) accepted a key without a host name to check", addr)
		}
	}
	bad := &X509Checker{Roots: pki.otherCA}
	if err := bad.CheckHostKey("127.0.0.1:22", nil, key); err == nil {
		t.Error("CheckHostKey accepted a certificate from an untrusted CA")
	}
	expired := &X509Checker{Roots: pki.roots, Clock: func() time.Time { return time.Now().Add(48 * time.Hour) }}
	if err := expired.CheckHostKey("127.0.0.1:22", nil, key); err == nil {
		t.Error("CheckHostKey accepted an expired certificate")
	}
	if err := good.CheckHostKey("127.0.0.1:22", nil, testPublicKeys["rsa"]); err == nil {
		t.Error("CheckHostKey accepted a non-x509 key without fallback")
	}

	if _, err := good.Authenticate(&sshConn{user: "testuser"}, key); err != nil {
		t.Errorf("Authenticate: %v", err)
	}
	if _, err := good.Authenticate(&sshConn{user: "root"}, key); err == nil {
		t.Error("Authenticate accepted a user not matching the common name")
	}
	mapped := &X509Checker{Roots: pki.roots, UserMapping: func(conn ConnMetadata, leaf *x509.Certificate, _ [][]*x509.Certificate) (*Permissions, error) {
		if conn.User() == "root" && leaf.Subject.CommonName == "testuser" {
			return &Permissions{Extensions: map[string]string{"mapped": "yes"}}, nil
		}
		return nil, errors.New("no")
	}}
	perms, err := mapped.Authenticate(&sshConn{user: "root"}, key)
	if err != nil || perms.Extensions["mapped"] != "yes" {
		t.Errorf("UserMapping not honoured: %v %v", perms, err)
	}
	if _, err := bad.Authenticate(&sshConn{user: "testuser"}, key); err == nil {
		t.Error("Authenticate accepted a certificate from an untrusted CA")
	}
}

// TestX509Handshake runs a full connection with an x509v3 host key and x509v3
// public key authentication for every supported algorithm.
func TestX509Handshake(t *testing.T) {
	pki := getTestX509(t)
	for algo, signer := range pki.signers {
		t.Run(algo, func(t *testing.T) {
			for _, tc := range []struct {
				name string
				auth AuthMethod
			}{
				{"query then signed", PublicKeys(signer)},
				{"signed", x509SignedAuth{signer}},
			} {
				t.Run(tc.name, func(t *testing.T) {
					checker := &X509Checker{Roots: pki.roots}
					serverConfig := &ServerConfig{
						PublicKeyCallback:       checker.Authenticate,
						PublicKeyAuthAlgorithms: []string{algo},
					}
					serverConfig.AddHostKey(signer)
					clientConfig := &ClientConfig{
						User:              "testuser",
						Auth:              []AuthMethod{tc.auth},
						HostKeyCallback:   checker.CheckHostKey,
						HostKeyAlgorithms: []string{algo},
					}
					conn := x509Dial(t, serverConfig, clientConfig)
					defer conn.Close()
					if got := conn.(AlgorithmsConnMetadata).Algorithms().HostKey; got != algo {
						t.Errorf("negotiated host key algorithm %q, want %q", got, algo)
					}
				})
			}
		})
	}
}

func TestX509HandshakeRejects(t *testing.T) {
	pki := getTestX509(t)
	signer := pki.signers[KeyAlgoX509RSA2048SHA256]

	t.Run("untrusted host CA", func(t *testing.T) {
		serverConfig := &ServerConfig{NoClientAuth: true}
		serverConfig.AddHostKey(signer)
		clientConfig := &ClientConfig{
			User:              "testuser",
			HostKeyCallback:   (&X509Checker{Roots: pki.otherCA}).CheckHostKey,
			HostKeyAlgorithms: []string{KeyAlgoX509RSA2048SHA256},
		}
		if err := x509DialErr(t, serverConfig, clientConfig); err == nil || !strings.Contains(err.Error(), "x509v3 certificate verification failed") {
			t.Errorf("got %v, want certificate verification failure", err)
		}
	})

	t.Run("wrong user", func(t *testing.T) {
		checker := &X509Checker{Roots: pki.roots}
		var reached bool
		var mappingErr error
		serverConfig := &ServerConfig{
			PublicKeyCallback: func(conn ConnMetadata, key PublicKey) (*Permissions, error) {
				reached = true
				perms, err := checker.Authenticate(conn, key)
				mappingErr = err
				return perms, err
			},
			PublicKeyAuthAlgorithms: append(SupportedAlgorithms().PublicKeyAuths, KeyAlgoX509RSA2048SHA256),
		}
		serverConfig.AddHostKey(testSigners["ecdsa"])
		clientConfig := &ClientConfig{
			User:            "root",
			Auth:            []AuthMethod{PublicKeys(signer)},
			HostKeyCallback: InsecureIgnoreHostKey(),
		}
		if err := x509DialErr(t, serverConfig, clientConfig); err == nil || !strings.Contains(err.Error(), "unable to authenticate") {
			t.Errorf("got %v, want authentication failure", err)
		}
		if !reached {
			t.Fatal("PublicKeyCallback was never reached; the algorithm was rejected before the user mapping ran")
		}
		if mappingErr == nil || !strings.Contains(mappingErr.Error(), `not valid for user "root"`) {
			t.Errorf("user mapping error = %v, want common name mismatch", mappingErr)
		}
	})

	// A plain algorithm name must not bypass X.509 opt-in or type matching.
	t.Run("mismatched algorithm and blob type", func(t *testing.T) {
		x509Signer := pki.signers[KeyAlgoX509ECDSA256]
		plainSigner := testSigners["ecdsa"]
		for _, tc := range []struct {
			name   string
			signer Signer
			optIn  bool
		}{
			{"plain algorithm, x509 blob, no opt-in", &mismatchedSigner{plainSigner, &mismatchedKey{x509Signer.PublicKey(), KeyAlgoECDSA256}}, false},
			{"plain algorithm, x509 blob, opt-in", &mismatchedSigner{plainSigner, &mismatchedKey{x509Signer.PublicKey(), KeyAlgoECDSA256}}, true},
			{"x509 algorithm, plain blob, opt-in", &mismatchedSigner{plainSigner, &mismatchedKey{plainSigner.PublicKey(), KeyAlgoX509ECDSA256}}, true},
		} {
			t.Run(tc.name, func(t *testing.T) {
				var algorithms []string
				if tc.optIn {
					algorithms = []string{KeyAlgoECDSA256, KeyAlgoX509ECDSA256}
				}
				testX509AuthRejected(t, tc.signer, algorithms, "not accepted for algorithm")
			})
		}
	})

	// Without opt-in, no X.509 algorithm may reach PublicKeyCallback.
	t.Run("server without x509 opt-in", func(t *testing.T) {
		for algo, signer := range pki.signers {
			t.Run(algo, func(t *testing.T) {
				testX509AuthRejected(t, signer, nil, fmt.Sprintf("ssh: algorithm %q not accepted", algo))
			})
		}
	})
}

// mismatchedKey reports a type different from the one in its marshaled blob.
type mismatchedKey struct {
	PublicKey
	typ string
}

func (k *mismatchedKey) Type() string { return k.typ }

// mismatchedSigner presents pub as its public key while signing with the
// wrapped signer. It is deliberately not an AlgorithmSigner.
type mismatchedSigner struct {
	Signer
	pub PublicKey
}

func (s *mismatchedSigner) PublicKey() PublicKey { return s.pub }

// x509SignedAuth sends a signed request without first querying the server.
type x509SignedAuth struct{ signer Signer }

func (x509SignedAuth) method() string { return "publickey" }

func (a x509SignedAuth) auth(session []byte, user string, c packetConn, random io.Reader, _ map[string][]byte) (authResult, []string, error) {
	key := a.signer.PublicKey()
	blob := key.Marshal()
	data := buildDataSignedForAuth(session, userAuthRequestMsg{
		User: user, Service: serviceSSH, Method: "publickey",
	}, key.Type(), blob)
	sig, err := a.signer.Sign(random, data)
	if err != nil {
		return authFailure, nil, err
	}
	msg := publickeyAuthMsg{
		User: user, Service: serviceSSH, Method: "publickey",
		HasSig: true, Algoname: key.Type(), PubKey: blob,
		Sig: appendString(nil, string(Marshal(sig))),
	}
	if err := c.writePacket(Marshal(&msg)); err != nil {
		return authFailure, nil, err
	}
	return handleAuthResponse(c)
}

func testX509AuthRejected(t *testing.T, signer Signer, algorithms []string, want string) {
	t.Helper()
	for _, tc := range []struct {
		name string
		auth AuthMethod
	}{
		{"query", PublicKeys(signer)},
		{"signed", x509SignedAuth{signer}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var reached bool
			var authErrs []error
			serverConfig := &ServerConfig{
				PublicKeyAuthAlgorithms: algorithms,
				PublicKeyCallback: func(ConnMetadata, PublicKey) (*Permissions, error) {
					reached = true
					return nil, errors.New("must not be reached")
				},
				AuthLogCallback: func(_ ConnMetadata, _ string, err error) { authErrs = append(authErrs, err) },
			}
			serverConfig.AddHostKey(testSigners["ecdsa"])
			clientConfig := &ClientConfig{
				User: "testuser", Auth: []AuthMethod{tc.auth},
				HostKeyCallback: InsecureIgnoreHostKey(),
			}
			if err := x509DialErr(t, serverConfig, clientConfig); err == nil {
				t.Error("authentication succeeded")
			}
			if reached {
				t.Error("PublicKeyCallback was reached")
			}
			if !slices.ContainsFunc(authErrs, func(err error) bool {
				return err != nil && strings.Contains(err.Error(), want)
			}) {
				t.Errorf("server auth errors %v, want %q", authErrs, want)
			}
		})
	}
}

func x509DialErr(t *testing.T, serverConfig *ServerConfig, clientConfig *ClientConfig) error {
	t.Helper()
	c1, c2, err := netPipe()
	if err != nil {
		t.Fatalf("netPipe: %v", err)
	}
	defer c1.Close()
	defer c2.Close()
	go newServer(c1, serverConfig)
	conn, _, _, err := NewClientConn(c2, "127.0.0.1:22", clientConfig)
	if err == nil {
		conn.Close()
	}
	return err
}

func x509Dial(t *testing.T, serverConfig *ServerConfig, clientConfig *ClientConfig) Conn {
	t.Helper()
	c1, c2, err := netPipe()
	if err != nil {
		t.Fatalf("netPipe: %v", err)
	}
	go func() {
		if _, err := newServer(c1, serverConfig); err != nil {
			t.Logf("server: %v", err)
		}
	}()
	conn, chans, reqs, err := NewClientConn(c2, "127.0.0.1:22", clientConfig)
	if err != nil {
		c1.Close()
		c2.Close()
		t.Fatalf("NewClientConn: %v", err)
	}
	go DiscardRequests(reqs)
	go func() {
		for ch := range chans {
			ch.Reject(Prohibited, "")
		}
	}()
	return conn
}

// An X.509 authority key inside an OpenSSH certificate must not bypass opt-in.
func TestX509NestedInOpenSSHCert(t *testing.T) {
	pki := getTestX509(t)
	cert := &Certificate{
		Key:             testPublicKeys["ed25519"],
		CertType:        UserCert,
		KeyId:           "nested",
		ValidPrincipals: []string{"testuser"},
		ValidBefore:     CertTimeInfinity,
	}
	// SignCert permits creating this certificate; parsing must reject it.
	if err := cert.SignCert(rand.Reader, pki.signers[KeyAlgoX509ECDSA256]); err != nil {
		t.Fatal(err)
	}
	blob := cert.Marshal()
	if _, err := ParsePublicKey(blob); err == nil || !strings.Contains(err.Error(), "invalid for certificates") {
		t.Fatalf("ParsePublicKey accepted a certificate with an x509v3 CA key: %v", err)
	}

	certSigner, err := NewCertSigner(cert, testSigners["ed25519"])
	if err != nil {
		t.Fatal(err)
	}
	testX509AuthRejected(t, certSigner, nil, "invalid for certificates")
}

// Leaf key usage and extended key usage follow RFC 6187, Section 2.2.
func TestX509KeyUsage(t *testing.T) {
	pki := getTestX509(t)
	leafKey := pki.leafKeys[KeyAlgoX509ECDSA256]
	checker := &X509Checker{Roots: pki.roots}

	for _, tc := range []struct {
		name         string
		tmpl         x509.Certificate
		host, client bool // expected to be accepted in that role
	}{
		{
			name:   "no key usage extensions",
			host:   true,
			client: true,
		},
		{
			name:   "ssh server OID only",
			tmpl:   x509.Certificate{UnknownExtKeyUsage: []asn1.ObjectIdentifier{OIDExtKeyUsageSecureShellServer}},
			host:   true,
			client: false,
		},
		{
			name:   "ssh client OID only",
			tmpl:   x509.Certificate{UnknownExtKeyUsage: []asn1.ObjectIdentifier{OIDExtKeyUsageSecureShellClient}},
			host:   false,
			client: true,
		},
		{
			name: "both ssh OIDs with digitalSignature",
			tmpl: x509.Certificate{
				KeyUsage:           x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
				UnknownExtKeyUsage: []asn1.ObjectIdentifier{OIDExtKeyUsageSecureShellServer, OIDExtKeyUsageSecureShellClient},
			},
			host:   true,
			client: true,
		},
		{
			name:   "anyExtendedKeyUsage",
			tmpl:   x509.Certificate{ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageAny}},
			host:   true,
			client: true,
		},
		{
			name:   "TLS serverAuth and clientAuth only",
			tmpl:   x509.Certificate{ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth}},
			host:   false,
			client: false,
		},
		{
			name:   "unrelated EKU",
			tmpl:   x509.Certificate{ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageCodeSigning}},
			host:   false,
			client: false,
		},
		{
			name:   "KeyUsage without digitalSignature",
			tmpl:   x509.Certificate{KeyUsage: x509.KeyUsageKeyEncipherment},
			host:   false,
			client: false,
		},
		{
			// The extension is present but encodes an empty bit string, which
			// crypto/x509 parses as KeyUsage == 0, the same as absent.
			name: "KeyUsage present with no bits set",
			tmpl: x509.Certificate{ExtraExtensions: []pkix.Extension{{
				Id: asn1.ObjectIdentifier{2, 5, 29, 15}, Critical: true, Value: []byte{0x03, 0x01, 0x00},
			}}},
			host:   false,
			client: false,
		},
		{
			// The extension is present but encodes an empty SEQUENCE, which
			// crypto/x509 parses as no usages at all, the same as absent.
			name: "ExtendedKeyUsage present with no purposes",
			tmpl: x509.Certificate{ExtraExtensions: []pkix.Extension{{
				Id: asn1.ObjectIdentifier{2, 5, 29, 37}, Critical: true, Value: []byte{0x30, 0x00},
			}}},
			host:   false,
			client: false,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			tmpl := tc.tmpl
			tmpl.Subject = pkix.Name{CommonName: "testuser"}
			leaf := x509IssueTmpl(t, pki.caCert, pki.caKey, &tmpl, leafKey.Public())
			key, err := NewX509Key(KeyAlgoX509ECDSA256, []*x509.Certificate{leaf}, nil)
			if err != nil {
				t.Fatal(err)
			}
			err = checker.CheckHostKey("127.0.0.1:22", nil, key)
			if (err == nil) != tc.host {
				t.Errorf("CheckHostKey: accepted=%v, want %v (err: %v)", err == nil, tc.host, err)
			}
			_, err = checker.Authenticate(&sshConn{user: "testuser"}, key)
			if (err == nil) != tc.client {
				t.Errorf("Authenticate: accepted=%v, want %v (err: %v)", err == nil, tc.client, err)
			}
		})
	}
}

func TestX509VerifyChains(t *testing.T) {
	pki := getTestX509(t)
	key := pki.keys[KeyAlgoX509ECDSA256]

	type call struct {
		key    *X509Key
		role   X509Role
		chains [][]*x509.Certificate
	}
	var calls []call
	var hookErr error
	checker := &X509Checker{
		Roots: pki.roots,
		VerifyChains: func(key *X509Key, role X509Role, chains [][]*x509.Certificate) error {
			calls = append(calls, call{key, role, chains})
			return hookErr
		},
		HostKeyFallback: func(string, net.Addr, PublicKey) error { return nil },
	}

	if err := checker.CheckHostKey("127.0.0.1:22", nil, key); err != nil {
		t.Fatalf("CheckHostKey: %v", err)
	}
	if _, err := checker.Authenticate(&sshConn{user: "testuser"}, key); err != nil {
		t.Fatalf("Authenticate: %v", err)
	}
	if len(calls) != 2 || calls[0].role != X509RoleServer || calls[1].role != X509RoleClient {
		t.Fatalf("got %d VerifyChains calls, want one with the server role, then one with the client role", len(calls))
	}
	for _, c := range calls {
		if c.key != key {
			t.Errorf("VerifyChains(%v) got another key", c.role)
		}
		if len(c.chains) == 0 || !c.chains[0][0].Equal(key.Leaf()) || !c.chains[0][len(c.chains[0])-1].Equal(pki.caCert) {
			t.Errorf("VerifyChains(%v) got chains that do not run from the leaf to the root", c.role)
		}
	}

	// An error from the hook rejects the key and is returned as is.
	hookErr = errors.New("policy refused")
	if err := checker.CheckHostKey("127.0.0.1:22", nil, key); err != hookErr {
		t.Errorf("CheckHostKey = %v, want the hook's error", err)
	}
	if _, err := checker.Authenticate(&sshConn{user: "testuser"}, key); err != hookErr {
		t.Errorf("Authenticate = %v, want the hook's error", err)
	}

	// The hook is not called for chains that fail verification, nor for keys
	// handed to the fallbacks.
	calls, hookErr = nil, nil
	untrusted := &X509Checker{Roots: pki.otherCA, VerifyChains: checker.VerifyChains}
	if err := untrusted.CheckHostKey("127.0.0.1:22", nil, key); err == nil {
		t.Error("CheckHostKey accepted a certificate from an untrusted CA")
	}
	// A trusted certificate with only TLS usages fails the SSH EKU check.
	tlsLeaf := x509IssueTmpl(t, pki.caCert, pki.caKey, &x509.Certificate{
		Subject:     pkix.Name{CommonName: "testuser"},
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
	}, pki.leafKeys[KeyAlgoX509ECDSA256].Public())
	tlsKey, err := NewX509Key(KeyAlgoX509ECDSA256, []*x509.Certificate{tlsLeaf}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := checker.CheckHostKey("127.0.0.1:22", nil, tlsKey); err == nil || !strings.Contains(err.Error(), "extended key usage does not allow the SSH server role") {
		t.Errorf("CheckHostKey = %v, want SSH server EKU rejection", err)
	}
	if _, err := checker.Authenticate(&sshConn{user: "testuser"}, tlsKey); err == nil || !strings.Contains(err.Error(), "extended key usage does not allow the SSH client role") {
		t.Errorf("Authenticate = %v, want SSH client EKU rejection", err)
	}
	if err := checker.CheckHostKey("127.0.0.1:22", nil, testPublicKeys["rsa"]); err != nil {
		t.Errorf("CheckHostKey with a plain key: %v", err)
	}
	if len(calls) != 0 {
		t.Errorf("got %d VerifyChains calls, want none", len(calls))
	}

	// The role lets one hook apply a policy to host certificates only: here,
	// require id-kp-secureShellServer, which RFC 6187 leaves optional.
	strict := &X509Checker{
		Roots: pki.roots,
		VerifyChains: func(key *X509Key, role X509Role, _ [][]*x509.Certificate) error {
			if role == X509RoleServer && !slices.ContainsFunc(key.Leaf().UnknownExtKeyUsage, OIDExtKeyUsageSecureShellServer.Equal) {
				return errors.New("no id-kp-secureShellServer")
			}
			return nil
		},
	}
	leaf := x509IssueTmpl(t, pki.caCert, pki.caKey, &x509.Certificate{Subject: pkix.Name{CommonName: "testuser"}}, pki.leafKeys[KeyAlgoX509ECDSA256].Public())
	noEKU, err := NewX509Key(KeyAlgoX509ECDSA256, []*x509.Certificate{leaf}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := (&X509Checker{Roots: pki.roots}).CheckHostKey("127.0.0.1:22", nil, noEKU); err != nil {
		t.Errorf("CheckHostKey without the hook refused a certificate without ExtendedKeyUsage: %v", err)
	}
	if err := strict.CheckHostKey("127.0.0.1:22", nil, noEKU); err == nil {
		t.Error("CheckHostKey accepted a host certificate the hook refuses")
	}
	if _, err := strict.Authenticate(&sshConn{user: "testuser"}, noEKU); err != nil {
		t.Errorf("Authenticate applied the host-only policy: %v", err)
	}
}

func TestX509EmptyCommonName(t *testing.T) {
	pki := getTestX509(t)
	leaf := x509IssueTmpl(t, pki.caCert, pki.caKey, &x509.Certificate{}, pki.leafKeys[KeyAlgoX509ECDSA256].Public())
	key, err := NewX509Key(KeyAlgoX509ECDSA256, []*x509.Certificate{leaf}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := (&X509Checker{Roots: pki.roots}).Authenticate(&sshConn{user: ""}, key); err == nil {
		t.Error("default mapping accepted a certificate without a common name for the empty user")
	}
	// An explicit UserMapping may still allow the empty user name.
	custom := &X509Checker{
		Roots:       pki.roots,
		UserMapping: func(ConnMetadata, *x509.Certificate, [][]*x509.Certificate) (*Permissions, error) { return nil, nil },
	}
	if _, err := custom.Authenticate(&sshConn{user: ""}, key); err != nil {
		t.Errorf("UserMapping could not allow the empty user name: %v", err)
	}
}

func TestX509VerifyNonRSALeaf(t *testing.T) {
	pki := getTestX509(t)
	// A copy whose chain was replaced after NewX509Key; pki.keys is shared.
	bad := *pki.keys[KeyAlgoX509RSA2048SHA256]
	bad.Chain = []*x509.Certificate{pki.leafs[KeyAlgoX509ECDSA256]}
	err := bad.Verify([]byte("data"), &Signature{Format: KeyAlgoRSA2048SHA256, Blob: []byte{1}})
	if err == nil || !strings.Contains(err.Error(), "this is a bug") {
		t.Errorf("Verify: got %v, want an error instead of a panic", err)
	}
}

// TestX509UserMappingChains checks that UserMapping receives the verified
// chains, so it can restrict which root may assert a user identity.
func TestX509UserMappingChains(t *testing.T) {
	pki := getTestX509(t)
	secondaryKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	secondaryCA := x509SelfSign(t, "Secondary CA", secondaryKey)
	roots := x509.NewCertPool()
	roots.AddCert(pki.caCert)
	roots.AddCert(secondaryCA)

	leafKey := pki.leafKeys[KeyAlgoX509ECDSA256]
	newKey := func(ca *x509.Certificate, caKey crypto.Signer) *X509Key {
		leaf := x509Issue(t, ca, caKey, "testuser", leafKey.Public())
		key, err := NewX509Key(KeyAlgoX509ECDSA256, []*x509.Certificate{leaf}, nil)
		if err != nil {
			t.Fatal(err)
		}
		return key
	}
	fromPrimary := newKey(pki.caCert, pki.caKey)
	fromSecondary := newKey(secondaryCA, secondaryKey)
	conn := &sshConn{user: "testuser"}

	// By default any root in Roots may assert the user.
	open := &X509Checker{Roots: roots}
	for name, key := range map[string]*X509Key{"primary": fromPrimary, "secondary": fromSecondary} {
		if _, err := open.Authenticate(conn, key); err != nil {
			t.Errorf("default mapping refused the %s CA: %v", name, err)
		}
	}

	primaryOnly := &X509Checker{
		Roots: roots,
		UserMapping: func(conn ConnMetadata, leaf *x509.Certificate, chains [][]*x509.Certificate) (*Permissions, error) {
			for _, chain := range chains {
				if chain[0] != leaf {
					t.Errorf("chain starts with %q, want the leaf", chain[0].Subject.CommonName)
				}
				if root := chain[len(chain)-1]; root.Equal(pki.caCert) && leaf.Subject.CommonName == conn.User() {
					return nil, nil
				}
			}
			return nil, errors.New("not issued by the primary CA")
		},
	}
	if _, err := primaryOnly.Authenticate(conn, fromPrimary); err != nil {
		t.Errorf("mapping refused a certificate from the primary CA: %v", err)
	}
	if _, err := primaryOnly.Authenticate(conn, fromSecondary); err == nil {
		t.Error("mapping accepted a certificate from the secondary CA")
	}
}
