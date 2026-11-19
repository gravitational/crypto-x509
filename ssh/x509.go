// Copyright 2026 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

package ssh

// This file implements the X.509v3 certificate key formats for SSH defined in
// RFC 6187. The wire format of a key is:
//
//	string  "x509v3-ssh-rsa" | "x509v3-rsa2048-sha256" | "x509v3-ecdsa-sha2-[identifier]"
//	uint32  certificate-count
//	string  certificate[1..certificate-count]   (DER)
//	uint32  ocsp-response-count
//	string  ocsp-response[0..ocsp-response-count] (DER)
//
// The first certificate belongs to the key owner; each following certificate
// certifies the one before it. The root certificate may be omitted.
//
// Signatures use the format names defined in RFC 6187, Section 3,
// e.g. "ssh-rsa" for an "x509v3-ssh-rsa" key.

import (
	"bytes"
	"crypto"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"errors"
	"fmt"
	"io"
	"net"
	"slices"
	"time"
)

// Extended key usage identifiers defined by RFC 6187, Section 2.2. A
// certificate may carry them to restrict its use to the SSH client or server
var (
	OIDExtKeyUsageSecureShellClient = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 3, 21}
	OIDExtKeyUsageSecureShellServer = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 3, 22}
)

// X.509v3 key algorithm names from RFC 6187. The DSS algorithm is not implemented.
const (
	KeyAlgoX509RSA           = "x509v3-ssh-rsa"
	KeyAlgoX509RSA2048SHA256 = "x509v3-rsa2048-sha256"
	KeyAlgoX509ECDSA256      = "x509v3-ecdsa-sha2-nistp256"
	KeyAlgoX509ECDSA384      = "x509v3-ecdsa-sha2-nistp384"
	KeyAlgoX509ECDSA521      = "x509v3-ecdsa-sha2-nistp521"

	// KeyAlgoRSA2048SHA256 is the signature format for KeyAlgoX509RSA2048SHA256
	// keys. It uses the same signature scheme as rsa-sha2-256, but requires an
	// RSA modulus of at least 2048 bits (RFC 6187, Section 3.3).
	KeyAlgoRSA2048SHA256 = "rsa2048-sha256"
)

var x509HostKeyAlgos = []string{
	KeyAlgoX509RSA2048SHA256,
	KeyAlgoX509ECDSA256,
	KeyAlgoX509ECDSA384,
	KeyAlgoX509ECDSA521,
	KeyAlgoX509RSA,
}

// X509HostKeyAlgorithms returns the RFC 6187 host key algorithms in
// preference order. These require explicit configuration in
// ClientConfig.HostKeyAlgorithms. The SHA-1 algorithm KeyAlgoX509RSA
// comes last and is omitted in FIPS 140 mode.
func X509HostKeyAlgorithms() []string {
	return slices.Clone(x509HostKeyAlgos)
}

// x509KeyAlgoNames maps RFC 6187 key algorithms to signature algorithms.
// Keep it separate from certKeyAlgoNames: callers use that map to
// identify OpenSSH certificate algorithm names.
var x509KeyAlgoNames = map[string]string{
	KeyAlgoX509RSA:           KeyAlgoRSA,
	KeyAlgoX509RSA2048SHA256: KeyAlgoRSA2048SHA256,
	KeyAlgoX509ECDSA256:      KeyAlgoECDSA256,
	KeyAlgoX509ECDSA384:      KeyAlgoECDSA384,
	KeyAlgoX509ECDSA521:      KeyAlgoECDSA521,
}

// checkX509PublicKeyAlgorithm checks that the request algorithm matches
// the key blob's type when either names an X.509 algorithm:
//
//	SSH_MSG_USERAUTH_REQUEST
//	  ...
//	  algorithm: "x509v3-rsa2048-sha256"  ─┐
//	  key blob:                            │ must match
//	    type: "x509v3-rsa2048-sha256"     ─┘
//	    ...
//
// It reads only the type name, without parsing certificates.
func checkX509PublicKeyAlgorithm(algo string, blob []byte) error {
	blobType, _, ok := parseString(blob)
	if !ok {
		// Leave malformed blobs to ParsePublicKey.
		return nil
	}

	keyFormat := string(blobType)
	_, algoIsX509 := x509KeyAlgoNames[algo]
	_, keyIsX509 := x509KeyAlgoNames[keyFormat]
	if (algoIsX509 || keyIsX509) && keyFormat != algo {
		return fmt.Errorf("ssh: public key type %q not accepted for algorithm %q", keyFormat, algo)
	}
	return nil
}

// maxX509ChainLength bounds the number of certificates and OCSP responses
// accepted in one key blob.
const maxX509ChainLength = 16

// An X509Key represents an X.509v3 certificate as defined in RFC 6187.
// It implements the PublicKey interface and can be parsed with ParsePublicKey.
type X509Key struct {
	// Chain contains the key owner's certificate followed by its issuer chain.
	// Each subsequent certificate certifies the preceding one.
	Chain []*x509.Certificate
	// OCSPResponses contains DER-encoded OCSP responses.
	// They are not validated by this package.
	OCSPResponses [][]byte
	// the X.509 key algorithm name, e.g. "x509v3-ssh-rsa"
	algo string
}

var (
	_ PublicKey            = (*X509Key)(nil)
	_ CryptoPublicKey      = (*X509Key)(nil)
	_ MultiAlgorithmSigner = (*x509KeySigner)(nil)
)

// NewX509Key constructs an SSH public key from a certificate chain and
// optional OCSP responses. The algorithm must be a KeyAlgoX509* constant
// and match the first certificate's public key. KeyAlgoX509RSA2048SHA256
// requires an RSA modulus of at least 2048 bits.
//
// It does not verify certificate trust or validity, use X509Checker for that.
func NewX509Key(algo string, chain []*x509.Certificate, ocspResponses [][]byte) (*X509Key, error) {
	if _, ok := x509KeyAlgoNames[algo]; !ok {
		return nil, fmt.Errorf("ssh: unknown x509v3 key algorithm %q", algo)
	}
	if len(chain) == 0 {
		return nil, errors.New("ssh: x509v3 key needs at least one certificate")
	}
	if len(chain) > maxX509ChainLength {
		return nil, errors.New("ssh: x509v3 certificate chain too long")
	}
	if len(ocspResponses) > len(chain) {
		return nil, errors.New("ssh: x509v3 key has more OCSP responses than certificates")
	}
	key, err := NewPublicKey(chain[0].PublicKey)
	if err != nil {
		return nil, err
	}
	if err := x509CheckLeafKey(algo, key); err != nil {
		return nil, err
	}
	// TODO: decide whether to reject a chain that is not in order. RFC 6187
	// requires senders to place the key owner's certificate first, followed
	// by its issuer chain. We allow unordered intermediates like crypto/tls.
	// A strict peer may reject an unordered chain.
	return &X509Key{
		Chain:         chain,
		OCSPResponses: ocspResponses,
		algo:          algo,
	}, nil
}

// x509CheckLeafKey verifies that key, the key owner's public key, is of the
// kind required by the RFC 6187 algorithm name.
func x509CheckLeafKey(algo string, key PublicKey) error {
	switch algo {
	case KeyAlgoX509RSA, KeyAlgoX509RSA2048SHA256:
		r, ok := key.(*rsaPublicKey)
		if !ok {
			return fmt.Errorf("ssh: x509v3 algorithm %q requires an RSA certificate key, got %q", algo, key.Type())
		}
		if algo == KeyAlgoX509RSA2048SHA256 && r.N.BitLen() < 2048 {
			return fmt.Errorf("ssh: x509v3 algorithm %q requires an RSA modulus of at least 2048 bits, got %d", algo, r.N.BitLen())
		}
	case KeyAlgoX509ECDSA256, KeyAlgoX509ECDSA384, KeyAlgoX509ECDSA521:
		if want := x509KeyAlgoNames[algo]; key.Type() != want {
			return fmt.Errorf("ssh: x509v3 algorithm %q requires a %q certificate key, got %q", algo, want, key.Type())
		}
	default:
		return fmt.Errorf("ssh: unknown x509v3 key algorithm %q", algo)
	}
	return nil
}

// parseX509Key parses the RFC 6187 key blob body.
func parseX509Key(in []byte, algo string) (out PublicKey, rest []byte, err error) {
	count, in, ok := parseUint32(in)
	if !ok {
		return nil, nil, errShortRead
	}
	if count == 0 {
		return nil, nil, errors.New("ssh: x509v3 key has no certificates")
	}
	if count > maxX509ChainLength {
		return nil, nil, errors.New("ssh: x509v3 certificate chain too long")
	}
	chain := make([]*x509.Certificate, 0, count)
	for i := range count {
		var der []byte
		if der, in, ok = parseString(in); !ok {
			return nil, nil, errShortRead
		}
		cert, err := x509.ParseCertificate(der)
		if err != nil {
			return nil, nil, fmt.Errorf("ssh: x509v3 certificate %d: %w", i, err)
		}
		chain = append(chain, cert)
	}

	ocspCount, in, ok := parseUint32(in)
	if !ok {
		return nil, nil, errShortRead
	}
	// RFC 6187, Section 2.1: the number of OCSP responses MUST NOT exceed the
	// number of certificates.
	if ocspCount > count {
		return nil, nil, errors.New("ssh: x509v3 key has more OCSP responses than certificates")
	}
	var ocsp [][]byte
	for range ocspCount {
		var resp []byte
		if resp, in, ok = parseString(in); !ok {
			return nil, nil, errShortRead
		}
		ocsp = append(ocsp, resp)
	}

	key, err := NewX509Key(algo, chain, ocsp)
	if err != nil {
		return nil, nil, err
	}
	return key, in, nil
}

// Type returns the key algorithm name. It is part of the PublicKey
// interface.
func (k *X509Key) Type() string {
	return k.algo
}

// Leaf returns the key owner's certificate, the first in the chain.
func (k *X509Key) Leaf() *x509.Certificate {
	return k.Chain[0]
}

// Marshal serializes the key in the RFC 6187 wire format. It is part of the
// PublicKey interface.
func (k *X509Key) Marshal() []byte {
	var out []byte
	out = appendString(out, k.algo)
	out = appendU32(out, uint32(len(k.Chain)))
	for _, c := range k.Chain {
		out = appendString(out, string(c.Raw))
	}
	out = appendU32(out, uint32(len(k.OCSPResponses)))
	for _, r := range k.OCSPResponses {
		out = appendString(out, string(r))
	}
	return out
}

// Verify checks a signature using the leaf certificate's public key.
func (k *X509Key) Verify(data []byte, sig *Signature) error {
	want := x509KeyAlgoNames[k.algo]
	if sig.Format != want {
		return fmt.Errorf("ssh: signature type %s for key type %s, expected %s", sig.Format, k.algo, want)
	}
	if k.algo == KeyAlgoX509RSA2048SHA256 {
		// rsa2048-sha256 uses the same computation as rsa-sha2-256.
		// Verify it here to keep this X.509-only format out of the plain RSA verifier.
		pub, ok := k.Leaf().PublicKey.(*rsa.PublicKey)
		if !ok {
			return fmt.Errorf("ssh: x509v3 key %q has a %T certificate key, want *rsa.PublicKey this is a bug", k.algo, k.Leaf().PublicKey)
		}
		// RFC 6187, Section 3.3 allows omitted leading zeros in the signature.
		// Add them because rsa.VerifyPKCS1v15 requires the modulus-sized encoding.
		blob := sig.Blob
		if len(blob) < pub.Size() {
			padded := make([]byte, pub.Size())
			copy(padded[pub.Size()-len(blob):], blob)
			blob = padded
		}
		digest := sha256.Sum256(data)
		return rsa.VerifyPKCS1v15(pub, crypto.SHA256, digest[:], blob)
	}
	key, err := NewPublicKey(k.Leaf().PublicKey)
	if err != nil {
		return err
	}
	return key.Verify(data, sig)
}

// CryptoPublicKey returns the key owner's public key as a crypto.PublicKey.
func (k *X509Key) CryptoPublicKey() crypto.PublicKey {
	return k.Leaf().PublicKey
}

// x509KeySigner presents an X509Key and delegates signing to the
// matching private-key signer.
type x509KeySigner struct {
	pub    *X509Key
	signer AlgorithmSigner
}

// NewX509KeySigner wraps signer, which must hold the private key matching the
// first certificate of key, into a Signer that presents key as its public key.
// The returned Signer implements MultiAlgorithmSigner and is suitable for
// ServerConfig.AddHostKey and PublicKeys.
//
// For KeyAlgoX509RSA2048SHA256 keys signer must implement AlgorithmSigner and
// support KeyAlgoRSASHA256, since rsa2048-sha256 signatures are rsa-sha2-256
// signatures under another name.
func NewX509KeySigner(key *X509Key, signer Signer) (Signer, error) {
	leafKey, err := NewPublicKey(key.Leaf().PublicKey)
	if err != nil {
		return nil, err
	}
	if !bytes.Equal(signer.PublicKey().Marshal(), leafKey.Marshal()) {
		return nil, errors.New("ssh: signer does not match the x509v3 certificate key")
	}
	// Fail early when the signature algorithm is not usable, e.g.
	// ssh-rsa for x509v3-ssh-rsa keys in FIPS mode.
	if _, err := hashFunc(x509KeyAlgoNames[key.algo]); err != nil {
		return nil, err
	}
	as, ok := signer.(AlgorithmSigner)
	if !ok {
		if key.algo == KeyAlgoX509RSA2048SHA256 {
			return nil, errors.New("ssh: x509v3-rsa2048-sha256 needs a signer that implements AlgorithmSigner")
		}
		as = algorithmSignerWrapper{signer}
	}
	return &x509KeySigner{pub: key, signer: as}, nil
}

func (s *x509KeySigner) PublicKey() PublicKey {
	return s.pub
}

// Algorithms returns the single signature algorithm RFC 6187 assigns to the key
// type. It is part of the MultiAlgorithmSigner interface.
func (s *x509KeySigner) Algorithms() []string {
	return []string{x509KeyAlgoNames[s.pub.algo]}
}

func (s *x509KeySigner) Sign(rand io.Reader, data []byte) (*Signature, error) {
	return s.SignWithAlgorithm(rand, data, x509KeyAlgoNames[s.pub.algo])
}

func (s *x509KeySigner) SignWithAlgorithm(rand io.Reader, data []byte, algorithm string) (*Signature, error) {
	want := x509KeyAlgoNames[s.pub.algo]
	if algorithm == "" {
		algorithm = want
	}
	if algorithm != want {
		return nil, fmt.Errorf("ssh: unsupported signature algorithm %q for key format %q", algorithm, s.pub.algo)
	}
	inner := algorithm
	if algorithm == KeyAlgoRSA2048SHA256 {
		inner = KeyAlgoRSASHA256
	}
	sig, err := s.signer.SignWithAlgorithm(rand, data, inner)
	if err != nil {
		return nil, err
	}
	sig.Format = algorithm
	return sig, nil
}

// X509Checker validates X509Key host keys and user keys against a set of
// trusted certificate authorities. Its methods can be plugged into
// ClientConfig.HostKeyCallback and ServerConfig.PublicKeyCallback.
//
// When EKU is present, it must include id-kp-secureShellServer for host
// certificates or id-kp-secureShellClient for user certificates or
// anyExtendedKeyUsage.
//
// Certificate revocation is not checked.
type X509Checker struct {
	// Roots is the set of trusted certificate authorities. It must be set.
	Roots *x509.CertPool

	// Intermediates optionally holds intermediate certificates that peers may
	// omit from the chain they send.
	Intermediates *x509.CertPool

	// Clock is used for verifying time stamps. If nil, time.Now is used.
	Clock func() time.Time

	// UserMapping decides whether the holder of a verified user certificate
	// may log in as conn.User(), and with which Permissions. It also receives
	// the verified chains, so it can check which root vouches for leaf. If nil,
	// the certificate's subject common name must be non-empty and equal the user name.
	UserMapping func(conn ConnMetadata, leaf *x509.Certificate, chains [][]*x509.Certificate) (*Permissions, error)

	// HostKeyFallback is called when CheckHostKey encounters a public key
	// that is not an X509Key. If nil, such keys are rejected.
	HostKeyFallback HostKeyCallback

	// UserKeyFallback is called when Authenticate encounters a public key
	// that is not an X509Key. If nil, such keys are rejected.
	UserKeyFallback func(conn ConnMetadata, key PublicKey) (*Permissions, error)

	// VerifyChains, if not nil, applies additional policy after VerifyChain completes
	// its checks. It is also called through CheckHostKey and Authenticate.
	//
	// The callback receives the key and its verified chains. It may enforce
	// additional key purpose restrictions or check revocation. A non-nil
	// error rejects the key and is returned unchanged.
	//
	// The callback must not modify key or chains.
	VerifyChains func(key *X509Key, role X509Role, chains [][]*x509.Certificate) error
}

// X509Role is the role a certificate is checked for by X509Checker.
type X509Role bool

const (
	// X509RoleServer checks a host certificate.
	X509RoleServer X509Role = false
	// X509RoleClient checks a user certificate.
	X509RoleClient X509Role = true
)

// VerifyChain verifies the certificate chain of key against Roots, as required
// by RFC 6187, Section 2.1, and returns the chains found. dnsName, if not
// empty, must match a subjectAltName of the key owner's certificate (RFC 6187,
// Section 2.2: dNSName or iPAddress). The key owner's certificate must also
// satisfy the key usage rules of RFC 6187, Section 2.2 for the role:
//
//   - If the KeyUsage extension is present, the digitalSignature bit must be
//     set.
//   - If the ExtendedKeyUsage extension is present on any certificate of the
//     chain, it must contain anyExtendedKeyUsage or the RFC 6187 identifier
//     for the role (id-kp-secureShellServer or id-kp-secureShellClient). The
//     TLS identifiers (serverAuth, clientAuth) are not accepted.
func (c *X509Checker) VerifyChain(key *X509Key, dnsName string, role X509Role) ([][]*x509.Certificate, error) {
	if c.Roots == nil {
		return nil, errors.New("ssh: cannot verify x509v3 key, Roots not set")
	}
	// The leaf's KeyUsage does not depend on the chain, so check it
	// before building chains.
	if err := x509CheckLeafKeyUsage(key.Leaf()); err != nil {
		return nil, err
	}
	intermediates := x509.NewCertPool()
	if c.Intermediates != nil {
		intermediates = c.Intermediates.Clone()
	}
	for _, cert := range key.Chain[1:] {
		intermediates.AddCert(cert)
	}
	opts := x509.VerifyOptions{
		Roots:         c.Roots,
		Intermediates: intermediates,
		DNSName:       dnsName,
		// Disable Go's EKU checks; apply SSH-specific checks below.
		KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageAny},
	}
	if c.Clock != nil {
		opts.CurrentTime = c.Clock()
	}
	chains, err := key.Leaf().Verify(opts)
	if err != nil {
		return nil, fmt.Errorf("ssh: x509v3 certificate verification failed: %w", err)
	}
	// Apply SSH EKU restrictions to every certificate in each chain,
	// replacing the EKU checks disabled by ExtKeyUsageAny.
	chains = slices.DeleteFunc(chains, func(chain []*x509.Certificate) bool {
		return slices.ContainsFunc(chain, func(cert *x509.Certificate) bool {
			return !x509ExtKeyUsageAllows(cert, role)
		})
	})
	if len(chains) == 0 {
		return nil, fmt.Errorf("ssh: x509v3 certificate chain extended key usage does not allow the SSH %s role", role)
	}
	// Reject issuers with a KeyUsage extension that lacks keyCertSign.
	chains = slices.DeleteFunc(chains, func(chain []*x509.Certificate) bool {
		return slices.ContainsFunc(chain[1:], func(ca *x509.Certificate) bool {
			return x509HasExtension(ca, oidExtensionKeyUsage) && ca.KeyUsage&x509.KeyUsageCertSign == 0
		})
	})
	if len(chains) == 0 {
		return nil, errors.New("ssh: x509v3 certificate chain has an issuer whose key usage does not allow certificate signing")
	}
	if c.VerifyChains != nil {
		if err := c.VerifyChains(key, role, chains); err != nil {
			return nil, err
		}
	}
	return chains, nil
}

func (r X509Role) String() string {
	if r == X509RoleClient {
		return "client"
	}
	return "server"
}

var (
	oidExtensionKeyUsage    = asn1.ObjectIdentifier{2, 5, 29, 15}
	oidExtensionExtKeyUsage = asn1.ObjectIdentifier{2, 5, 29, 37}
)

func x509HasExtension(cert *x509.Certificate, oid asn1.ObjectIdentifier) bool {
	return slices.ContainsFunc(cert.Extensions, func(e pkix.Extension) bool {
		return e.Id.Equal(oid)
	})
}

// x509CheckLeafKeyUsage requires digitalSignature when the leaf's KeyUsage
// extension is present (RFC 6187, Section 2.2.1).
func x509CheckLeafKeyUsage(leaf *x509.Certificate) error {
	// KeyUsage is zero for both absent and empty extensions.
	if x509HasExtension(leaf, oidExtensionKeyUsage) && leaf.KeyUsage&x509.KeyUsageDigitalSignature == 0 {
		return errors.New("ssh: x509v3 certificate key usage does not allow digital signatures")
	}
	return nil
}

// x509ExtKeyUsageAllows checks for the SSH role's EKU or anyExtendedKeyUsage
// when the extension is present (RFC 6187, Section 2.2.2).
func x509ExtKeyUsageAllows(cert *x509.Certificate, role X509Role) bool {
	if len(cert.ExtKeyUsage) == 0 && len(cert.UnknownExtKeyUsage) == 0 {
		// Empty lists can mean an absent or empty extension.
		// An absent extension is unrestricted; an empty one permits nothing.
		return !x509HasExtension(cert, oidExtensionExtKeyUsage)
	}
	if slices.Contains(cert.ExtKeyUsage, x509.ExtKeyUsageAny) {
		return true
	}
	sshUsage := OIDExtKeyUsageSecureShellServer
	if role == X509RoleClient {
		sshUsage = OIDExtKeyUsageSecureShellClient
	}
	return slices.ContainsFunc(cert.UnknownExtKeyUsage, sshUsage.Equal)
}

// CheckHostKey verifies an X.509 host key against Roots and the hostname
// in addr. It can be used as ClientConfig.HostKeyCallback.
func (c *X509Checker) CheckHostKey(addr string, remote net.Addr, key PublicKey) error {
	xk, ok := key.(*X509Key)
	if !ok {
		if c.HostKeyFallback != nil {
			return c.HostKeyFallback(addr, remote, key)
		}
		return errors.New("ssh: non-x509v3 host key")
	}
	hostname, _, err := net.SplitHostPort(addr)
	if err != nil {
		// No port, e.g. "localhost" use the address as the host name.
		hostname = addr
	}
	if hostname == "" {
		// An empty name would make VerifyChain skip host identity checking.
		return errors.New("ssh: cannot verify x509v3 host key without a host name")
	}
	_, err = c.VerifyChain(xk, hostname, X509RoleServer)
	return err
}

// Authenticate verifies an X.509 user key against Roots and authorizes
// conn.User() using UserMapping or the default CN match.
// It can be used as ServerConfig.PublicKeyCallback.
func (c *X509Checker) Authenticate(conn ConnMetadata, pubKey PublicKey) (*Permissions, error) {
	xk, ok := pubKey.(*X509Key)
	if !ok {
		if c.UserKeyFallback != nil {
			return c.UserKeyFallback(conn, pubKey)
		}
		return nil, errors.New("ssh: non-x509v3 user key not accepted")
	}
	chains, err := c.VerifyChain(xk, "", X509RoleClient)
	if err != nil {
		return nil, err
	}
	leaf := xk.Leaf()
	if c.UserMapping != nil {
		return c.UserMapping(conn, leaf, chains)
	}
	if cn := leaf.Subject.CommonName; cn == "" || cn != conn.User() {
		return nil, fmt.Errorf("ssh: x509v3 certificate for %q not valid for user %q", cn, conn.User())
	}
	return nil, nil
}
