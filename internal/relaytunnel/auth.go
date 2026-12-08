package relaytunnel

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/big"
	"strconv"
	"time"

	"v6node/internal/auth"
)

const ekmLabel = "EXPORTER-v6node-relay-auth-v1"

// GenerateSelfSignedTLSConfig creates a TLS 1.3 server config with a self-signed Ed25519 certificate
// derived directly from the Relay Node's Ed25519 identity key (zero external CA files required).
// Authenticity is cryptographically guaranteed via TLS 1.3 ExportKeyingMaterial mutual signatures.
func GenerateSelfSignedTLSConfig(priv ed25519.PrivateKey) (*tls.Config, error) {
	if len(priv) != ed25519.PrivateKeySize {
		return nil, errors.New("invalid ed25519 private key")
	}
	pub := priv.Public().(ed25519.PublicKey)

	serialLimit := new(big.Int).Lsh(big.NewInt(1), 128)
	serial, err := rand.Int(rand.Reader, serialLimit)
	if err != nil {
		return nil, err
	}
	now := time.Now().UTC()
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName:   "v6node-relay.internal",
			Organization: []string{"v6node"},
		},
		NotBefore:             now.Add(-24 * time.Hour),
		NotAfter:              now.Add(10 * 365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		DNSNames:              []string{"v6node-relay.internal"},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, pub, priv)
	if err != nil {
		return nil, fmt.Errorf("create relay self-signed cert: %w", err)
	}
	cert := tls.Certificate{
		Certificate: [][]byte{der},
		PrivateKey:  priv,
	}
	return &tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   tls.VersionTLS13,
		NextProtos:   []string{ALPN},
	}, nil
}

// BuildClientTLSConfig builds the Exit Node's TLS 1.3 client config.
// Server identity is verified via Channel-Bound Ed25519 signature over TLS ExportKeyingMaterial,
// eliminating MITM even with self-signed Relay certificates.
func BuildClientTLSConfig() *tls.Config {
	return &tls.Config{
		MinVersion:         tls.VersionTLS13,
		InsecureSkipVerify: true, // Verified immediately by ClientHandshake via TLS_EKM + Relay Ed25519 pubkey
		NextProtos:         []string{ALPN},
		ServerName:         "v6node-relay.internal",
	}
}

// ExportChannelBinding extracts 32 bytes of TLS 1.3 Exporter Keying Material unique to this TLS session.
func ExportChannelBinding(cs tls.ConnectionState) ([]byte, error) {
	if cs.Version < tls.VersionTLS13 {
		return nil, fmt.Errorf("TLS 1.3 required for channel binding (got 0x%x)", cs.Version)
	}
	ekm, err := cs.ExportKeyingMaterial(ekmLabel, nil, 32)
	if err != nil {
		return nil, fmt.Errorf("export TLS keying material: %w", err)
	}
	return ekm, nil
}

func serverSignPayload(relayNodeID, nonce string, ekm []byte) []byte {
	return []byte("v6node-relay-srv|" + relayNodeID + "|" + nonce + "|" + hex.EncodeToString(ekm))
}

func clientSignPayload(exitNodeID, relayNodeID, nonce string, ekm []byte, epoch int64) []byte {
	return []byte("v6node-relay-cli|" + exitNodeID + "|" + relayNodeID + "|" + nonce + "|" + hex.EncodeToString(ekm) + "|" + strconv.FormatInt(epoch, 10))
}

// PeerLookup returns the authorized Ed25519 public key for an Exit Node ID, or false if unauthorized.
type PeerLookup func(exitNodeID string) (ed25519.PublicKey, bool)

// ServerHandshake runs Relay-side mutual Ed25519 authentication bound to the TLS 1.3 session.
func ServerHandshake(rw io.ReadWriter, ekm []byte, relayNodeID string, relayPriv ed25519.PrivateKey, lookup PeerLookup) (ExitAuth, error) {
	setConnDeadline(rw, time.Now().Add(15*time.Second))
	defer setConnDeadline(rw, time.Time{})

	nonce, err := auth.RandomTokenURL(24)
	if err != nil {
		return ExitAuth{}, err
	}
	sigSrv := ed25519.Sign(relayPriv, serverSignPayload(relayNodeID, nonce, ekm))
	ch := RelayChallenge{
		Version:     ProtoVersion,
		RelayNodeID: relayNodeID,
		Nonce:       nonce,
		SigRelayB64: base64.StdEncoding.EncodeToString(sigSrv),
	}
	b, err := json.Marshal(ch)
	if err != nil {
		return ExitAuth{}, err
	}
	if err := writeJSONFrame(rw, b); err != nil {
		return ExitAuth{}, fmt.Errorf("write challenge: %w", err)
	}

	rawAuth, err := readJSONFrame(rw)
	if err != nil {
		return ExitAuth{}, fmt.Errorf("read exit auth: %w", err)
	}
	var ea ExitAuth
	if err := json.Unmarshal(rawAuth, &ea); err != nil {
		return ExitAuth{}, fmt.Errorf("decode exit auth: %w", err)
	}

	sendResp := func(ok bool, errMsg string) {
		rb, _ := json.Marshal(RelayAuthResp{OK: ok, Error: errMsg})
		_ = writeJSONFrame(rw, rb)
	}

	if ea.Version != ProtoVersion || ea.ExitNodeID == "" {
		sendResp(false, "invalid exit auth version or node_id")
		return ExitAuth{}, errors.New("invalid exit auth payload")
	}
	pub, allowed := lookup(ea.ExitNodeID)
	if !allowed || len(pub) != ed25519.PublicKeySize {
		sendResp(false, "exit node is not authorized on this relay")
		return ExitAuth{}, fmt.Errorf("unauthorized exit node %q", ea.ExitNodeID)
	}
	sigCli, err := base64.StdEncoding.DecodeString(ea.SigExitB64)
	if err != nil || len(sigCli) != ed25519.SignatureSize {
		sendResp(false, "invalid signature encoding")
		return ExitAuth{}, errors.New("invalid exit signature encoding")
	}
	if !ed25519.Verify(pub, clientSignPayload(ea.ExitNodeID, relayNodeID, nonce, ekm, ea.SessionEpoch), sigCli) {
		sendResp(false, "invalid exit signature")
		return ExitAuth{}, fmt.Errorf("ed25519 verification failed for exit %q", ea.ExitNodeID)
	}

	sendResp(true, "")
	return ea, nil
}

// ClientHandshake runs Exit-side mutual Ed25519 authentication bound to the TLS 1.3 session.
// expectedRelayPub MUST be pinned from the Central Hub to prevent MITM attacks.
func ClientHandshake(rw io.ReadWriter, ekm []byte, expectedRelayID string, expectedRelayPub ed25519.PublicKey, exitNodeID string, exitPriv ed25519.PrivateKey, transport string, poolIndex int, epoch int64) error {
	setConnDeadline(rw, time.Now().Add(15*time.Second))
	defer setConnDeadline(rw, time.Time{})

	rawCh, err := readJSONFrame(rw)
	if err != nil {
		return fmt.Errorf("read relay challenge: %w", err)
	}
	var ch RelayChallenge
	if err := json.Unmarshal(rawCh, &ch); err != nil {
		return fmt.Errorf("decode relay challenge: %w", err)
	}
	if ch.Version != ProtoVersion || ch.Nonce == "" {
		return errors.New("invalid relay challenge")
	}
	if expectedRelayID != "" && ch.RelayNodeID != expectedRelayID {
		return fmt.Errorf("relay node_id mismatch (want %q, got %q)", expectedRelayID, ch.RelayNodeID)
	}
	if len(expectedRelayPub) != ed25519.PublicKeySize {
		return errors.New("missing pinned relay public key")
	}
	sigSrv, err := base64.StdEncoding.DecodeString(ch.SigRelayB64)
	if err != nil || len(sigSrv) != ed25519.SignatureSize {
		return errors.New("invalid relay signature encoding")
	}
	if !ed25519.Verify(expectedRelayPub, serverSignPayload(ch.RelayNodeID, ch.Nonce, ekm), sigSrv) {
		return errors.New("relay ed25519 signature verification failed (possible MITM)")
	}

	sigCli := ed25519.Sign(exitPriv, clientSignPayload(exitNodeID, ch.RelayNodeID, ch.Nonce, ekm, epoch))
	ea := ExitAuth{
		Version:      ProtoVersion,
		ExitNodeID:   exitNodeID,
		Transport:    transport,
		PoolIndex:    poolIndex,
		SessionEpoch: epoch,
		SigExitB64:   base64.StdEncoding.EncodeToString(sigCli),
	}
	ab, err := json.Marshal(ea)
	if err != nil {
		return err
	}
	if err := writeJSONFrame(rw, ab); err != nil {
		return fmt.Errorf("write exit auth: %w", err)
	}

	rawResp, err := readJSONFrame(rw)
	if err != nil {
		return fmt.Errorf("read relay auth response: %w", err)
	}
	var resp RelayAuthResp
	if err := json.Unmarshal(rawResp, &resp); err != nil {
		return fmt.Errorf("decode relay auth response: %w", err)
	}
	if !resp.OK {
		return fmt.Errorf("relay rejected exit auth: %s", resp.Error)
	}
	return nil
}
