package relaytunnel

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"time"
)

const (
	// ALPN identifies the v6node Relay <-> Exit TLS 1.3 / QUIC protocol.
	ALPN = "v6node-relay/1"

	// ProtoVersion is the wire version for DIAL frames and handshakes.
	ProtoVersion = 1

	// Transport selection modes for Exit Node -> Relay Node.
	TransportAuto = "auto"
	TransportQUIC = "quic"
	TransportTCP  = "tcp"

	// Stream command opcodes inside an authenticated MuxSession.
	CmdDial byte = 0x01
	CmdPing byte = 0x02

	// DIAL response status codes returned by Exit Node to Relay Node.
	StatusOK              byte = 0x00
	StatusErrGeneric      byte = 0x01
	StatusErrSSRF         byte = 0x02
	StatusErrPort25       byte = 0x03
	StatusErrSlotNotFound byte = 0x04
	StatusErrDialFailed   byte = 0x05
	StatusErrOverloaded   byte = 0x06

	maxSlotIDLen = 128
	maxHostLen   = 512
	maxMsgLen    = 512
)

// DialRequest is sent by Relay Node to Exit Node over a fresh QUIC/yamux stream.
// Host is transmitted verbatim (domain name or IP literal) so DNS is NEVER resolved on the Relay.
type DialRequest struct {
	Cmd    byte
	SlotID string
	Host   string
	Port   uint16
}

// DialResponse is returned by Exit Node before switching the stream to raw bidirectional TCP relay.
type DialResponse struct {
	Status  byte
	Message string
}

// WriteDialRequest writes a compact binary DIAL/PING frame to w.
func WriteDialRequest(w io.Writer, req DialRequest) error {
	if len(req.SlotID) > maxSlotIDLen {
		return fmt.Errorf("slot_id too long (%d > %d)", len(req.SlotID), maxSlotIDLen)
	}
	if len(req.Host) > maxHostLen {
		return fmt.Errorf("host too long (%d > %d)", len(req.Host), maxHostLen)
	}
	buf := make([]byte, 0, 7+len(req.SlotID)+len(req.Host))
	buf = append(buf, ProtoVersion, req.Cmd, byte(len(req.SlotID)))
	buf = append(buf, req.SlotID...)
	var hl [2]byte
	binary.BigEndian.PutUint16(hl[:], uint16(len(req.Host)))
	buf = append(buf, hl[:]...)
	buf = append(buf, req.Host...)
	var pb [2]byte
	binary.BigEndian.PutUint16(pb[:], req.Port)
	buf = append(buf, pb[:]...)
	_, err := w.Write(buf)
	return err
}

// ReadDialRequest reads a binary DIAL/PING frame from r.
func ReadDialRequest(r io.Reader) (DialRequest, error) {
	var hdr [3]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return DialRequest{}, err
	}
	if hdr[0] != ProtoVersion {
		return DialRequest{}, fmt.Errorf("unsupported relay proto version %d", hdr[0])
	}
	cmd := hdr[1]
	slotLen := int(hdr[2])
	if slotLen > maxSlotIDLen {
		return DialRequest{}, errors.New("slot_id exceeds limit")
	}
	var slotID string
	if slotLen > 0 {
		sb := make([]byte, slotLen)
		if _, err := io.ReadFull(r, sb); err != nil {
			return DialRequest{}, err
		}
		slotID = string(sb)
	}
	var hl [2]byte
	if _, err := io.ReadFull(r, hl[:]); err != nil {
		return DialRequest{}, err
	}
	hostLen := int(binary.BigEndian.Uint16(hl[:]))
	if hostLen > maxHostLen {
		return DialRequest{}, errors.New("host exceeds limit")
	}
	var host string
	if hostLen > 0 {
		hb := make([]byte, hostLen)
		if _, err := io.ReadFull(r, hb); err != nil {
			return DialRequest{}, err
		}
		host = string(hb)
	}
	var pb [2]byte
	if _, err := io.ReadFull(r, pb[:]); err != nil {
		return DialRequest{}, err
	}
	return DialRequest{
		Cmd:    cmd,
		SlotID: slotID,
		Host:   host,
		Port:   binary.BigEndian.Uint16(pb[:]),
	}, nil
}

// WriteDialResponse writes a compact binary DIAL_RESP frame to w.
func WriteDialResponse(w io.Writer, status byte, msg string) error {
	if len(msg) > maxMsgLen {
		msg = msg[:maxMsgLen]
	}
	buf := make([]byte, 0, 4+len(msg))
	buf = append(buf, ProtoVersion, status)
	var ml [2]byte
	binary.BigEndian.PutUint16(ml[:], uint16(len(msg)))
	buf = append(buf, ml[:]...)
	buf = append(buf, msg...)
	_, err := w.Write(buf)
	return err
}

// ReadDialResponse reads a binary DIAL_RESP frame from r.
func ReadDialResponse(r io.Reader) (DialResponse, error) {
	var hdr [4]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return DialResponse{}, err
	}
	if hdr[0] != ProtoVersion {
		return DialResponse{}, fmt.Errorf("unsupported relay resp version %d", hdr[0])
	}
	msgLen := int(binary.BigEndian.Uint16(hdr[2:4]))
	if msgLen > maxMsgLen {
		return DialResponse{}, errors.New("response message exceeds limit")
	}
	var msg string
	if msgLen > 0 {
		mb := make([]byte, msgLen)
		if _, err := io.ReadFull(r, mb); err != nil {
			return DialResponse{}, err
		}
		msg = string(mb)
	}
	return DialResponse{
		Status:  hdr[1],
		Message: msg,
	}, nil
}

// DialError wraps a structured error returned by Exit Node during DIAL.
type DialError struct {
	Status  byte
	Message string
}

func (e *DialError) Error() string {
	if e.Message != "" {
		return e.Message
	}
	return fmt.Sprintf("exit dial failed (status=0x%02x)", e.Status)
}

// RelayChallenge is sent by Relay Node to Exit Node during mutual TLS 1.3 channel-bound authentication.
type RelayChallenge struct {
	Version     int    `json:"version"`
	RelayNodeID string `json:"relay_node_id"`
	Nonce       string `json:"nonce"`
	SigRelayB64 string `json:"sig_relay_b64"`
}

// ExitAuth is sent by Exit Node to prove ownership of its Hub-authorized Ed25519 key.
type ExitAuth struct {
	Version      int    `json:"version"`
	ExitNodeID   string `json:"exit_node_id"`
	Transport    string `json:"transport"` // quic | tcp
	PoolIndex    int    `json:"pool_index"`
	SessionEpoch int64  `json:"session_epoch"`
	SigExitB64   string `json:"sig_exit_b64"`
}

// RelayAuthResp concludes the mutual authentication handshake.
type RelayAuthResp struct {
	OK    bool   `json:"ok"`
	Error string `json:"error,omitempty"`
}

// writeJSONFrame writes a length-prefixed JSON frame (uint32 big-endian + JSON payload).
func writeJSONFrame(w io.Writer, b []byte) error {
	if len(b) > 64*1024 {
		return errors.New("handshake frame too large")
	}
	var l [4]byte
	binary.BigEndian.PutUint32(l[:], uint32(len(b)))
	if _, err := w.Write(l[:]); err != nil {
		return err
	}
	_, err := w.Write(b)
	return err
}

// readJSONFrame reads a length-prefixed JSON frame.
func readJSONFrame(r io.Reader) ([]byte, error) {
	var l [4]byte
	if _, err := io.ReadFull(r, l[:]); err != nil {
		return nil, err
	}
	n := binary.BigEndian.Uint32(l[:])
	if n == 0 || n > 64*1024 {
		return nil, fmt.Errorf("invalid handshake frame length %d", n)
	}
	buf := make([]byte, n)
	if _, err := io.ReadFull(r, buf); err != nil {
		return nil, err
	}
	return buf, nil
}

// setConnDeadline sets a read/write deadline if rw implements SetDeadline.
func setConnDeadline(rw any, t time.Time) {
	if c, ok := rw.(interface{ SetDeadline(time.Time) error }); ok {
		_ = c.SetDeadline(t)
	} else if c, ok := rw.(net.Conn); ok {
		_ = c.SetDeadline(t)
	}
}
