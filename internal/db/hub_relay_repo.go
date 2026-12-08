package db

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strings"
	"time"

	"github.com/google/uuid"

	"v6node/internal/model"
)

// UpdateNodeExitMaxConns persists the maximum simultaneous connection cap for a NAT Exit Node (0 = unlimited).
func (r *HubRepo) UpdateNodeExitMaxConns(ctx context.Context, nodeID string, maxConns int) error {
	if maxConns < 0 {
		maxConns = 0
	}
	_, err := r.db.ExecContext(ctx,
		`UPDATE nodes SET exit_max_conns = ?, updated_at = ? WHERE id = ?`,
		maxConns, time.Now().UTC().Format(time.RFC3339Nano), nodeID,
	)
	return err
}

// UpdateNodeRelayMeta persists the advertised Dual-Stack QUIC/TCP relay_public_addr for a Relay Node.
func (r *HubRepo) UpdateNodeRelayMeta(ctx context.Context, nodeID, relayPublicAddr string) error {
	if strings.TrimSpace(relayPublicAddr) == "" {
		return nil
	}
	_, err := r.db.ExecContext(ctx,
		`UPDATE nodes SET relay_public_addr = ?, updated_at = ? WHERE id = ?`,
		strings.TrimSpace(relayPublicAddr), time.Now().UTC().Format(time.RFC3339Nano), nodeID,
	)
	return err
}

// UpdateNodeExitCapabilities persists OS & verified IPv4/IPv6 multi-address capabilities for a NAT Exit Node.
func (r *HubRepo) UpdateNodeExitCapabilities(ctx context.Context, nodeID, osType, arch, ipv6Subnet, ipv6Base string, v4Ready, v6BaseReady, v6MultiReady bool, reason string) error {
	_, err := r.db.ExecContext(ctx, `
		UPDATE nodes SET
			os_type = COALESCE(NULLIF(?, ''), os_type),
			arch = COALESCE(NULLIF(?, ''), arch),
			ipv6_subnet = CASE WHEN ? != '' THEN ? ELSE ipv6_subnet END,
			ipv6_base = CASE WHEN ? != '' THEN ? ELSE ipv6_base END,
			ipv4_ready = ?,
			ipv6_base_ready = ?,
			ipv6_multi_ready = ?,
			ipv6_multi_reason = ?,
			updated_at = ?
		WHERE id = ?
	`, osType, arch, ipv6Subnet, ipv6Subnet, ipv6Base, ipv6Base,
		boolInt(v4Ready), boolInt(v6BaseReady), boolInt(v6MultiReady), reason,
		time.Now().UTC().Format(time.RFC3339Nano), nodeID,
	)
	return err
}

// AttachExitToRelay links an Exit Node to a Relay Node (idempotent).
func (r *HubRepo) AttachExitToRelay(ctx context.Context, relayNodeID, exitNodeID string) (*model.RelayAttachment, error) {
	relayNode, err := r.GetNode(ctx, relayNodeID)
	if err != nil || relayNode == nil {
		return nil, errors.New("không tìm thấy Relay Node")
	}
	if relayNode.NodeKind != model.NodeKindRelay {
		return nil, fmt.Errorf("node %q không phải loại Relay Node (hiện là %s)", relayNode.Name, relayNode.NodeKind)
	}
	exitNode, err := r.GetNode(ctx, exitNodeID)
	if err != nil || exitNode == nil {
		return nil, errors.New("không tìm thấy NAT Exit Node")
	}
	if exitNode.NodeKind != model.NodeKindExit {
		return nil, fmt.Errorf("node %q không phải loại NAT Exit Node (hiện là %s)", exitNode.Name, exitNode.NodeKind)
	}

	now := time.Now().UTC()
	id := "att_" + strings.ReplaceAll(uuid.NewString(), "-", "")[:12]
	_, err = r.db.ExecContext(ctx, `
		INSERT INTO relay_attachments(id, relay_node_id, exit_node_id, created_at)
		VALUES(?, ?, ?, ?)
		ON CONFLICT(relay_node_id, exit_node_id) DO NOTHING
	`, id, relayNodeID, exitNodeID, now.Format(time.RFC3339Nano))
	if err != nil {
		return nil, err
	}
	list, err := r.ListRelayAttachments(ctx, relayNodeID, exitNodeID)
	if err != nil || len(list) == 0 {
		return nil, err
	}
	return &list[0], nil
}

// DetachExitFromRelay removes the link between an Exit Node and a Relay Node.
func (r *HubRepo) DetachExitFromRelay(ctx context.Context, relayNodeID, exitNodeID string) error {
	_, err := r.db.ExecContext(ctx,
		`DELETE FROM relay_attachments WHERE relay_node_id = ? AND exit_node_id = ?`,
		relayNodeID, exitNodeID,
	)
	return err
}

// ListRelayAttachments returns Relay <-> Exit attachments, optionally filtered by relayNodeID and/or exitNodeID.
func (r *HubRepo) ListRelayAttachments(ctx context.Context, relayNodeID, exitNodeID string) ([]model.RelayAttachment, error) {
	var where []string
	var args []any
	if relayNodeID != "" {
		where = append(where, "a.relay_node_id = ?")
		args = append(args, relayNodeID)
	}
	if exitNodeID != "" {
		where = append(where, "a.exit_node_id = ?")
		args = append(args, exitNodeID)
	}
	q := `
		SELECT a.id, a.relay_node_id, r.name, r.relay_public_addr, r.ipv4_public, r.fqdn,
		       a.exit_node_id, e.name, e.exit_max_conns, e.tags_json, e.ipv6_multi_ready, a.created_at
		FROM relay_attachments a
		JOIN nodes r ON r.id = a.relay_node_id
		JOIN nodes e ON e.id = a.exit_node_id
	`
	if len(where) > 0 {
		q += " WHERE " + strings.Join(where, " AND ")
	}
	q += " ORDER BY a.created_at ASC"

	rows, err := r.db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []model.RelayAttachment
	for rows.Next() {
		var a model.RelayAttachment
		var rPubAddr, rIPv4, rFQDN, tagsJSON, created string
		var v6Multi int
		if err := rows.Scan(&a.ID, &a.RelayNodeID, &a.RelayNodeName, &rPubAddr, &rIPv4, &rFQDN, &a.ExitNodeID, &a.ExitNodeName, &a.MaxConns, &tagsJSON, &v6Multi, &created); err != nil {
			return nil, err
		}
		a.IPv6MultiReady = v6Multi != 0
		if tagsJSON != "" {
			_ = json.Unmarshal([]byte(tagsJSON), &a.Tags)
		}
		a.RelayPublicAddr = resolveRelayPublicAddr(rPubAddr, rIPv4, rFQDN)
		a.CreatedAt, _ = time.Parse(time.RFC3339Nano, created)
		out = append(out, a)
	}
	return out, rows.Err()
}

// ListAuthorizedExitsForRelay builds the peer allowlist & routing metadata pushed from Hub to a Relay Node.
func (r *HubRepo) ListAuthorizedExitsForRelay(ctx context.Context, relayNodeID string) ([]model.RelayPeerSyncItem, error) {
	rows, err := r.db.QueryContext(ctx, `
		SELECT e.id, e.public_key_b64, e.name, e.tags_json, e.ipv6_multi_ready, e.ipv4_public, e.exit_max_conns
		FROM relay_attachments a
		JOIN nodes e ON e.id = a.exit_node_id
		WHERE a.relay_node_id = ? AND e.revoked = 0
		ORDER BY e.id ASC
	`, relayNodeID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []model.RelayPeerSyncItem
	for rows.Next() {
		var item model.RelayPeerSyncItem
		var tagsJSON string
		var v6Ready int
		if err := rows.Scan(&item.ExitNodeID, &item.PublicKeyB64, &item.Name, &tagsJSON, &v6Ready, &item.IPv4Public, &item.MaxConns); err != nil {
			return nil, err
		}
		item.IPv6MultiReady = v6Ready != 0
		if tagsJSON != "" {
			_ = json.Unmarshal([]byte(tagsJSON), &item.Tags)
		}
		out = append(out, item)
	}
	return out, rows.Err()
}

// ListAssignedRelaysForExit builds the Relay target list pushed from Hub to a NAT Exit Node.
func (r *HubRepo) ListAssignedRelaysForExit(ctx context.Context, exitNodeID string) ([]model.ExitRelaySyncItem, error) {
	rows, err := r.db.QueryContext(ctx, `
		SELECT r.id, r.relay_public_addr, r.ipv4_public, r.fqdn, r.public_key_b64, r.name
		FROM relay_attachments a
		JOIN nodes r ON r.id = a.relay_node_id
		WHERE a.exit_node_id = ? AND r.revoked = 0
		ORDER BY a.created_at ASC
	`, exitNodeID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []model.ExitRelaySyncItem
	for rows.Next() {
		var item model.ExitRelaySyncItem
		var rPubAddr, rIPv4, rFQDN string
		if err := rows.Scan(&item.RelayNodeID, &rPubAddr, &rIPv4, &rFQDN, &item.RelayPubKeyB64, &item.RelayName); err != nil {
			return nil, err
		}
		item.RelayAddr = resolveRelayPublicAddr(rPubAddr, rIPv4, rFQDN)
		if item.RelayAddr != "" {
			out = append(out, item)
		}
	}
	return out, rows.Err()
}

func isNonPublicRelayHost(host string) bool {
	host = strings.TrimSpace(host)
	if host == "" || host == "0.0.0.0" || host == "::" || strings.EqualFold(host, "localhost") {
		return true
	}
	ip, err := netip.ParseAddr(host)
	if err != nil {
		// Hostname/FQDN -> considered public
		return false
	}
	ip = ip.Unmap()
	return ip.IsUnspecified() || ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast()
}

func resolveRelayPublicAddr(relayPubAddr, ipv4Pub, fqdn string) string {
	relayPubAddr = strings.TrimSpace(relayPubAddr)
	fqdn = strings.TrimSpace(fqdn)
	ipv4Pub = strings.TrimSpace(ipv4Pub)

	port := "8443"
	if relayPubAddr != "" {
		host, p, err := net.SplitHostPort(relayPubAddr)
		if err == nil {
			if p != "" {
				port = p
			}
			if !isNonPublicRelayHost(host) {
				return relayPubAddr
			}
			// Self-heal loopback/unspecified/private relay_public_addr when Relay has a real public IPv4 or FQDN!
			if fqdn != "" {
				return net.JoinHostPort(fqdn, port)
			}
			if ipv4Pub != "" && !isNonPublicRelayHost(ipv4Pub) {
				return net.JoinHostPort(ipv4Pub, port)
			}
			// Preserve loopback addr in local E2E tests when observed IP is also loopback
			if host != "" && host != "0.0.0.0" && host != "::" {
				return relayPubAddr
			}
			if ipv4Pub != "" {
				return net.JoinHostPort(ipv4Pub, port)
			}
		}
		return relayPubAddr
	}
	if fqdn != "" {
		return net.JoinHostPort(fqdn, port)
	}
	if ipv4Pub != "" {
		return net.JoinHostPort(ipv4Pub, port)
	}
	return ""
}

// AddPendingExitCleanups records deleted Relay proxy slot_ids when the Exit Node is offline
// so they are deleted cleanly from the PC's NIC as soon as the Exit Node reconnects.
func (r *HubRepo) AddPendingExitCleanups(ctx context.Context, exitNodeID string, slotIDs []string) error {
	if exitNodeID == "" || len(slotIDs) == 0 {
		return nil
	}
	now := time.Now().UTC().Format(time.RFC3339Nano)
	for _, id := range slotIDs {
		if id == "" {
			continue
		}
		_, _ = r.db.ExecContext(ctx,
			`INSERT OR IGNORE INTO exit_pending_cleanups(exit_node_id, slot_id, created_at) VALUES(?, ?, ?)`,
			exitNodeID, id, now,
		)
	}
	return nil
}

// ListPendingExitCleanups returns queued slot_ids pending cleanup on exitNodeID.
func (r *HubRepo) ListPendingExitCleanups(ctx context.Context, exitNodeID string) ([]string, error) {
	rows, err := r.db.QueryContext(ctx, `SELECT slot_id FROM exit_pending_cleanups WHERE exit_node_id = ?`, exitNodeID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []string
	for rows.Next() {
		var id string
		if rows.Scan(&id) == nil {
			out = append(out, id)
		}
	}
	return out, rows.Err()
}

// DeletePendingExitCleanups clears completed pending cleanups after Exit Node acknowledges deletion.
func (r *HubRepo) DeletePendingExitCleanups(ctx context.Context, exitNodeID string, slotIDs []string) error {
	for _, id := range slotIDs {
		_, _ = r.db.ExecContext(ctx, `DELETE FROM exit_pending_cleanups WHERE exit_node_id = ? AND slot_id = ?`, exitNodeID, id)
	}
	return nil
}

// UpdateMirrorSlotEgress updates mirrored egress_ip / generation in hub_node_proxies when an Exit slot rotates or rebinds prefix.
func (r *HubRepo) UpdateMirrorSlotEgress(ctx context.Context, updates []model.RelayExitSlotSync) error {
	if len(updates) == 0 {
		return nil
	}
	now := time.Now().UTC().Format(time.RFC3339Nano)
	for _, u := range updates {
		if u.SlotID == "" {
			continue
		}
		_, err := r.db.ExecContext(ctx, `
			UPDATE hub_node_proxies SET
				egress_ip = ?,
				egress_family = COALESCE(NULLIF(?, ''), egress_family),
				ipv4_fallback = ?,
				generation = CASE WHEN ? > generation THEN ? ELSE generation END,
				last_rotated_at = ?,
				updated_at = ?
			WHERE relay_exit_slot_id = ?
		`, u.EgressIP, u.EgressFamily, boolInt(u.IPv4Fallback), u.Generation, u.Generation, now, now, u.SlotID)
		if err != nil {
			return err
		}
	}
	return nil
}
