package db

import (
	"context"
	"database/sql"
	"fmt"

	"v6node/internal/model"
)

func applyMirrorPortMove(ctx context.Context, tx *sql.Tx, nodeID string, move model.ProxyPortMoved) error {
	p := move.Proxy
	if p.ID == "" || move.OldPort <= 0 || p.Port <= 0 || p.Port == move.OldPort {
		return fmt.Errorf("invalid proxy port move")
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM hub_node_proxies WHERE node_id = ? AND port = ? AND proxy_id = ?`, nodeID, move.OldPort, p.ID); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM quick_rotate_tokens WHERE node_id = ? AND port = ? AND proxy_id <> ?`, nodeID, p.Port, p.ID); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `UPDATE quick_rotate_tokens SET port = ?, proxy_id = ?
		WHERE node_id = ? AND port = ? AND (proxy_id = ? OR proxy_id = '')`, p.Port, p.ID, nodeID, move.OldPort, p.ID); err != nil {
		return err
	}
	return nil
}

// reconcileQuickRotatePorts handles a snapshot that skips one or more move
// events. Negating the old keys lets two linked proxies exchange ports.
func reconcileQuickRotatePorts(ctx context.Context, tx *sql.Tx, nodeID string) error {
	if _, err := tx.ExecContext(ctx, `DELETE FROM quick_rotate_tokens AS q WHERE q.node_id = ? AND q.proxy_id = '' AND (
		NOT EXISTS(SELECT 1 FROM hub_node_proxies p WHERE p.node_id = q.node_id AND p.port = q.port)
		OR EXISTS(SELECT 1 FROM hub_node_proxies p JOIN quick_rotate_tokens b
			ON b.node_id = p.node_id AND b.proxy_id <> '' AND b.proxy_id = p.proxy_id
			WHERE p.node_id = q.node_id AND p.port = q.port))`, nodeID); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM quick_rotate_tokens AS q WHERE q.node_id = ? AND q.proxy_id <> ''
		AND NOT EXISTS(SELECT 1 FROM hub_node_proxies p WHERE p.node_id = q.node_id AND p.proxy_id = q.proxy_id)`, nodeID); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `UPDATE quick_rotate_tokens SET port = -port WHERE node_id = ? AND proxy_id <> ''`, nodeID); err != nil {
		return err
	}
	_, err := tx.ExecContext(ctx, `UPDATE quick_rotate_tokens AS q SET
		port = CASE WHEN q.port > 0 THEN q.port ELSE (SELECT p.port FROM hub_node_proxies p
			WHERE p.node_id = q.node_id AND p.proxy_id = q.proxy_id) END,
		proxy_id = CASE WHEN q.proxy_id <> '' THEN q.proxy_id ELSE (SELECT p.proxy_id FROM hub_node_proxies p
			WHERE p.node_id = q.node_id AND p.port = q.port) END
		WHERE q.node_id = ?`, nodeID)
	return err
}

type FleetForwardSource struct {
	NodeID string
	Port   int
}

// ReserveFleetForward keeps the dependency visible even when a transport
// failure leaves the outcome of the VPN mutation unknown.
func (r *HubRepo) ReserveFleetForward(ctx context.Context, sourceNode string, sourcePort int, targetNode string, targetPort int) error {
	_, err := r.db.ExecContext(ctx, `INSERT INTO pending_fleet_forwards(source_node_id, source_port, target_node_id, target_port, source_proxy_id)
        VALUES(?, ?, ?, ?, COALESCE((SELECT proxy_id FROM hub_node_proxies WHERE node_id = ? AND port = ?), ''))
        ON CONFLICT DO UPDATE SET db_epoch = '', applied_rev = 0, source_proxy_id = excluded.source_proxy_id`,
		sourceNode, sourcePort, targetNode, targetPort, sourceNode, sourcePort)
	return err
}

func (r *HubRepo) RecordFleetForwardResult(ctx context.Context, sourceNode string, sourcePort int, proxyID, epoch string, rev int64) error {
	_, err := r.db.ExecContext(ctx, `UPDATE pending_fleet_forwards SET db_epoch = ?, applied_rev = ?
        WHERE source_node_id = ? AND ((source_proxy_id = '' AND source_port = ?) OR
            (source_proxy_id <> '' AND source_proxy_id = ?))`,
		epoch, rev, sourceNode, sourcePort, proxyID)
	return err
}

func (r *HubRepo) InboundFleetForwards(ctx context.Context, nodeID string, port int) ([]FleetForwardSource, error) {
	rows, err := r.db.QueryContext(ctx, `
		SELECT p.node_id, p.port FROM hub_node_proxies p JOIN nodes n ON n.id = p.node_id
		WHERE NOT n.revoked AND json_valid(p.forward_json)
			AND json_extract(p.forward_json, '$.kind') = 'fleet'
			AND json_extract(p.forward_json, '$.target_node_id') = ?
			AND json_extract(p.forward_json, '$.target_port') = ?
		UNION
		SELECT f.source_node_id, COALESCE(p.port, f.source_port) FROM pending_fleet_forwards f
            JOIN nodes n ON n.id = f.source_node_id
            LEFT JOIN hub_node_proxies p ON p.node_id = f.source_node_id AND p.proxy_id = f.source_proxy_id AND f.source_proxy_id <> ''
        WHERE NOT n.revoked AND f.target_node_id = ? AND f.target_port = ?
            AND (f.source_proxy_id = '' OR p.port IS NOT NULL)
			AND (f.applied_rev = 0 OR n.db_epoch <> f.db_epoch OR n.last_applied_rev < f.applied_rev)
		ORDER BY 1, 2`, nodeID, port, nodeID, port)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var sources []FleetForwardSource
	for rows.Next() {
		var src FleetForwardSource
		if err := rows.Scan(&src.NodeID, &src.Port); err != nil {
			return nil, err
		}
		sources = append(sources, src)
	}
	return sources, rows.Err()
}

func (r *HubRepo) ClearAppliedFleetForwardReservations(ctx context.Context, nodeID, epoch string, rev int64) error {
	_, err := r.db.ExecContext(ctx, `DELETE FROM pending_fleet_forwards
		WHERE source_node_id = ? AND db_epoch = ? AND applied_rev > 0 AND applied_rev <= ?`, nodeID, epoch, rev)
	return err
}

func deleteProxyHubDependencies(ctx context.Context, tx *sql.Tx, nodeID string, port int) error {
	if _, err := tx.ExecContext(ctx, `DELETE FROM quick_rotate_tokens WHERE node_id = ? AND port = ?`, nodeID, port); err != nil {
		return err
	}
	_, err := tx.ExecContext(ctx, `DELETE FROM pending_fleet_forwards AS f
		WHERE f.source_node_id = ? AND ((f.source_port = ? AND f.source_proxy_id = '')
			OR (f.source_proxy_id <> '' AND NOT EXISTS(SELECT 1 FROM hub_node_proxies p
				WHERE p.node_id = f.source_node_id AND p.proxy_id = f.source_proxy_id)))`, nodeID, port)
	return err
}

func (r *HubRepo) ExitsWithPendingPortBindings(ctx context.Context) ([]string, error) {
	rows, err := r.db.QueryContext(ctx, `SELECT DISTINCT exit_node_id FROM exit_port_bindings`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var ids []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return nil, err
		}
		ids = append(ids, id)
	}
	return ids, rows.Err()
}

func (r *HubRepo) PendingExitPortBindings(ctx context.Context, exitID string) (map[string]int, error) {
	rows, err := r.db.QueryContext(ctx, `SELECT slot_id, port FROM exit_port_bindings WHERE exit_node_id = ? LIMIT 250`, exitID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	bindings := make(map[string]int)
	for rows.Next() {
		var slotID string
		var port int
		if err := rows.Scan(&slotID, &port); err != nil {
			return nil, err
		}
		bindings[slotID] = port
	}
	return bindings, rows.Err()
}

func (r *HubRepo) AckExitPortBindings(ctx context.Context, exitID string, bindings map[string]int) error {
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	for slotID, port := range bindings {
		if _, err := tx.ExecContext(ctx, `DELETE FROM exit_port_bindings WHERE exit_node_id = ? AND slot_id = ? AND port = ?`, exitID, slotID, port); err != nil {
			return err
		}
	}
	return tx.Commit()
}
