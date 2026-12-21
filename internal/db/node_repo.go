package db

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"time"

	"github.com/google/uuid"

	"v6node/internal/auth"
	"v6node/internal/model"
)

const nodeInitSQL = `
CREATE TABLE IF NOT EXISTS node_meta (
	key TEXT PRIMARY KEY,
	value TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS proxies (
	port INTEGER PRIMARY KEY,
	backend TEXT NOT NULL DEFAULT 'native',
	protocol TEXT NOT NULL DEFAULT 'socks5',
	username TEXT NOT NULL DEFAULT '',
	password TEXT NOT NULL DEFAULT '',
	egress_ip TEXT NOT NULL DEFAULT '',
	egress_family TEXT NOT NULL DEFAULT 'ipv6',
	ipv4_fallback INTEGER NOT NULL DEFAULT 1,
	shared_base INTEGER NOT NULL DEFAULT 0,
	enabled INTEGER NOT NULL DEFAULT 1,
	auto_rotate_min INTEGER NOT NULL DEFAULT 0,
	generation INTEGER NOT NULL DEFAULT 1,
	note TEXT NOT NULL DEFAULT '',
	vpn_lease_id TEXT NOT NULL DEFAULT '',
	vpn_provider TEXT NOT NULL DEFAULT '',
	vpn_location TEXT NOT NULL DEFAULT '',
	vpn_server_ip TEXT NOT NULL DEFAULT '',
	last_rotated_at TEXT,
	created_at TEXT NOT NULL,
	updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS vpn_leases (
	id TEXT PRIMARY KEY,
	account_id TEXT NOT NULL,
	account_name TEXT NOT NULL DEFAULT '',
	provider TEXT NOT NULL,
	seat_budget INTEGER NOT NULL DEFAULT 1,
	partition_index INTEGER NOT NULL DEFAULT 0,
	partition_total INTEGER NOT NULL DEFAULT 1,
	rev INTEGER NOT NULL DEFAULT 1,
	owner TEXT NOT NULL DEFAULT 'hub',
	meta_json TEXT NOT NULL DEFAULT '{}',
	derived_secret_enc TEXT NOT NULL DEFAULT '',
	created_at TEXT NOT NULL,
	updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS vpn_server_health (
	account_id TEXT NOT NULL,
	server_ip TEXT NOT NULL,
	status TEXT NOT NULL,
	reason TEXT NOT NULL DEFAULT '',
	expires_at TEXT NOT NULL,
	PRIMARY KEY (account_id, server_ip)
);

CREATE TABLE IF NOT EXISTS managed_addrs (
	ip TEXT PRIMARY KEY,
	port INTEGER NOT NULL DEFAULT 0,
	state TEXT NOT NULL,
	delete_at TEXT,
	created_at TEXT NOT NULL,
	updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS port_credentials_history (
	port INTEGER PRIMARY KEY,
	username TEXT NOT NULL,
	password TEXT NOT NULL,
	updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS rotation_logs (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	port INTEGER NOT NULL,
	old_ip TEXT NOT NULL,
	new_ip TEXT NOT NULL,
	reason TEXT NOT NULL DEFAULT '',
	created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_rotation_logs_port_created ON rotation_logs(port, created_at);
CREATE INDEX IF NOT EXISTS idx_rotation_logs_created ON rotation_logs(created_at);

CREATE TABLE IF NOT EXISTS outbox (
	rev INTEGER PRIMARY KEY,
	db_epoch TEXT NOT NULL,
	event_type TEXT NOT NULL,
	payload TEXT NOT NULL,
	created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS audit_logs (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	actor TEXT NOT NULL,
	action TEXT NOT NULL,
	detail TEXT NOT NULL,
	created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS authorized_exits (
	exit_node_id TEXT PRIMARY KEY,
	public_key_b64 TEXT NOT NULL,
	name TEXT NOT NULL DEFAULT '',
	updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS assigned_relays (
	relay_node_id TEXT PRIMARY KEY,
	relay_addr TEXT NOT NULL,
	relay_pubkey_b64 TEXT NOT NULL,
	relay_name TEXT NOT NULL DEFAULT '',
	updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS exit_slots (
	slot_id TEXT PRIMARY KEY,
	relay_node_id TEXT NOT NULL DEFAULT '',
	relay_port INTEGER NOT NULL DEFAULT 0,
	egress_ip TEXT NOT NULL DEFAULT '',
	egress_family TEXT NOT NULL DEFAULT 'ipv4',
	ipv4_fallback INTEGER NOT NULL DEFAULT 1,
	shared_base INTEGER NOT NULL DEFAULT 0,
	auto_rotate_min INTEGER NOT NULL DEFAULT 0,
	generation INTEGER NOT NULL DEFAULT 1,
	last_rotated_at TEXT,
	created_at TEXT NOT NULL,
	updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS port_forward_overrides (
	port INTEGER PRIMARY KEY,
	kind TEXT NOT NULL,
	label TEXT NOT NULL DEFAULT '',
	target_node_id TEXT NOT NULL DEFAULT '',
	target_port INTEGER NOT NULL DEFAULT 0,
	scheme TEXT NOT NULL,
	addr TEXT NOT NULL,
	creds_enc TEXT NOT NULL DEFAULT '',
	allow_loopback INTEGER NOT NULL DEFAULT 0,
	expires_at TEXT,
	created_at TEXT NOT NULL,
	updated_at TEXT NOT NULL
);
`

// NodeRepo manages all SQLite state for a VPS Node.
type NodeRepo struct {
	db      *sql.DB
	dbEpoch string
	cipher  *auth.CipherBox
}

// OpenNodeRepo opens and migrates the Node SQLite database.
func OpenNodeRepo(path string) (*NodeRepo, error) {
	sqldb, err := OpenSQLite(path)
	if err != nil {
		return nil, err
	}
	if _, err := sqldb.Exec(nodeInitSQL); err != nil {
		_ = sqldb.Close()
		return nil, fmt.Errorf("migrate node db: %w", err)
	}
	if err := EnsureColumns(sqldb, "proxies", []struct{ Name, Def string }{
		{"proxy_id", "TEXT NOT NULL DEFAULT ''"},
		{"legacy_relay_port", "INTEGER NOT NULL DEFAULT 0"},
		{"backend", "TEXT NOT NULL DEFAULT 'native'"},
		{"vpn_lease_id", "TEXT NOT NULL DEFAULT ''"},
		{"vpn_provider", "TEXT NOT NULL DEFAULT ''"},
		{"vpn_location", "TEXT NOT NULL DEFAULT ''"},
		{"vpn_server_ip", "TEXT NOT NULL DEFAULT ''"},
		{"vpn_rotate_scope", "TEXT NOT NULL DEFAULT ''"},
		{"vpn_rotate_pool_json", "TEXT NOT NULL DEFAULT ''"},
		{"idle_disconnect_min", "INTEGER NOT NULL DEFAULT 0"},
		{"relay_exit_node_id", "TEXT NOT NULL DEFAULT ''"},
		{"relay_exit_slot_id", "TEXT NOT NULL DEFAULT ''"},
		{"relay_strategy", "TEXT NOT NULL DEFAULT ''"},
		{"relay_pool_scope", "TEXT NOT NULL DEFAULT ''"},
		{"relay_exit_pool_json", "TEXT NOT NULL DEFAULT ''"},
		{"relay_tag_filter_json", "TEXT NOT NULL DEFAULT ''"},
		{"relay_failback_mode", "TEXT NOT NULL DEFAULT ''"},
		{"relay_rotate_mode", "TEXT NOT NULL DEFAULT ''"},
		{"forward_json", "TEXT NOT NULL DEFAULT ''"},
		{"expires_at", "TEXT"},
		{"bandwidth_limit_bytes", "INTEGER NOT NULL DEFAULT 0"},
		{"bandwidth_used_bytes", "INTEGER NOT NULL DEFAULT 0"},
		{"speed_limit_kbps", "INTEGER NOT NULL DEFAULT 0"},
		{"ip_whitelist_json", "TEXT NOT NULL DEFAULT ''"},
		{"auth_mode", "TEXT NOT NULL DEFAULT 'userpass'"},
		{"disable_reason", "TEXT NOT NULL DEFAULT ''"},
	}); err != nil {
		_ = sqldb.Close()
		return nil, fmt.Errorf("migrate node proxies columns: %w", err)
	}
	if err := EnsureColumns(sqldb, "authorized_exits", []struct{ Name, Def string }{
		{"tags_json", "TEXT NOT NULL DEFAULT '[]'"},
		{"ipv6_multi_ready", "INTEGER NOT NULL DEFAULT 0"},
		{"ipv4_public", "TEXT NOT NULL DEFAULT ''"},
		{"max_conns", "INTEGER NOT NULL DEFAULT 0"},
	}); err != nil {
		_ = sqldb.Close()
		return nil, fmt.Errorf("migrate authorized_exits columns: %w", err)
	}
	r := &NodeRepo{db: sqldb}
	epoch, err := r.ensureMeta(context.Background(), "db_epoch", uuid.NewString())
	if err != nil {
		_ = sqldb.Close()
		return nil, err
	}
	r.dbEpoch = epoch
	if _, err := r.ensureMeta(context.Background(), "rev", "0"); err != nil {
		_ = sqldb.Close()
		return nil, err
	}
	if err := r.migrateProxyIDs(context.Background()); err != nil {
		_ = sqldb.Close()
		return nil, fmt.Errorf("migrate proxy identities: %w", err)
	}
	return r, nil
}

// SetCipher configures AES-256-GCM encryption for stored VPN lease derived secrets.
func (r *NodeRepo) SetCipher(box *auth.CipherBox) { r.cipher = box }

func (r *NodeRepo) DB() *sql.DB     { return r.db }
func (r *NodeRepo) DBEpoch() string { return r.dbEpoch }
func (r *NodeRepo) Close() error    { return r.db.Close() }

func (r *NodeRepo) ensureMeta(ctx context.Context, key, defaultVal string) (string, error) {
	var val string
	err := r.db.QueryRowContext(ctx, `SELECT value FROM node_meta WHERE key = ?`, key).Scan(&val)
	if err == nil {
		return val, nil
	}
	if !errors.Is(err, sql.ErrNoRows) {
		return "", err
	}
	_, err = r.db.ExecContext(ctx, `INSERT INTO node_meta(key, value) VALUES(?, ?)`, key, defaultVal)
	return defaultVal, err
}

func (r *NodeRepo) GetMeta(ctx context.Context, key string) (string, error) {
	var val string
	err := r.db.QueryRowContext(ctx, `SELECT value FROM node_meta WHERE key = ?`, key).Scan(&val)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	return val, err
}

func (r *NodeRepo) SetMeta(ctx context.Context, key, val string) error {
	_, err := r.db.ExecContext(ctx,
		`INSERT INTO node_meta(key, value) VALUES(?, ?) ON CONFLICT(key) DO UPDATE SET value=excluded.value`,
		key, val,
	)
	return err
}

func (r *NodeRepo) CurrentRev(ctx context.Context) (int64, error) {
	v, err := r.GetMeta(ctx, "rev")
	if err != nil || v == "" {
		return 0, err
	}
	return strconv.ParseInt(v, 10, 64)
}

func (r *NodeRepo) nextRevTx(ctx context.Context, tx *sql.Tx) (int64, error) {
	var s string
	if err := tx.QueryRowContext(ctx, `SELECT value FROM node_meta WHERE key = 'rev'`).Scan(&s); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			s = "0"
		} else {
			return 0, err
		}
	}
	cur, _ := strconv.ParseInt(s, 10, 64)
	next := cur + 1
	_, err := tx.ExecContext(ctx,
		`INSERT INTO node_meta(key, value) VALUES('rev', ?) ON CONFLICT(key) DO UPDATE SET value=excluded.value`,
		strconv.FormatInt(next, 10),
	)
	return next, err
}

func (r *NodeRepo) appendOutboxTx(ctx context.Context, tx *sql.Tx, eventType string, payload any) (int64, error) {
	rev, err := r.nextRevTx(ctx, tx)
	if err != nil {
		return 0, err
	}
	b, err := json.Marshal(payload)
	if err != nil {
		return 0, err
	}
	_, err = tx.ExecContext(ctx,
		`INSERT INTO outbox(rev, db_epoch, event_type, payload, created_at) VALUES(?, ?, ?, ?, ?)`,
		rev, r.dbEpoch, eventType, string(b), time.Now().UTC().Format(time.RFC3339Nano),
	)
	return rev, err
}

// UpsertProxy writes a proxy, updates Credential Vault, and appends an outbox event in one TX.
func (r *NodeRepo) UpsertProxy(ctx context.Context, p model.Proxy) (int64, error) {
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()

	now := time.Now().UTC()
	if p.CreatedAt.IsZero() {
		p.CreatedAt = now
	}
	p.UpdatedAt = now
	if p.Generation <= 0 {
		p.Generation = 1
	}

	if err := upsertProxyTx(ctx, tx, &p); err != nil {
		return 0, err
	}
	rev, err := r.appendOutboxTx(ctx, tx, model.EventProxyUpsert, p)
	if err != nil {
		return 0, err
	}
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	return rev, nil
}

// UpsertProxiesBatch writes multiple proxies and their outbox events in a single atomic SQLite TX.
func (r *NodeRepo) UpsertProxiesBatch(ctx context.Context, proxies []model.Proxy) (int64, error) {
	if len(proxies) == 0 {
		return r.CurrentRev(ctx)
	}
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()

	now := time.Now().UTC()
	var lastRev int64
	for i := range proxies {
		if proxies[i].CreatedAt.IsZero() {
			proxies[i].CreatedAt = now
		}
		proxies[i].UpdatedAt = now
		if proxies[i].Generation <= 0 {
			proxies[i].Generation = 1
		}
		if err := upsertProxyTx(ctx, tx, &proxies[i]); err != nil {
			return 0, err
		}
		lastRev, err = r.appendOutboxTx(ctx, tx, model.EventProxyUpsert, proxies[i])
		if err != nil {
			return 0, err
		}
	}
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	return lastRev, nil
}

func upsertProxyTx(ctx context.Context, tx *sql.Tx, p *model.Proxy) error {
	if p.ID == "" {
		err := tx.QueryRowContext(ctx, `SELECT proxy_id FROM proxies WHERE port = ?`, p.Port).Scan(&p.ID)
		if err != nil && !errors.Is(err, sql.ErrNoRows) {
			return err
		}
		if p.ID == "" {
			p.ID = uuid.NewString()
		}
	}
	var lastRot any
	if p.LastRotatedAt != nil {
		lastRot = p.LastRotatedAt.UTC().Format(time.RFC3339Nano)
	}
	backend := p.Backend
	if backend == "" {
		backend = model.BackendNative
	}
	poolJSON := ""
	if len(p.VPNRotatePool) > 0 {
		if b, merr := json.Marshal(p.VPNRotatePool); merr == nil {
			poolJSON = string(b)
		}
	}
	relayPoolJSON := ""
	if len(p.RelayExitPool) > 0 {
		if b, merr := json.Marshal(p.RelayExitPool); merr == nil {
			relayPoolJSON = string(b)
		}
	}
	relayTagJSON := ""
	if len(p.RelayTagFilter) > 0 {
		if b, merr := json.Marshal(p.RelayTagFilter); merr == nil {
			relayTagJSON = string(b)
		}
	}
	forwardJSON := ""
	if p.ForwardTarget != nil {
		if b, merr := json.Marshal(p.ForwardTarget); merr == nil {
			forwardJSON = string(b)
		}
	}
	var expiresAt any
	if p.ExpiresAt != nil && !p.ExpiresAt.IsZero() {
		expiresAt = p.ExpiresAt.UTC().Format(time.RFC3339Nano)
	}
	wlJSON := ""
	if len(p.IPWhitelist) > 0 {
		if b, merr := json.Marshal(p.IPWhitelist); merr == nil {
			wlJSON = string(b)
		}
	}
	authMode := model.NormalizeAuthMode(p.AuthMode)
	res, err := tx.ExecContext(ctx, `
		INSERT INTO proxies(
			port, backend, protocol, username, password, egress_ip, egress_family,
			proxy_id, legacy_relay_port,
			ipv4_fallback, shared_base, enabled, auto_rotate_min, idle_disconnect_min, generation,
			note, vpn_lease_id, vpn_provider, vpn_location, vpn_server_ip,
			vpn_rotate_scope, vpn_rotate_pool_json, forward_json,
			relay_exit_node_id, relay_exit_slot_id,
			relay_strategy, relay_pool_scope, relay_exit_pool_json, relay_tag_filter_json,
			relay_failback_mode, relay_rotate_mode,
			expires_at, bandwidth_limit_bytes, bandwidth_used_bytes, speed_limit_kbps,
			ip_whitelist_json, auth_mode, disable_reason,
			last_rotated_at, created_at, updated_at
		) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(port) DO UPDATE SET
			proxy_id=excluded.proxy_id,
			legacy_relay_port=excluded.legacy_relay_port,
			backend=excluded.backend,
			protocol=excluded.protocol,
			username=excluded.username,
			password=excluded.password,
			egress_ip=excluded.egress_ip,
			egress_family=excluded.egress_family,
			ipv4_fallback=excluded.ipv4_fallback,
			shared_base=excluded.shared_base,
			enabled=excluded.enabled,
			auto_rotate_min=excluded.auto_rotate_min,
			idle_disconnect_min=excluded.idle_disconnect_min,
			generation=excluded.generation,
			note=excluded.note,
			vpn_lease_id=excluded.vpn_lease_id,
			vpn_provider=excluded.vpn_provider,
			vpn_location=excluded.vpn_location,
			vpn_server_ip=excluded.vpn_server_ip,
			vpn_rotate_scope=excluded.vpn_rotate_scope,
			vpn_rotate_pool_json=excluded.vpn_rotate_pool_json,
			forward_json=excluded.forward_json,
			relay_exit_node_id=excluded.relay_exit_node_id,
			relay_exit_slot_id=excluded.relay_exit_slot_id,
			relay_strategy=excluded.relay_strategy,
			relay_pool_scope=excluded.relay_pool_scope,
			relay_exit_pool_json=excluded.relay_exit_pool_json,
			relay_tag_filter_json=excluded.relay_tag_filter_json,
			relay_failback_mode=excluded.relay_failback_mode,
			relay_rotate_mode=excluded.relay_rotate_mode,
			expires_at=excluded.expires_at,
			bandwidth_limit_bytes=excluded.bandwidth_limit_bytes,
			bandwidth_used_bytes=excluded.bandwidth_used_bytes,
			speed_limit_kbps=excluded.speed_limit_kbps,
			ip_whitelist_json=excluded.ip_whitelist_json,
			auth_mode=excluded.auth_mode,
			disable_reason=excluded.disable_reason,
			last_rotated_at=excluded.last_rotated_at,
			updated_at=excluded.updated_at
		WHERE proxies.proxy_id = excluded.proxy_id OR proxies.proxy_id = ''
	`,
		p.Port, backend, p.Protocol, p.Username, p.Password, p.EgressIP, p.EgressFamily,
		p.ID, p.LegacyRelayPort,
		boolInt(p.IPv4Fallback), boolInt(p.SharedBase), boolInt(p.Enabled),
		p.AutoRotateMin, p.IdleDisconnectMin, p.Generation, p.Note,
		p.VPNLeaseID, p.VPNProvider, p.VPNLocation, p.VPNServerIP,
		p.VPNRotateScope, poolJSON, forwardJSON,
		p.RelayExitNodeID, p.RelayExitSlotID,
		p.RelayStrategy, p.RelayPoolScope, relayPoolJSON, relayTagJSON,
		p.RelayFailbackMode, p.RelayRotateMode,
		expiresAt, p.BandwidthLimitBytes, p.BandwidthUsedBytes, p.SpeedLimitKbps,
		wlJSON, authMode, p.DisableReason,
		lastRot,
		p.CreatedAt.UTC().Format(time.RFC3339Nano),
		p.UpdatedAt.UTC().Format(time.RFC3339Nano),
	)
	if err != nil {
		return err
	}
	if rows, err := res.RowsAffected(); err != nil {
		return err
	} else if rows != 1 {
		return ErrProxyPortChanged
	}
	// Update Credential Vault (last user:pass per port)
	if p.Username != "" {
		_, err = tx.ExecContext(ctx, `
			INSERT INTO port_credentials_history(port, username, password, updated_at)
			VALUES(?, ?, ?, ?)
			ON CONFLICT(port) DO UPDATE SET
				username=excluded.username,
				password=excluded.password,
				updated_at=excluded.updated_at
		`, p.Port, p.Username, p.Password, p.UpdatedAt.UTC().Format(time.RFC3339Nano))
		if err != nil {
			return err
		}
	}
	return nil
}

// DeleteProxy removes a proxy and records a proxy.delete outbox event atomically.
func (r *NodeRepo) DeleteProxy(ctx context.Context, port int) (int64, error) {
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()

	res, err := tx.ExecContext(ctx, `DELETE FROM proxies WHERE port = ?`, port)
	if err != nil {
		return 0, err
	}
	_, _ = tx.ExecContext(ctx, `DELETE FROM port_forward_overrides WHERE port = ?`, port)
	n, _ := res.RowsAffected()
	if n == 0 {
		return r.CurrentRev(ctx)
	}
	rev, err := r.appendOutboxTx(ctx, tx, model.EventProxyDelete, map[string]int{"port": port})
	if err != nil {
		return 0, err
	}
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	return rev, nil
}

// DeleteProxiesBatch deletes multiple proxies and port_forward_overrides in a single SQLite TX
// and emits ONE EventProxyDeleteBatch outbox event (instead of N individual TXs & events).
func (r *NodeRepo) DeleteProxiesBatch(ctx context.Context, ports []int) (int64, []int, error) {
	if len(ports) == 0 {
		rev, err := r.CurrentRev(ctx)
		return rev, nil, err
	}
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, nil, err
	}
	defer tx.Rollback()

	deleted := make([]int, 0, len(ports))
	seen := make(map[int]bool, len(ports))
	for _, port := range ports {
		if port <= 0 || seen[port] {
			continue
		}
		seen[port] = true
		res, err := tx.ExecContext(ctx, `DELETE FROM proxies WHERE port = ?`, port)
		if err != nil {
			return 0, nil, err
		}
		_, _ = tx.ExecContext(ctx, `DELETE FROM port_forward_overrides WHERE port = ?`, port)
		if n, _ := res.RowsAffected(); n > 0 {
			deleted = append(deleted, port)
		}
	}
	if len(deleted) == 0 {
		_ = tx.Rollback()
		rev, err := r.CurrentRev(ctx)
		return rev, nil, err
	}
	rev, err := r.appendOutboxTx(ctx, tx, model.EventProxyDeleteBatch, map[string][]int{"ports": deleted})
	if err != nil {
		return 0, nil, err
	}
	if err := tx.Commit(); err != nil {
		return 0, nil, err
	}
	return rev, deleted, nil
}

// UpdateProxyBandwidthBatch persists cumulative bandwidth_used_bytes per port in one TX
// without emitting outbox events (live usage flows via periodic ProxyStats; quota exhaustion emits an explicit upsert).
func (r *NodeRepo) UpdateProxyBandwidthBatch(ctx context.Context, usage map[int]int64) error {
	if len(usage) == 0 {
		return nil
	}
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	stmt, err := tx.PrepareContext(ctx, `UPDATE proxies SET bandwidth_used_bytes = ? WHERE port = ?`)
	if err != nil {
		return err
	}
	defer stmt.Close()
	for port, used := range usage {
		if port <= 0 || used < 0 {
			continue
		}
		if _, err := stmt.ExecContext(ctx, used, port); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// GetProxy returns a single proxy by port.
func (r *NodeRepo) GetProxy(ctx context.Context, port int) (*model.Proxy, error) {
	row := r.db.QueryRowContext(ctx, `
		SELECT port, backend, protocol, username, password, egress_ip, egress_family,
			proxy_id, legacy_relay_port,
		       ipv4_fallback, shared_base, enabled, auto_rotate_min, idle_disconnect_min, generation,
		       note, vpn_lease_id, vpn_provider, vpn_location, vpn_server_ip,
		       vpn_rotate_scope, vpn_rotate_pool_json, forward_json,
		       relay_exit_node_id, relay_exit_slot_id,
		       relay_strategy, relay_pool_scope, relay_exit_pool_json, relay_tag_filter_json,
		       relay_failback_mode, relay_rotate_mode,
		       expires_at, bandwidth_limit_bytes, bandwidth_used_bytes, speed_limit_kbps,
		       ip_whitelist_json, auth_mode, disable_reason,
		       last_rotated_at, created_at, updated_at
		FROM proxies WHERE port = ?
	`, port)
	p, err := scanProxy(row)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &p, nil
}

// ListProxies returns all proxies ordered by port ascending.
func (r *NodeRepo) ListProxies(ctx context.Context) ([]model.Proxy, error) {
	rows, err := r.db.QueryContext(ctx, `
		SELECT port, backend, protocol, username, password, egress_ip, egress_family,
			proxy_id, legacy_relay_port,
		       ipv4_fallback, shared_base, enabled, auto_rotate_min, idle_disconnect_min, generation,
		       note, vpn_lease_id, vpn_provider, vpn_location, vpn_server_ip,
		       vpn_rotate_scope, vpn_rotate_pool_json, forward_json,
		       relay_exit_node_id, relay_exit_slot_id,
		       relay_strategy, relay_pool_scope, relay_exit_pool_json, relay_tag_filter_json,
		       relay_failback_mode, relay_rotate_mode,
		       expires_at, bandwidth_limit_bytes, bandwidth_used_bytes, speed_limit_kbps,
		       ip_whitelist_json, auth_mode, disable_reason,
		       last_rotated_at, created_at, updated_at
		FROM proxies ORDER BY port ASC
	`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []model.Proxy
	for rows.Next() {
		p, err := scanProxy(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

// SnapshotAllProxies captures a consistent WAL read-TX snapshot of (db_epoch, rev, all proxies).
func (r *NodeRepo) SnapshotAllProxies(ctx context.Context) (string, int64, []model.Proxy, error) {
	tx, err := r.db.BeginTx(ctx, &sql.TxOptions{ReadOnly: true})
	if err != nil {
		return "", 0, nil, err
	}
	defer tx.Rollback()

	var revStr string
	if err := tx.QueryRowContext(ctx, `SELECT value FROM node_meta WHERE key = 'rev'`).Scan(&revStr); err != nil && !errors.Is(err, sql.ErrNoRows) {
		return "", 0, nil, err
	}
	rev, _ := strconv.ParseInt(revStr, 10, 64)

	rows, err := tx.QueryContext(ctx, `
		SELECT port, backend, protocol, username, password, egress_ip, egress_family,
			proxy_id, legacy_relay_port,
		       ipv4_fallback, shared_base, enabled, auto_rotate_min, idle_disconnect_min, generation,
		       note, vpn_lease_id, vpn_provider, vpn_location, vpn_server_ip,
		       vpn_rotate_scope, vpn_rotate_pool_json, forward_json,
		       relay_exit_node_id, relay_exit_slot_id,
		       relay_strategy, relay_pool_scope, relay_exit_pool_json, relay_tag_filter_json,
		       relay_failback_mode, relay_rotate_mode,
		       expires_at, bandwidth_limit_bytes, bandwidth_used_bytes, speed_limit_kbps,
		       ip_whitelist_json, auth_mode, disable_reason,
		       last_rotated_at, created_at, updated_at
		FROM proxies ORDER BY port ASC
	`)
	if err != nil {
		return "", 0, nil, err
	}
	defer rows.Close()

	var out []model.Proxy
	for rows.Next() {
		p, err := scanProxy(rows)
		if err != nil {
			return "", 0, nil, err
		}
		out = append(out, p)
	}
	return r.dbEpoch, rev, out, rows.Err()
}

// RecordRotation updates proxy egress_ip/generation, appends rotation_logs & outbox atomically.
func (r *NodeRepo) RecordRotation(ctx context.Context, p model.Proxy, oldIP, reason string) (int64, error) {
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()

	now := time.Now().UTC()
	p.LastRotatedAt = &now
	p.UpdatedAt = now
	if err := upsertProxyTx(ctx, tx, &p); err != nil {
		return 0, err
	}
	if _, err := tx.ExecContext(ctx,
		`INSERT INTO rotation_logs(port, old_ip, new_ip, reason, created_at) VALUES(?, ?, ?, ?, ?)`,
		p.Port, oldIP, p.EgressIP, reason, now.Format(time.RFC3339Nano),
	); err != nil {
		return 0, err
	}
	rev, err := r.appendOutboxTx(ctx, tx, model.EventProxyUpsert, p)
	if err != nil {
		return 0, err
	}
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	return rev, nil
}

// RotationBatchEntry pairs a rotated proxy with its previous IPv6 for batch persistence.
type RotationBatchEntry struct {
	Proxy model.Proxy
	OldIP string
}

// RecordRotationsBatch persists multiple rotated proxies, rotation_logs, and outbox events in ONE SQLite TX.
func (r *NodeRepo) RecordRotationsBatch(ctx context.Context, items []RotationBatchEntry, reason string) (int64, error) {
	if len(items) == 0 {
		return r.CurrentRev(ctx)
	}
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()

	now := time.Now().UTC()
	nowStr := now.Format(time.RFC3339Nano)
	var lastRev int64
	for _, item := range items {
		p := item.Proxy
		p.LastRotatedAt = &now
		p.UpdatedAt = now
		if err := upsertProxyTx(ctx, tx, &p); err != nil {
			return 0, err
		}
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO rotation_logs(port, old_ip, new_ip, reason, created_at) VALUES(?, ?, ?, ?, ?)`,
			p.Port, item.OldIP, p.EgressIP, reason, nowStr,
		); err != nil {
			return 0, err
		}
		rev, err := r.appendOutboxTx(ctx, tx, model.EventProxyUpsert, p)
		if err != nil {
			return 0, err
		}
		lastRev = rev
	}
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	return lastRev, nil
}

// GetCredentialHistory fetches last saved credentials for a port (Credential Vault).
func (r *NodeRepo) GetCredentialHistory(ctx context.Context, port int) (*model.CredentialHistory, error) {
	var c model.CredentialHistory
	var updated string
	err := r.db.QueryRowContext(ctx,
		`SELECT port, username, password, updated_at FROM port_credentials_history WHERE port = ?`, port,
	).Scan(&c.Port, &c.Username, &c.Password, &updated)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	c.UpdatedAt, _ = time.Parse(time.RFC3339Nano, updated)
	return &c, nil
}

// ListCredentialHistory returns all saved port credentials.
func (r *NodeRepo) ListCredentialHistory(ctx context.Context) ([]model.CredentialHistory, error) {
	rows, err := r.db.QueryContext(ctx, `SELECT port, username, password, updated_at FROM port_credentials_history ORDER BY port ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []model.CredentialHistory
	for rows.Next() {
		var c model.CredentialHistory
		var updated string
		if err := rows.Scan(&c.Port, &c.Username, &c.Password, &updated); err != nil {
			return nil, err
		}
		c.UpdatedAt, _ = time.Parse(time.RFC3339Nano, updated)
		out = append(out, c)
	}
	return out, rows.Err()
}

// ManagedAddrStore implementation (netmgr.ManagedAddrStore)
func (r *NodeRepo) ListManagedAddrs(ctx context.Context) ([]model.ManagedAddr, error) {
	rows, err := r.db.QueryContext(ctx, `SELECT ip, port, state, delete_at, created_at, updated_at FROM managed_addrs`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []model.ManagedAddr
	for rows.Next() {
		var m model.ManagedAddr
		var delAt sql.NullString
		var created, updated string
		if err := rows.Scan(&m.IP, &m.Port, &m.State, &delAt, &created, &updated); err != nil {
			return nil, err
		}
		if delAt.Valid && delAt.String != "" {
			if t, err := time.Parse(time.RFC3339Nano, delAt.String); err == nil {
				m.DeleteAt = &t
			}
		}
		m.CreatedAt, _ = time.Parse(time.RFC3339Nano, created)
		m.UpdatedAt, _ = time.Parse(time.RFC3339Nano, updated)
		out = append(out, m)
	}
	return out, rows.Err()
}

func (r *NodeRepo) UpsertManagedAddr(ctx context.Context, addr model.ManagedAddr) error {
	var delAt any
	if addr.DeleteAt != nil {
		delAt = addr.DeleteAt.UTC().Format(time.RFC3339Nano)
	}
	now := time.Now().UTC()
	if addr.CreatedAt.IsZero() {
		addr.CreatedAt = now
	}
	if addr.UpdatedAt.IsZero() {
		addr.UpdatedAt = now
	}
	_, err := r.db.ExecContext(ctx, `
		INSERT INTO managed_addrs(ip, port, state, delete_at, created_at, updated_at)
		VALUES(?, ?, ?, ?, ?, ?)
		ON CONFLICT(ip) DO UPDATE SET
			port=excluded.port,
			state=excluded.state,
			delete_at=excluded.delete_at,
			updated_at=excluded.updated_at
	`, addr.IP, addr.Port, addr.State, delAt,
		addr.CreatedAt.UTC().Format(time.RFC3339Nano),
		addr.UpdatedAt.UTC().Format(time.RFC3339Nano),
	)
	return err
}

func (r *NodeRepo) DeleteManagedAddr(ctx context.Context, ip string) error {
	_, err := r.db.ExecContext(ctx, `DELETE FROM managed_addrs WHERE ip = ?`, ip)
	return err
}

// UpsertManagedAddrsBatch commits N managed_addrs rows in a single SQLite transaction (implements netmgr.BatchManagedAddrStore).
func (r *NodeRepo) UpsertManagedAddrsBatch(ctx context.Context, addrs []model.ManagedAddr) error {
	if len(addrs) == 0 {
		return nil
	}
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()

	stmt, err := tx.PrepareContext(ctx, `
		INSERT INTO managed_addrs(ip, port, state, delete_at, created_at, updated_at)
		VALUES(?, ?, ?, ?, ?, ?)
		ON CONFLICT(ip) DO UPDATE SET
			port=excluded.port,
			state=excluded.state,
			delete_at=excluded.delete_at,
			updated_at=excluded.updated_at
	`)
	if err != nil {
		return err
	}
	defer stmt.Close()

	now := time.Now().UTC()
	for _, addr := range addrs {
		var delAt any
		if addr.DeleteAt != nil {
			delAt = addr.DeleteAt.UTC().Format(time.RFC3339Nano)
		}
		cAt := addr.CreatedAt
		if cAt.IsZero() {
			cAt = now
		}
		uAt := addr.UpdatedAt
		if uAt.IsZero() {
			uAt = now
		}
		if _, err := stmt.ExecContext(ctx,
			addr.IP, addr.Port, addr.State, delAt,
			cAt.UTC().Format(time.RFC3339Nano),
			uAt.UTC().Format(time.RFC3339Nano),
		); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// DeleteManagedAddrsBatch deletes N managed_addrs rows in a single SQLite transaction (implements netmgr.BatchManagedAddrStore).
func (r *NodeRepo) DeleteManagedAddrsBatch(ctx context.Context, ips []string) error {
	if len(ips) == 0 {
		return nil
	}
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()

	stmt, err := tx.PrepareContext(ctx, `DELETE FROM managed_addrs WHERE ip = ?`)
	if err != nil {
		return err
	}
	defer stmt.Close()

	for _, ip := range ips {
		if _, err := stmt.ExecContext(ctx, ip); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// Outbox operations for Hub mirror replication
func (r *NodeRepo) FetchOutboxSince(ctx context.Context, sinceRev int64, limit int) ([]model.OutboxEvent, bool, error) {
	if limit <= 0 {
		limit = 500
	}
	// If outbox has a gap (earliest rev > sinceRev + 1) when sinceRev > 0, tell Hub to snapshot.
	curRev, err := r.CurrentRev(ctx)
	if err != nil {
		return nil, false, err
	}
	if sinceRev > curRev {
		return nil, true, nil
	}
	if sinceRev < curRev {
		var minRev sql.NullInt64
		if err := r.db.QueryRowContext(ctx, `SELECT MIN(rev) FROM outbox`).Scan(&minRev); err != nil {
			return nil, false, err
		}
		if !minRev.Valid || minRev.Int64 > sinceRev+1 {
			return nil, true, nil
		}
	}

	rows, err := r.db.QueryContext(ctx,
		`SELECT rev, db_epoch, event_type, payload, created_at FROM outbox WHERE rev > ? ORDER BY rev ASC LIMIT ?`,
		sinceRev, limit,
	)
	if err != nil {
		return nil, false, err
	}
	defer rows.Close()

	var events []model.OutboxEvent
	for rows.Next() {
		var e model.OutboxEvent
		var payloadStr, created string
		if err := rows.Scan(&e.Rev, &e.DBEpoch, &e.EventType, &payloadStr, &created); err != nil {
			return nil, false, err
		}
		e.Payload = json.RawMessage(payloadStr)
		e.CreatedAt, _ = time.Parse(time.RFC3339Nano, created)
		events = append(events, e)
	}
	return events, false, rows.Err()
}

// PruneOutbox deletes outbox rows acknowledged by Hub (rev <= ackRev).
func (r *NodeRepo) PruneOutbox(ctx context.Context, ackRev int64) error {
	_, err := r.db.ExecContext(ctx, `DELETE FROM outbox WHERE rev <= ?`, ackRev)
	return err
}

// ListRotationLogs returns recent rotation history (optionally filtered by port).
func (r *NodeRepo) ListRotationLogs(ctx context.Context, port int, limit int) ([]model.RotationLog, error) {
	if limit <= 0 {
		limit = 100
	}
	var rows *sql.Rows
	var err error
	if port > 0 {
		rows, err = r.db.QueryContext(ctx,
			`SELECT id, port, old_ip, new_ip, reason, created_at FROM rotation_logs WHERE port = ? ORDER BY id DESC LIMIT ?`,
			port, limit,
		)
	} else {
		rows, err = r.db.QueryContext(ctx,
			`SELECT id, port, old_ip, new_ip, reason, created_at FROM rotation_logs ORDER BY id DESC LIMIT ?`,
			limit,
		)
	}
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []model.RotationLog
	for rows.Next() {
		var l model.RotationLog
		var created string
		if err := rows.Scan(&l.ID, &l.Port, &l.OldIP, &l.NewIP, &l.Reason, &created); err != nil {
			return nil, err
		}
		l.CreatedAt, _ = time.Parse(time.RFC3339Nano, created)
		out = append(out, l)
	}
	return out, rows.Err()
}

// PruneRotationLogs enforces M6 retention: 7 days max and at most 100 rows per port.
func (r *NodeRepo) PruneRotationLogs(ctx context.Context) error {
	cutoff := time.Now().UTC().Add(-7 * 24 * time.Hour).Format(time.RFC3339Nano)
	if _, err := r.db.ExecContext(ctx, `DELETE FROM rotation_logs WHERE created_at < ?`, cutoff); err != nil {
		return err
	}
	// Keep at most 100 newest rows per port
	_, err := r.db.ExecContext(ctx, `
		DELETE FROM rotation_logs
		WHERE id IN (
			SELECT id FROM (
				SELECT id, ROW_NUMBER() OVER (PARTITION BY port ORDER BY id DESC) AS rn
				FROM rotation_logs
			) WHERE rn > 100
		)
	`)
	return err
}

// RecordAudit logs a local administrative action (e.g. --force-local quota override).
func (r *NodeRepo) RecordAudit(ctx context.Context, actor, action, detail string) error {
	_, err := r.db.ExecContext(ctx,
		`INSERT INTO audit_logs(actor, action, detail, created_at) VALUES(?, ?, ?, ?)`,
		actor, action, detail, time.Now().UTC().Format(time.RFC3339Nano),
	)
	return err
}

type rowScanner interface {
	Scan(dest ...any) error
}

func scanProxy(s rowScanner) (model.Proxy, error) {
	var p model.Proxy
	var v4fb, shared, enabled int
	var lastRot, expiresAt sql.NullString
	var poolJSON, forwardJSON, relayPoolJSON, relayTagJSON, wlJSON string
	var created, updated string
	err := s.Scan(
		&p.Port, &p.Backend, &p.Protocol, &p.Username, &p.Password, &p.EgressIP, &p.EgressFamily,
		&p.ID, &p.LegacyRelayPort,
		&v4fb, &shared, &enabled, &p.AutoRotateMin, &p.IdleDisconnectMin, &p.Generation,
		&p.Note, &p.VPNLeaseID, &p.VPNProvider, &p.VPNLocation, &p.VPNServerIP,
		&p.VPNRotateScope, &poolJSON, &forwardJSON,
		&p.RelayExitNodeID, &p.RelayExitSlotID,
		&p.RelayStrategy, &p.RelayPoolScope, &relayPoolJSON, &relayTagJSON,
		&p.RelayFailbackMode, &p.RelayRotateMode,
		&expiresAt, &p.BandwidthLimitBytes, &p.BandwidthUsedBytes, &p.SpeedLimitKbps,
		&wlJSON, &p.AuthMode, &p.DisableReason,
		&lastRot, &created, &updated,
	)
	if err != nil {
		return p, err
	}
	if p.Backend == "" {
		p.Backend = model.BackendNative
	}
	p.AuthMode = model.NormalizeAuthMode(p.AuthMode)
	if poolJSON != "" {
		_ = json.Unmarshal([]byte(poolJSON), &p.VPNRotatePool)
	}
	if forwardJSON != "" {
		var ft model.ProxyForwardInfo
		if json.Unmarshal([]byte(forwardJSON), &ft) == nil && (ft.Kind != "" || ft.Addr != "") {
			p.ForwardTarget = &ft
		}
	}
	if relayPoolJSON != "" {
		_ = json.Unmarshal([]byte(relayPoolJSON), &p.RelayExitPool)
	}
	if relayTagJSON != "" {
		_ = json.Unmarshal([]byte(relayTagJSON), &p.RelayTagFilter)
	}
	if wlJSON != "" {
		_ = json.Unmarshal([]byte(wlJSON), &p.IPWhitelist)
	}
	p.IPv4Fallback = v4fb != 0
	p.SharedBase = shared != 0
	p.Enabled = enabled != 0
	if expiresAt.Valid && expiresAt.String != "" {
		if t, err := time.Parse(time.RFC3339Nano, expiresAt.String); err == nil {
			p.ExpiresAt = &t
		}
	}
	if lastRot.Valid && lastRot.String != "" {
		if t, err := time.Parse(time.RFC3339Nano, lastRot.String); err == nil {
			p.LastRotatedAt = &t
		}
	}
	p.CreatedAt, _ = time.Parse(time.RFC3339Nano, created)
	p.UpdatedAt, _ = time.Parse(time.RFC3339Nano, updated)
	return p, nil
}

// --- VPN Lease & Server Health persistence (C2 / H1) ---

func (r *NodeRepo) encryptSecret(plain string) (string, error) {
	if r.cipher == nil || plain == "" {
		return plain, nil
	}
	return r.cipher.Encrypt(plain)
}

func (r *NodeRepo) decryptSecret(enc string) (string, error) {
	if r.cipher == nil || enc == "" {
		return enc, nil
	}
	return r.cipher.Decrypt(enc)
}

// SyncHubVPNLeases atomically replaces all Hub-owned leases (owner='hub') while preserving standalone owner='node' leases (C2).
func (r *NodeRepo) SyncHubVPNLeases(ctx context.Context, leases []model.VPNAccountLease) error {
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()

	if _, err := tx.ExecContext(ctx, `DELETE FROM vpn_leases WHERE owner = 'hub'`); err != nil {
		return err
	}

	now := time.Now().UTC().Format(time.RFC3339Nano)
	for _, l := range leases {
		metaBytes, _ := json.Marshal(l.Meta)
		if len(metaBytes) == 0 || string(metaBytes) == "null" {
			metaBytes = []byte("{}")
		}
		secEnc, err := r.encryptSecret(l.DerivedSecretJSON)
		if err != nil {
			return fmt.Errorf("encrypt lease %s secret: %w", l.ID, err)
		}
		created := now
		if !l.CreatedAt.IsZero() {
			created = l.CreatedAt.UTC().Format(time.RFC3339Nano)
		}
		partTotal := l.PartitionTotal
		if partTotal <= 0 {
			partTotal = 1
		}
		seatBudget := l.SeatBudget
		if seatBudget <= 0 {
			seatBudget = 1
		}
		_, err = tx.ExecContext(ctx, `
			INSERT INTO vpn_leases(
				id, account_id, account_name, provider, seat_budget,
				partition_index, partition_total, rev, owner, meta_json,
				derived_secret_enc, created_at, updated_at
			) VALUES(?, ?, ?, ?, ?, ?, ?, ?, 'hub', ?, ?, ?, ?)
			ON CONFLICT(id) DO UPDATE SET
				account_id=excluded.account_id,
				account_name=excluded.account_name,
				provider=excluded.provider,
				seat_budget=excluded.seat_budget,
				partition_index=excluded.partition_index,
				partition_total=excluded.partition_total,
				rev=excluded.rev,
				owner='hub',
				meta_json=excluded.meta_json,
				derived_secret_enc=excluded.derived_secret_enc,
				updated_at=excluded.updated_at
		`, l.ID, l.AccountID, l.AccountName, l.Provider, seatBudget,
			l.PartitionIndex, partTotal, l.Rev, string(metaBytes),
			secEnc, created, now,
		)
		if err != nil {
			return err
		}
	}
	return tx.Commit()
}

// UpsertLocalVPNLease saves a standalone node-owned lease (owner='node').
func (r *NodeRepo) UpsertLocalVPNLease(ctx context.Context, l model.VPNAccountLease) error {
	now := time.Now().UTC().Format(time.RFC3339Nano)
	metaBytes, _ := json.Marshal(l.Meta)
	if len(metaBytes) == 0 || string(metaBytes) == "null" {
		metaBytes = []byte("{}")
	}
	secEnc, err := r.encryptSecret(l.DerivedSecretJSON)
	if err != nil {
		return err
	}
	if l.PartitionTotal <= 0 {
		l.PartitionTotal = 1
	}
	if l.SeatBudget <= 0 {
		l.SeatBudget = 1
	}
	_, err = r.db.ExecContext(ctx, `
		INSERT INTO vpn_leases(
			id, account_id, account_name, provider, seat_budget,
			partition_index, partition_total, rev, owner, meta_json,
			derived_secret_enc, created_at, updated_at
		) VALUES(?, ?, ?, ?, ?, ?, ?, ?, 'node', ?, ?, ?, ?)
		ON CONFLICT(id) DO UPDATE SET
			account_name=excluded.account_name,
			seat_budget=excluded.seat_budget,
			meta_json=excluded.meta_json,
			derived_secret_enc=excluded.derived_secret_enc,
			updated_at=excluded.updated_at
	`, l.ID, l.AccountID, l.AccountName, l.Provider, l.SeatBudget,
		l.PartitionIndex, l.PartitionTotal, l.Rev, string(metaBytes),
		secEnc, now, now,
	)
	return err
}

// DeleteLocalVPNLease removes a standalone node-owned lease (owner='node'),
// such as a per-port auto-warp:<port> credential record when its proxy is deleted.
func (r *NodeRepo) DeleteLocalVPNLease(ctx context.Context, leaseID string) error {
	_, err := r.db.ExecContext(ctx, `DELETE FROM vpn_leases WHERE id = ? AND owner = 'node'`, leaseID)
	return err
}

// ListVPNLeases returns all persisted VPN leases on this node (with decrypted DerivedSecretJSON when cipher is set).
func (r *NodeRepo) ListVPNLeases(ctx context.Context) ([]model.VPNAccountLease, error) {
	rows, err := r.db.QueryContext(ctx, `
		SELECT id, account_id, account_name, provider, seat_budget,
		       partition_index, partition_total, rev, owner, meta_json,
		       derived_secret_enc, created_at, updated_at
		FROM vpn_leases ORDER BY created_at ASC
	`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []model.VPNAccountLease
	for rows.Next() {
		l, err := r.scanVPNLease(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, l)
	}
	return out, rows.Err()
}

// GetVPNLease fetches a single VPN lease by ID.
func (r *NodeRepo) GetVPNLease(ctx context.Context, id string) (*model.VPNAccountLease, error) {
	row := r.db.QueryRowContext(ctx, `
		SELECT id, account_id, account_name, provider, seat_budget,
		       partition_index, partition_total, rev, owner, meta_json,
		       derived_secret_enc, created_at, updated_at
		FROM vpn_leases WHERE id = ?
	`, id)
	l, err := r.scanVPNLease(row)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &l, nil
}

// UpdateVPNLeaseSecret persists a refreshed derived secret (e.g. HMA 7-day passage password refresh) encrypted on disk.
func (r *NodeRepo) UpdateVPNLeaseSecret(ctx context.Context, leaseID, derivedSecretJSON string) error {
	secEnc, err := r.encryptSecret(derivedSecretJSON)
	if err != nil {
		return err
	}
	_, err = r.db.ExecContext(ctx, `
		UPDATE vpn_leases SET derived_secret_enc = ?, updated_at = ? WHERE id = ?
	`, secEnc, time.Now().UTC().Format(time.RFC3339Nano), leaseID)
	return err
}

func (r *NodeRepo) scanVPNLease(s rowScanner) (model.VPNAccountLease, error) {
	var l model.VPNAccountLease
	var metaStr, secEnc, created, updated string
	if err := s.Scan(
		&l.ID, &l.AccountID, &l.AccountName, &l.Provider, &l.SeatBudget,
		&l.PartitionIndex, &l.PartitionTotal, &l.Rev, &l.Owner, &metaStr,
		&secEnc, &created, &updated,
	); err != nil {
		return l, err
	}
	if metaStr != "" {
		_ = json.Unmarshal([]byte(metaStr), &l.Meta)
	}
	if sec, err := r.decryptSecret(secEnc); err == nil {
		l.DerivedSecretJSON = sec
	}
	l.CreatedAt, _ = time.Parse(time.RFC3339Nano, created)
	l.UpdatedAt, _ = time.Parse(time.RFC3339Nano, updated)
	return l, nil
}

// MarkVPNServerHealth marks a VPN server as cooldown/bad for ttl so server selection avoids it.
func (r *NodeRepo) MarkVPNServerHealth(ctx context.Context, accountID, serverIP, status, reason string, ttl time.Duration) error {
	exp := time.Now().UTC().Add(ttl).Format(time.RFC3339Nano)
	_, err := r.db.ExecContext(ctx, `
		INSERT INTO vpn_server_health(account_id, server_ip, status, reason, expires_at)
		VALUES(?, ?, ?, ?, ?)
		ON CONFLICT(account_id, server_ip) DO UPDATE SET
			status=excluded.status,
			reason=excluded.reason,
			expires_at=excluded.expires_at
	`, accountID, serverIP, status, reason, exp)
	return err
}

// ListBlockedVPNServers returns all server IPs currently in cooldown/bad state for accountID.
func (r *NodeRepo) ListBlockedVPNServers(ctx context.Context, accountID string) (map[string]bool, error) {
	now := time.Now().UTC().Format(time.RFC3339Nano)
	_, _ = r.db.ExecContext(ctx, `DELETE FROM vpn_server_health WHERE expires_at <= ?`, now)
	rows, err := r.db.QueryContext(ctx, `
		SELECT server_ip FROM vpn_server_health
		WHERE account_id = ? AND status IN ('bad', 'cooldown') AND expires_at > ?
	`, accountID, now)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	blocked := make(map[string]bool)
	for rows.Next() {
		var ip string
		if err := rows.Scan(&ip); err == nil {
			blocked[ip] = true
		}
	}
	return blocked, rows.Err()
}

func boolInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

// --- Relay Node & NAT Exit Node persistence ---

// ReplaceAuthorizedExits atomically replaces the Hub-synced Exit Node allowlist on a Relay Node.
func (r *NodeRepo) ReplaceAuthorizedExits(ctx context.Context, peers []model.RelayPeerSyncItem) error {
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, `DELETE FROM authorized_exits`); err != nil {
		return err
	}
	now := time.Now().UTC().Format(time.RFC3339Nano)
	for _, p := range peers {
		if p.ExitNodeID == "" || p.PublicKeyB64 == "" {
			continue
		}
		tagsJSON := "[]"
		if len(p.Tags) > 0 {
			if b, merr := json.Marshal(p.Tags); merr == nil {
				tagsJSON = string(b)
			}
		}
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO authorized_exits(exit_node_id, public_key_b64, name, tags_json, ipv6_multi_ready, ipv4_public, max_conns, updated_at) VALUES(?, ?, ?, ?, ?, ?, ?, ?)`,
			p.ExitNodeID, p.PublicKeyB64, p.Name, tagsJSON, boolInt(p.IPv6MultiReady), p.IPv4Public, p.MaxConns, now,
		); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// ListAuthorizedExits loads all persisted Exit Node peers authorized on this Relay Node.
func (r *NodeRepo) ListAuthorizedExits(ctx context.Context) ([]model.RelayPeerSyncItem, error) {
	rows, err := r.db.QueryContext(ctx, `SELECT exit_node_id, public_key_b64, name, tags_json, ipv6_multi_ready, ipv4_public, max_conns FROM authorized_exits ORDER BY exit_node_id ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []model.RelayPeerSyncItem
	for rows.Next() {
		var p model.RelayPeerSyncItem
		var tagsJSON string
		var v6Ready int
		if err := rows.Scan(&p.ExitNodeID, &p.PublicKeyB64, &p.Name, &tagsJSON, &v6Ready, &p.IPv4Public, &p.MaxConns); err != nil {
			return nil, err
		}
		p.IPv6MultiReady = v6Ready != 0
		if tagsJSON != "" {
			_ = json.Unmarshal([]byte(tagsJSON), &p.Tags)
		}
		out = append(out, p)
	}
	return out, rows.Err()
}

// ReplaceAssignedRelays atomically replaces the Hub-synced Relay Node targets on a NAT Exit Node.
func (r *NodeRepo) ReplaceAssignedRelays(ctx context.Context, relays []model.ExitRelaySyncItem) error {
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, `DELETE FROM assigned_relays`); err != nil {
		return err
	}
	now := time.Now().UTC().Format(time.RFC3339Nano)
	for _, rel := range relays {
		if rel.RelayNodeID == "" || rel.RelayAddr == "" || rel.RelayPubKeyB64 == "" {
			continue
		}
		if _, err := tx.ExecContext(ctx,
			`INSERT INTO assigned_relays(relay_node_id, relay_addr, relay_pubkey_b64, relay_name, updated_at) VALUES(?, ?, ?, ?, ?)`,
			rel.RelayNodeID, rel.RelayAddr, rel.RelayPubKeyB64, rel.RelayName, now,
		); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// ListAssignedRelays loads all persisted Relay targets on this NAT Exit Node.
func (r *NodeRepo) ListAssignedRelays(ctx context.Context) ([]model.ExitRelaySyncItem, error) {
	rows, err := r.db.QueryContext(ctx, `SELECT relay_node_id, relay_addr, relay_pubkey_b64, relay_name FROM assigned_relays ORDER BY relay_node_id ASC`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []model.ExitRelaySyncItem
	for rows.Next() {
		var item model.ExitRelaySyncItem
		if err := rows.Scan(&item.RelayNodeID, &item.RelayAddr, &item.RelayPubKeyB64, &item.RelayName); err != nil {
			return nil, err
		}
		out = append(out, item)
	}
	return out, rows.Err()
}

// UpsertExitSlot persists a single ExitSlot on a NAT Exit Node.
func (r *NodeRepo) UpsertExitSlot(ctx context.Context, s model.ExitSlot) error {
	return r.UpsertExitSlotsBatch(ctx, []model.ExitSlot{s})
}

// UpsertExitSlotsBatch persists multiple ExitSlots atomically.
func (r *NodeRepo) UpsertExitSlotsBatch(ctx context.Context, slots []model.ExitSlot) error {
	if len(slots) == 0 {
		return nil
	}
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	now := time.Now().UTC()
	for _, s := range slots {
		if s.CreatedAt.IsZero() {
			s.CreatedAt = now
		}
		s.UpdatedAt = now
		if s.Generation <= 0 {
			s.Generation = 1
		}
		var lastRot any
		if s.LastRotatedAt != nil {
			lastRot = s.LastRotatedAt.UTC().Format(time.RFC3339Nano)
		}
		if _, err := tx.ExecContext(ctx, `
			INSERT INTO exit_slots(
				slot_id, relay_node_id, relay_port, egress_ip, egress_family,
				ipv4_fallback, shared_base, auto_rotate_min, generation,
				last_rotated_at, created_at, updated_at
			) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
			ON CONFLICT(slot_id) DO UPDATE SET
				relay_node_id=excluded.relay_node_id,
				relay_port=excluded.relay_port,
				egress_ip=excluded.egress_ip,
				egress_family=excluded.egress_family,
				ipv4_fallback=excluded.ipv4_fallback,
				shared_base=excluded.shared_base,
				auto_rotate_min=excluded.auto_rotate_min,
				generation=excluded.generation,
				last_rotated_at=excluded.last_rotated_at,
				updated_at=excluded.updated_at
		`,
			s.SlotID, s.RelayNodeID, s.RelayPort, s.EgressIP, s.EgressFamily,
			boolInt(s.IPv4Fallback), boolInt(s.SharedBase), s.AutoRotateMin, s.Generation,
			lastRot, s.CreatedAt.UTC().Format(time.RFC3339Nano), s.UpdatedAt.UTC().Format(time.RFC3339Nano),
		); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// GetExitSlot fetches a single ExitSlot by slot_id.
func (r *NodeRepo) GetExitSlot(ctx context.Context, slotID string) (*model.ExitSlot, error) {
	row := r.db.QueryRowContext(ctx, `
		SELECT slot_id, relay_node_id, relay_port, egress_ip, egress_family,
		       ipv4_fallback, shared_base, auto_rotate_min, generation,
		       last_rotated_at, created_at, updated_at
		FROM exit_slots WHERE slot_id = ?
	`, slotID)
	s, err := scanExitSlot(row)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &s, nil
}

// ListExitSlots returns all persisted ExitSlots on this NAT Exit Node.
func (r *NodeRepo) ListExitSlots(ctx context.Context) ([]model.ExitSlot, error) {
	rows, err := r.db.QueryContext(ctx, `
		SELECT slot_id, relay_node_id, relay_port, egress_ip, egress_family,
		       ipv4_fallback, shared_base, auto_rotate_min, generation,
		       last_rotated_at, created_at, updated_at
		FROM exit_slots ORDER BY created_at ASC, slot_id ASC
	`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []model.ExitSlot
	for rows.Next() {
		s, err := scanExitSlot(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, s)
	}
	return out, rows.Err()
}

// DeleteExitSlotsBatch removes ExitSlots by slot_id.
func (r *NodeRepo) DeleteExitSlotsBatch(ctx context.Context, slotIDs []string) error {
	if len(slotIDs) == 0 {
		return nil
	}
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	for _, id := range slotIDs {
		if _, err := tx.ExecContext(ctx, `DELETE FROM exit_slots WHERE slot_id = ?`, id); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func scanExitSlot(s rowScanner) (model.ExitSlot, error) {
	var e model.ExitSlot
	var v4fb, shared int
	var lastRot sql.NullString
	var created, updated string
	if err := s.Scan(
		&e.SlotID, &e.RelayNodeID, &e.RelayPort, &e.EgressIP, &e.EgressFamily,
		&v4fb, &shared, &e.AutoRotateMin, &e.Generation,
		&lastRot, &created, &updated,
	); err != nil {
		return e, err
	}
	e.IPv4Fallback = v4fb != 0
	e.SharedBase = shared != 0
	if lastRot.Valid && lastRot.String != "" {
		if t, err := time.Parse(time.RFC3339Nano, lastRot.String); err == nil {
			e.LastRotatedAt = &t
		}
	}
	e.CreatedAt, _ = time.Parse(time.RFC3339Nano, created)
	e.UpdatedAt, _ = time.Parse(time.RFC3339Nano, updated)
	return e, nil
}

// --- Temporary Upstream Forward Overrides (Encrypted local credentials) ---

type forwardCredsBlob struct {
	Username string `json:"u,omitempty"`
	Password string `json:"p,omitempty"`
}

// UpsertPortForwardOverride persists a per-port upstream forward override with AES-256-GCM encrypted credentials.
func (r *NodeRepo) UpsertPortForwardOverride(ctx context.Context, o model.PortForwardOverride) error {
	now := time.Now().UTC()
	if o.CreatedAt.IsZero() {
		o.CreatedAt = now
	}
	o.UpdatedAt = now
	credsEnc := ""
	if o.Username != "" || o.Password != "" {
		b, err := json.Marshal(forwardCredsBlob{Username: o.Username, Password: o.Password})
		if err != nil {
			return err
		}
		credsEnc, err = r.encryptSecret(string(b))
		if err != nil {
			return fmt.Errorf("encrypt forward credentials for port %d: %w", o.Port, err)
		}
	}
	var expAt any
	if o.ExpiresAt != nil && !o.ExpiresAt.IsZero() {
		expAt = o.ExpiresAt.UTC().Format(time.RFC3339Nano)
	}
	_, err := r.db.ExecContext(ctx, `
		INSERT INTO port_forward_overrides(
			port, kind, label, target_node_id, target_port, scheme, addr,
			creds_enc, allow_loopback, expires_at, created_at, updated_at
		) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(port) DO UPDATE SET
			kind=excluded.kind,
			label=excluded.label,
			target_node_id=excluded.target_node_id,
			target_port=excluded.target_port,
			scheme=excluded.scheme,
			addr=excluded.addr,
			creds_enc=excluded.creds_enc,
			allow_loopback=excluded.allow_loopback,
			expires_at=excluded.expires_at,
			updated_at=excluded.updated_at
	`, o.Port, o.Kind, o.Label, o.TargetNodeID, o.TargetPort, o.Scheme, o.Addr,
		credsEnc, boolInt(o.AllowLoopback), expAt,
		o.CreatedAt.UTC().Format(time.RFC3339Nano),
		o.UpdatedAt.UTC().Format(time.RFC3339Nano),
	)
	return err
}

// GetPortForwardOverride fetches and decrypts a port's active forward override, or nil if none exists.
func (r *NodeRepo) GetPortForwardOverride(ctx context.Context, port int) (*model.PortForwardOverride, error) {
	row := r.db.QueryRowContext(ctx, `
		SELECT port, kind, label, target_node_id, target_port, scheme, addr,
		       creds_enc, allow_loopback, expires_at, created_at, updated_at
		FROM port_forward_overrides WHERE port = ?
	`, port)
	o, err := r.scanPortForwardOverride(row)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &o, nil
}

// ListPortForwardOverrides returns all persisted port forward overrides ordered by port.
func (r *NodeRepo) ListPortForwardOverrides(ctx context.Context) ([]model.PortForwardOverride, error) {
	rows, err := r.db.QueryContext(ctx, `
		SELECT port, kind, label, target_node_id, target_port, scheme, addr,
		       creds_enc, allow_loopback, expires_at, created_at, updated_at
		FROM port_forward_overrides ORDER BY port ASC
	`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []model.PortForwardOverride
	for rows.Next() {
		o, err := r.scanPortForwardOverride(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, o)
	}
	return out, rows.Err()
}

// DeletePortForwardOverride removes a port's forward override.
func (r *NodeRepo) DeletePortForwardOverride(ctx context.Context, port int) error {
	_, err := r.db.ExecContext(ctx, `DELETE FROM port_forward_overrides WHERE port = ?`, port)
	return err
}

func (r *NodeRepo) scanPortForwardOverride(s rowScanner) (model.PortForwardOverride, error) {
	var o model.PortForwardOverride
	var credsEnc, created, updated string
	var allowLB int
	var expAt sql.NullString
	if err := s.Scan(
		&o.Port, &o.Kind, &o.Label, &o.TargetNodeID, &o.TargetPort, &o.Scheme, &o.Addr,
		&credsEnc, &allowLB, &expAt, &created, &updated,
	); err != nil {
		return o, err
	}
	o.AllowLoopback = allowLB != 0
	if credsEnc != "" {
		plain, err := r.decryptSecret(credsEnc)
		if err != nil {
			return o, fmt.Errorf("decrypt forward credentials for port %d: %w", o.Port, err)
		}
		var blob forwardCredsBlob
		if json.Unmarshal([]byte(plain), &blob) == nil {
			o.Username = blob.Username
			o.Password = blob.Password
		}
	}
	if expAt.Valid && expAt.String != "" {
		if t, err := time.Parse(time.RFC3339Nano, expAt.String); err == nil {
			o.ExpiresAt = &t
		}
	}
	o.CreatedAt, _ = time.Parse(time.RFC3339Nano, created)
	o.UpdatedAt, _ = time.Parse(time.RFC3339Nano, updated)
	return o, nil
}
