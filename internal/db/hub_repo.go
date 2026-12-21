package db

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/google/uuid"

	"v6node/internal/auth"
	"v6node/internal/model"
)

const hubInitSQL = `
CREATE TABLE IF NOT EXISTS hub_meta (
	key TEXT PRIMARY KEY,
	value TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS users (
	id TEXT PRIMARY KEY,
	username TEXT UNIQUE NOT NULL,
	password_hash TEXT NOT NULL,
	created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS sessions (
	id TEXT PRIMARY KEY,
	user_id TEXT NOT NULL,
	csrf_token TEXT NOT NULL,
	expires_at TEXT NOT NULL,
	created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS api_keys (
	id TEXT PRIMARY KEY,
	name TEXT NOT NULL,
	prefix TEXT NOT NULL,
	key_hash TEXT UNIQUE NOT NULL,
	scopes_json TEXT NOT NULL,
	node_ids_json TEXT NOT NULL DEFAULT '[]',
	tags_json TEXT NOT NULL DEFAULT '[]',
	last_used_at TEXT,
	created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS enroll_tokens (
	token_hash TEXT PRIMARY KEY,
	node_name TEXT NOT NULL,
	node_kind TEXT NOT NULL DEFAULT 'ipv6',
	tags_json TEXT NOT NULL DEFAULT '[]',
	port_start INTEGER NOT NULL DEFAULT 60000,
	max_proxies INTEGER NOT NULL DEFAULT 1000,
	expires_at TEXT NOT NULL,
	used_at TEXT,
	created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS restore_tokens (
	token_hash TEXT PRIMARY KEY,
	node_id TEXT NOT NULL,
	expires_at TEXT NOT NULL,
	used_at TEXT,
	created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS domains (
	id TEXT PRIMARY KEY,
	zone_name TEXT UNIQUE NOT NULL,
	zone_id TEXT NOT NULL,
	cf_token_enc TEXT NOT NULL,
	auto_ddns INTEGER NOT NULL DEFAULT 1,
	created_at TEXT NOT NULL,
	updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS nodes (
	id TEXT PRIMARY KEY,
	node_kind TEXT NOT NULL DEFAULT 'ipv6',
	host_id TEXT NOT NULL DEFAULT '',
	name TEXT UNIQUE NOT NULL,
	tags_json TEXT NOT NULL DEFAULT '[]',
	public_key_b64 TEXT NOT NULL,
	machine_id TEXT NOT NULL DEFAULT '',
	boot_id TEXT NOT NULL DEFAULT '',
	driver TEXT NOT NULL DEFAULT '',
	singbox_version TEXT NOT NULL DEFAULT '',
	iface TEXT NOT NULL DEFAULT '',
	ipv4_lan TEXT NOT NULL DEFAULT '',
	ipv4_public TEXT NOT NULL DEFAULT '',
	pending_ipv4 TEXT NOT NULL DEFAULT '',
	pending_ipv4_hits INTEGER NOT NULL DEFAULT 0,
	ipv6_base TEXT NOT NULL DEFAULT '',
	ipv6_subnet TEXT NOT NULL DEFAULT '',
	prefix_len INTEGER NOT NULL DEFAULT 64,
	port_start INTEGER NOT NULL DEFAULT 60000,
	max_proxies INTEGER NOT NULL DEFAULT 1000,
	domain_id TEXT NOT NULL DEFAULT '',
	subdomain TEXT NOT NULL DEFAULT '',
	fqdn TEXT NOT NULL DEFAULT '',
	cf_record_id TEXT NOT NULL DEFAULT '',
	db_epoch TEXT NOT NULL DEFAULT '',
	last_applied_rev INTEGER NOT NULL DEFAULT 0,
	session_epoch INTEGER NOT NULL DEFAULT 0,
	revoked INTEGER NOT NULL DEFAULT 0,
	version TEXT NOT NULL DEFAULT '',
	last_seen_at TEXT,
	created_at TEXT NOT NULL,
	updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS hub_node_proxies (
	node_id TEXT NOT NULL,
	port INTEGER NOT NULL,
	backend TEXT NOT NULL DEFAULT 'native',
	protocol TEXT NOT NULL,
	username TEXT NOT NULL,
	password_enc TEXT NOT NULL,
	egress_ip TEXT NOT NULL,
	egress_family TEXT NOT NULL,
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
	updated_at TEXT NOT NULL,
	PRIMARY KEY (node_id, port)
);
CREATE INDEX IF NOT EXISTS idx_hub_proxies_node ON hub_node_proxies(node_id);
CREATE INDEX IF NOT EXISTS idx_hub_proxies_egress ON hub_node_proxies(egress_ip);

CREATE TABLE IF NOT EXISTS hub_node_proxies_staging (
	sync_id TEXT NOT NULL,
	node_id TEXT NOT NULL,
	port INTEGER NOT NULL,
	backend TEXT NOT NULL DEFAULT 'native',
	protocol TEXT NOT NULL,
	username TEXT NOT NULL,
	password_enc TEXT NOT NULL,
	egress_ip TEXT NOT NULL,
	egress_family TEXT NOT NULL,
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
	updated_at TEXT NOT NULL,
	PRIMARY KEY (sync_id, node_id, port)
);

CREATE TABLE IF NOT EXISTS vpn_accounts (
	id TEXT PRIMARY KEY,
	name TEXT UNIQUE NOT NULL,
	provider TEXT NOT NULL,
	label TEXT NOT NULL DEFAULT '',
	secret_enc TEXT NOT NULL,
	meta_json TEXT NOT NULL DEFAULT '{}',
	max_concurrent INTEGER NOT NULL DEFAULT 6,
	created_at TEXT NOT NULL,
	updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS vpn_account_leases (
	id TEXT PRIMARY KEY,
	account_id TEXT NOT NULL,
	node_id TEXT NOT NULL,
	seat_budget INTEGER NOT NULL DEFAULT 1,
	partition_index INTEGER NOT NULL DEFAULT 0,
	partition_total INTEGER NOT NULL DEFAULT 1,
	rev INTEGER NOT NULL DEFAULT 1,
	created_at TEXT NOT NULL,
	updated_at TEXT NOT NULL,
	UNIQUE(account_id, node_id)
);
CREATE INDEX IF NOT EXISTS idx_vpn_leases_node ON vpn_account_leases(node_id);

CREATE TABLE IF NOT EXISTS exit_port_bindings (
    exit_node_id TEXT NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
    slot_id TEXT NOT NULL,
    port INTEGER NOT NULL,
    PRIMARY KEY (exit_node_id, slot_id)
);

CREATE TABLE IF NOT EXISTS pending_fleet_forwards (
    source_proxy_id TEXT NOT NULL DEFAULT '',
    source_node_id TEXT NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
    source_port INTEGER NOT NULL,
    target_node_id TEXT NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,
    target_port INTEGER NOT NULL,
    db_epoch TEXT NOT NULL DEFAULT '',
    applied_rev INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (source_node_id, source_port, target_node_id, target_port)
);
CREATE INDEX IF NOT EXISTS idx_pending_fleet_target ON pending_fleet_forwards(target_node_id, target_port);

CREATE TABLE IF NOT EXISTS quick_rotate_tokens (
	node_id TEXT NOT NULL,
	port INTEGER NOT NULL,
	token_hash TEXT UNIQUE NOT NULL,
	last_rotated_at TEXT,
	created_at TEXT NOT NULL,
	PRIMARY KEY (node_id, port)
);

CREATE TABLE IF NOT EXISTS alerts (
	id INTEGER PRIMARY KEY AUTOINCREMENT,
	severity TEXT NOT NULL,
	category TEXT NOT NULL,
	node_id TEXT NOT NULL DEFAULT '',
	message TEXT NOT NULL,
	created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS relay_attachments (
	id TEXT PRIMARY KEY,
	relay_node_id TEXT NOT NULL,
	exit_node_id TEXT NOT NULL,
	created_at TEXT NOT NULL,
	UNIQUE(relay_node_id, exit_node_id)
);
CREATE INDEX IF NOT EXISTS idx_relay_att_relay ON relay_attachments(relay_node_id);
CREATE INDEX IF NOT EXISTS idx_relay_att_exit ON relay_attachments(exit_node_id);

CREATE TABLE IF NOT EXISTS exit_pending_cleanups (
	exit_node_id TEXT NOT NULL,
	slot_id TEXT NOT NULL,
	created_at TEXT NOT NULL,
	PRIMARY KEY (exit_node_id, slot_id)
);

CREATE TABLE IF NOT EXISTS exit_installers (
	id TEXT PRIMARY KEY,
	name TEXT NOT NULL,
	name_prefix TEXT NOT NULL DEFAULT '',
	token_hash TEXT UNIQUE NOT NULL,
	token_enc TEXT NOT NULL,
	share_token_hash TEXT NOT NULL DEFAULT '',
	share_token_enc TEXT NOT NULL DEFAULT '',
	public_download INTEGER NOT NULL DEFAULT 1,
	relay_node_id TEXT NOT NULL DEFAULT '',
	relay_transport TEXT NOT NULL DEFAULT 'auto',
	install_mode TEXT NOT NULL DEFAULT 'auto',
	tags_json TEXT NOT NULL DEFAULT '[]',
	max_uses INTEGER NOT NULL DEFAULT 0,
	used_count INTEGER NOT NULL DEFAULT 0,
	expires_at TEXT,
	revoked INTEGER NOT NULL DEFAULT 0,
	last_used_at TEXT,
	created_at TEXT NOT NULL,
	updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS hub_jobs (
	id TEXT PRIMARY KEY,
	kind TEXT NOT NULL,
	node_id TEXT NOT NULL DEFAULT '',
	target_node_id TEXT NOT NULL DEFAULT '',
	status TEXT NOT NULL,
	total INTEGER NOT NULL DEFAULT 0,
	done INTEGER NOT NULL DEFAULT 0,
	succeeded INTEGER NOT NULL DEFAULT 0,
	failed INTEGER NOT NULL DEFAULT 0,
	message TEXT NOT NULL DEFAULT '',
	last_error TEXT NOT NULL DEFAULT '',
	created_at TEXT NOT NULL,
	updated_at TEXT NOT NULL,
	finished_at TEXT
);
CREATE INDEX IF NOT EXISTS idx_hub_jobs_node_created ON hub_jobs(node_id, created_at DESC);
`

// HubRepo persists Central Hub state with AES-256-GCM encryption for proxy passwords and CF tokens.
type HubRepo struct {
	db     *sql.DB
	cipher *auth.CipherBox
}

// OpenHubRepo opens and migrates the Hub SQLite DB.
func OpenHubRepo(path string, cipher *auth.CipherBox) (*HubRepo, error) {
	sqldb, err := OpenSQLite(path)
	if err != nil {
		return nil, err
	}
	if _, err := sqldb.Exec(hubInitSQL); err != nil {
		_ = sqldb.Close()
		return nil, fmt.Errorf("migrate hub db: %w", err)
	}
	if err := EnsureColumns(sqldb, "enroll_tokens", []struct{ Name, Def string }{
		{"node_kind", "TEXT NOT NULL DEFAULT 'ipv6'"},
		{"relay_node_id", "TEXT NOT NULL DEFAULT ''"},
	}); err != nil {
		_ = sqldb.Close()
		return nil, err
	}
	if err := EnsureColumns(sqldb, "nodes", []struct{ Name, Def string }{
		{"node_kind", "TEXT NOT NULL DEFAULT 'ipv6'"},
		{"host_id", "TEXT NOT NULL DEFAULT ''"},
		{"singbox_version", "TEXT NOT NULL DEFAULT ''"},
		{"relay_public_addr", "TEXT NOT NULL DEFAULT ''"},
		{"os_type", "TEXT NOT NULL DEFAULT ''"},
		{"arch", "TEXT NOT NULL DEFAULT ''"},
		{"ipv4_ready", "INTEGER NOT NULL DEFAULT 0"},
		{"ipv6_base_ready", "INTEGER NOT NULL DEFAULT 0"},
		{"ipv6_multi_ready", "INTEGER NOT NULL DEFAULT 0"},
		{"ipv6_multi_reason", "TEXT NOT NULL DEFAULT ''"},
		{"exit_max_conns", "INTEGER NOT NULL DEFAULT 0"},
	}); err != nil {
		_ = sqldb.Close()
		return nil, err
	}
	proxyCols := []struct{ Name, Def string }{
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
	}
	if err := EnsureColumns(sqldb, "hub_node_proxies", proxyCols); err != nil {
		_ = sqldb.Close()
		return nil, err
	}
	if err := EnsureColumns(sqldb, "hub_node_proxies_staging", proxyCols); err != nil {
		_ = sqldb.Close()
		return nil, err
	}
	if err := EnsureColumns(sqldb, "exit_installers", []struct{ Name, Def string }{
		{"share_token_hash", "TEXT NOT NULL DEFAULT ''"},
		{"share_token_enc", "TEXT NOT NULL DEFAULT ''"},
		{"public_download", "INTEGER NOT NULL DEFAULT 1"},
	}); err != nil {
		_ = sqldb.Close()
		return nil, err
	}
	if err := EnsureColumns(sqldb, "pending_fleet_forwards", []struct{ Name, Def string }{
        {"source_proxy_id", "TEXT NOT NULL DEFAULT ''"},
    }); err != nil {
        _ = sqldb.Close()
        return nil, err
    }
    if err := EnsureColumns(sqldb, "quick_rotate_tokens", []struct{ Name, Def string }{
		{"proxy_id", "TEXT NOT NULL DEFAULT ''"},
	}); err != nil {
		_ = sqldb.Close()
		return nil, err
	}
	if _, err := sqldb.Exec(`CREATE UNIQUE INDEX IF NOT EXISTS idx_hub_proxy_identity ON hub_node_proxies(node_id, proxy_id) WHERE proxy_id <> ''`); err != nil {
		_ = sqldb.Close()
		return nil, err
	}
	_, _ = sqldb.Exec(`CREATE INDEX IF NOT EXISTS idx_exit_installers_share_hash ON exit_installers(share_token_hash)`)
	_, _ = sqldb.Exec(`CREATE INDEX IF NOT EXISTS idx_hub_proxies_exit ON hub_node_proxies(relay_exit_node_id)`)
	r := &HubRepo{db: sqldb, cipher: cipher}
	r.repairHMAMillisecondExpiries()
	return r, nil
}

// repairHMAMillisecondExpiries auto-fixes legacy HMA meta.expires_at values that were formatted
// from Avast millisecond timestamps as seconds (e.g. "59538-03-28" -> "2027-xx-xx").
func (r *HubRepo) repairHMAMillisecondExpiries() {
	if r.cipher == nil {
		return
	}
	rows, err := r.db.Query(`SELECT id, secret_enc, meta_json FROM vpn_accounts WHERE provider = 'hma'`)
	if err != nil {
		return
	}
	type fixItem struct {
		id      string
		metaStr string
	}
	var updates []fixItem
	for rows.Next() {
		var id, secEnc, metaStr string
		if rows.Scan(&id, &secEnc, &metaStr) != nil {
			continue
		}
		var meta map[string]string
		if json.Unmarshal([]byte(metaStr), &meta) != nil || meta == nil {
			continue
		}
		exp := meta["expires_at"]
		// Normal ISO date is 10 chars (YYYY-MM-DD); >10 chars means year > 9999 (ms treated as sec)
		if len(exp) <= 10 {
			continue
		}
		plain, err := r.cipher.Decrypt(secEnc)
		if err != nil {
			continue
		}
		var sec struct {
			LicenseExpiresUnix int64 `json:"license_expires_unix"`
		}
		if json.Unmarshal([]byte(plain), &sec) != nil || sec.LicenseExpiresUnix <= 0 {
			continue
		}
		var fixed string
		if sec.LicenseExpiresUnix >= 1_000_000_000_000 {
			fixed = time.UnixMilli(sec.LicenseExpiresUnix).UTC().Format("2006-01-02")
		} else {
			fixed = time.Unix(sec.LicenseExpiresUnix, 0).UTC().Format("2006-01-02")
		}
		meta["expires_at"] = fixed
		if b, err := json.Marshal(meta); err == nil {
			updates = append(updates, fixItem{id: id, metaStr: string(b)})
		}
	}
	_ = rows.Close()
	for _, u := range updates {
		_, _ = r.db.Exec(`UPDATE vpn_accounts SET meta_json = ? WHERE id = ?`, u.metaStr, u.id)
	}
}

func (r *HubRepo) DB() *sql.DB  { return r.db }
func (r *HubRepo) Close() error { return r.db.Close() }

func (r *HubRepo) GetMeta(ctx context.Context, key string) (string, error) {
	var v string
	err := r.db.QueryRowContext(ctx, `SELECT value FROM hub_meta WHERE key = ?`, key).Scan(&v)
	if errors.Is(err, sql.ErrNoRows) {
		return "", nil
	}
	return v, err
}

func (r *HubRepo) SetMeta(ctx context.Context, key, val string) error {
	_, err := r.db.ExecContext(ctx,
		`INSERT INTO hub_meta(key, value) VALUES(?, ?) ON CONFLICT(key) DO UPDATE SET value=excluded.value`,
		key, val,
	)
	return err
}

func (r *HubRepo) GetSecretMeta(ctx context.Context, key string) (string, error) {
	enc, err := r.GetMeta(ctx, key)
	if err != nil || enc == "" {
		return "", err
	}
	return r.cipher.Decrypt(enc)
}

func (r *HubRepo) SetSecretMeta(ctx context.Context, key, plain string) error {
	enc, err := r.cipher.Encrypt(plain)
	if err != nil {
		return err
	}
	return r.SetMeta(ctx, key, enc)
}

// --- Users & Sessions ---

func (r *HubRepo) EnsureAdminUser(ctx context.Context, username, plainPass string) (bool, error) {
	var count int
	if err := r.db.QueryRowContext(ctx, `SELECT COUNT(*) FROM users`).Scan(&count); err != nil {
		return false, err
	}
	if count > 0 {
		return false, nil
	}
	hash, err := auth.HashPassword(plainPass)
	if err != nil {
		return false, err
	}
	_, err = r.db.ExecContext(ctx,
		`INSERT INTO users(id, username, password_hash, created_at) VALUES(?, ?, ?, ?)`,
		uuid.NewString(), username, hash, time.Now().UTC().Format(time.RFC3339Nano),
	)
	return err == nil, err
}

func (r *HubRepo) VerifyUser(ctx context.Context, username, plainPass string) (string, bool, error) {
	var id, hash string
	err := r.db.QueryRowContext(ctx, `SELECT id, password_hash FROM users WHERE username = ?`, username).Scan(&id, &hash)
	if errors.Is(err, sql.ErrNoRows) {
		return "", false, nil
	}
	if err != nil {
		return "", false, err
	}
	return id, auth.VerifyPassword(hash, plainPass), nil
}

func (r *HubRepo) UpdateUserPassword(ctx context.Context, userID, newPlain string) error {
	hash, err := auth.HashPassword(newPlain)
	if err != nil {
		return err
	}
	_, err = r.db.ExecContext(ctx, `UPDATE users SET password_hash = ? WHERE id = ?`, hash, userID)
	return err
}

type SessionRecord struct {
	ID        string
	UserID    string
	Username  string
	CSRFToken string
	ExpiresAt time.Time
}

func (r *HubRepo) CreateSession(ctx context.Context, userID string, ttl time.Duration) (*SessionRecord, error) {
	sid, err := auth.RandomTokenURL(32)
	if err != nil {
		return nil, err
	}
	csrf, err := auth.RandomTokenURL(24)
	if err != nil {
		return nil, err
	}
	now := time.Now().UTC()
	exp := now.Add(ttl)
	_, err = r.db.ExecContext(ctx,
		`INSERT INTO sessions(id, user_id, csrf_token, expires_at, created_at) VALUES(?, ?, ?, ?, ?)`,
		sid, userID, csrf, exp.Format(time.RFC3339Nano), now.Format(time.RFC3339Nano),
	)
	if err != nil {
		return nil, err
	}
	return &SessionRecord{ID: sid, UserID: userID, CSRFToken: csrf, ExpiresAt: exp}, nil
}

func (r *HubRepo) GetSession(ctx context.Context, sid string) (*SessionRecord, error) {
	var s SessionRecord
	var expStr string
	err := r.db.QueryRowContext(ctx, `
		SELECT s.id, s.user_id, u.username, s.csrf_token, s.expires_at
		FROM sessions s JOIN users u ON u.id = s.user_id
		WHERE s.id = ?
	`, sid).Scan(&s.ID, &s.UserID, &s.Username, &s.CSRFToken, &expStr)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	s.ExpiresAt, _ = time.Parse(time.RFC3339Nano, expStr)
	if time.Now().UTC().After(s.ExpiresAt) {
		_, _ = r.db.ExecContext(ctx, `DELETE FROM sessions WHERE id = ?`, sid)
		return nil, nil
	}
	return &s, nil
}

func (r *HubRepo) DeleteSession(ctx context.Context, sid string) error {
	_, err := r.db.ExecContext(ctx, `DELETE FROM sessions WHERE id = ?`, sid)
	return err
}

// --- API Keys ---

func (r *HubRepo) CreateAPIKey(ctx context.Context, name string, scopes, nodeIDs, tags []string) (*model.HubAPIKey, string, error) {
	secret, err := auth.RandomTokenURL(24)
	if err != nil {
		return nil, "", err
	}
	rawKey := "v6k_" + secret
	prefix := rawKey[:12]
	keyHash := auth.SHA256Hex(rawKey)
	if len(scopes) == 0 {
		scopes = []string{model.ScopeReadonly}
	}
	scB, _ := json.Marshal(scopes)
	ndB, _ := json.Marshal(nodeIDs)
	tgB, _ := json.Marshal(tags)
	now := time.Now().UTC()
	id := uuid.NewString()
	_, err = r.db.ExecContext(ctx, `
		INSERT INTO api_keys(id, name, prefix, key_hash, scopes_json, node_ids_json, tags_json, created_at)
		VALUES(?, ?, ?, ?, ?, ?, ?, ?)
	`, id, name, prefix, keyHash, string(scB), string(ndB), string(tgB), now.Format(time.RFC3339Nano))
	if err != nil {
		return nil, "", err
	}
	return &model.HubAPIKey{
		ID:        id,
		Name:      name,
		Prefix:    prefix,
		Scopes:    scopes,
		NodeIDs:   nodeIDs,
		Tags:      tags,
		CreatedAt: now,
	}, rawKey, nil
}

func (r *HubRepo) LookupAPIKey(ctx context.Context, rawKey string) (*model.HubAPIKey, error) {
	hash := auth.SHA256Hex(rawKey)
	var k model.HubAPIKey
	var scJ, ndJ, tgJ, created string
	var lastUsed sql.NullString
	err := r.db.QueryRowContext(ctx, `
		SELECT id, name, prefix, scopes_json, node_ids_json, tags_json, last_used_at, created_at
		FROM api_keys WHERE key_hash = ?
	`, hash).Scan(&k.ID, &k.Name, &k.Prefix, &scJ, &ndJ, &tgJ, &lastUsed, &created)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	_ = json.Unmarshal([]byte(scJ), &k.Scopes)
	_ = json.Unmarshal([]byte(ndJ), &k.NodeIDs)
	_ = json.Unmarshal([]byte(tgJ), &k.Tags)
	k.CreatedAt, _ = time.Parse(time.RFC3339Nano, created)
	if lastUsed.Valid && lastUsed.String != "" {
		if t, err := time.Parse(time.RFC3339Nano, lastUsed.String); err == nil {
			k.LastUsedAt = &t
		}
	}
	_, _ = r.db.ExecContext(ctx, `UPDATE api_keys SET last_used_at = ? WHERE id = ?`, time.Now().UTC().Format(time.RFC3339Nano), k.ID)
	return &k, nil
}

func (r *HubRepo) ListAPIKeys(ctx context.Context) ([]model.HubAPIKey, error) {
	rows, err := r.db.QueryContext(ctx, `
		SELECT id, name, prefix, scopes_json, node_ids_json, tags_json, last_used_at, created_at
		FROM api_keys ORDER BY created_at DESC
	`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []model.HubAPIKey
	for rows.Next() {
		var k model.HubAPIKey
		var scJ, ndJ, tgJ, created string
		var lastUsed sql.NullString
		if err := rows.Scan(&k.ID, &k.Name, &k.Prefix, &scJ, &ndJ, &tgJ, &lastUsed, &created); err != nil {
			return nil, err
		}
		_ = json.Unmarshal([]byte(scJ), &k.Scopes)
		_ = json.Unmarshal([]byte(ndJ), &k.NodeIDs)
		_ = json.Unmarshal([]byte(tgJ), &k.Tags)
		k.CreatedAt, _ = time.Parse(time.RFC3339Nano, created)
		if lastUsed.Valid && lastUsed.String != "" {
			if t, err := time.Parse(time.RFC3339Nano, lastUsed.String); err == nil {
				k.LastUsedAt = &t
			}
		}
		out = append(out, k)
	}
	return out, rows.Err()
}

func (r *HubRepo) DeleteAPIKey(ctx context.Context, id string) error {
	_, err := r.db.ExecContext(ctx, `DELETE FROM api_keys WHERE id = ?`, id)
	return err
}

// --- Enroll & Restore Tokens ---

type EnrollTokenRecord struct {
	NodeName    string
	NodeKind    string
	RelayNodeID string
	Tags        []string
	PortStart   int
	MaxProxies  int
	ExpiresAt   time.Time
}

func (r *HubRepo) CreateEnrollToken(ctx context.Context, nodeName string, tags []string, portStart, maxProxies int, ttl time.Duration) (string, time.Time, error) {
	return r.CreateEnrollTokenFull(ctx, nodeName, model.NodeKindIPv6, "", tags, portStart, maxProxies, ttl)
}

func (r *HubRepo) CreateEnrollTokenWithKind(ctx context.Context, nodeName, nodeKind string, tags []string, portStart, maxProxies int, ttl time.Duration) (string, time.Time, error) {
	return r.CreateEnrollTokenFull(ctx, nodeName, nodeKind, "", tags, portStart, maxProxies, ttl)
}

func (r *HubRepo) CreateEnrollTokenFull(ctx context.Context, nodeName, nodeKind, relayNodeID string, tags []string, portStart, maxProxies int, ttl time.Duration) (string, time.Time, error) {
	if ttl <= 0 {
		ttl = time.Hour
	}
	switch nodeKind {
	case model.NodeKindVPN, model.NodeKindRelay, model.NodeKindExit:
	default:
		nodeKind = model.NodeKindIPv6
	}
	if nodeKind == model.NodeKindExit {
		portStart = 0
		if maxProxies < 1 {
			maxProxies = 500
		}
	} else {
		if portStart < 1024 {
			switch nodeKind {
			case model.NodeKindVPN:
				portStart = 61000
			case model.NodeKindRelay:
				portStart = 50000
			default:
				portStart = 60000
			}
		}
		if maxProxies < 1 {
			if nodeKind == model.NodeKindVPN {
				maxProxies = 30
			} else {
				maxProxies = 1000
			}
		}
	}
	raw, err := auth.RandomTokenURL(24)
	if err != nil {
		return "", time.Time{}, err
	}
	now := time.Now().UTC()
	exp := now.Add(ttl)
	tgB, _ := json.Marshal(tags)
	_, err = r.db.ExecContext(ctx, `
		INSERT INTO enroll_tokens(token_hash, node_name, node_kind, relay_node_id, tags_json, port_start, max_proxies, expires_at, created_at)
		VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?)
	`, auth.SHA256Hex(raw), nodeName, nodeKind, strings.TrimSpace(relayNodeID), string(tgB), portStart, maxProxies, exp.Format(time.RFC3339Nano), now.Format(time.RFC3339Nano))
	return raw, exp, err
}

// ConsumeEnrollToken validates and marks a single-use enroll token as used atomically.
func (r *HubRepo) ConsumeEnrollToken(ctx context.Context, rawToken, expectedKind string) (*EnrollTokenRecord, error) {
	hash := auth.SHA256Hex(rawToken)
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()

	var rec EnrollTokenRecord
	var tgJ, expStr string
	var usedAt sql.NullString
	err = tx.QueryRowContext(ctx, `
		SELECT node_name, node_kind, relay_node_id, tags_json, port_start, max_proxies, expires_at, used_at
		FROM enroll_tokens WHERE token_hash = ?
	`, hash).Scan(&rec.NodeName, &rec.NodeKind, &rec.RelayNodeID, &tgJ, &rec.PortStart, &rec.MaxProxies, &expStr, &usedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, errors.New("invalid enroll token")
	}
	if err != nil {
		return nil, err
	}
	if usedAt.Valid && usedAt.String != "" {
		return nil, errors.New("enroll token already used")
	}
	rec.ExpiresAt, _ = time.Parse(time.RFC3339Nano, expStr)
	if time.Now().UTC().After(rec.ExpiresAt) {
		return nil, errors.New("enroll token expired")
	}
	tokKind := rec.NodeKind
	if tokKind == "" {
		tokKind = model.NodeKindIPv6
	}
	if expectedKind != "" && expectedKind != tokKind {
		return nil, fmt.Errorf("enroll token này dành cho node loại %q, nhưng agent gửi loại %q", tokKind, expectedKind)
	}
	_ = json.Unmarshal([]byte(tgJ), &rec.Tags)
	if _, err := tx.ExecContext(ctx, `UPDATE enroll_tokens SET used_at = ? WHERE token_hash = ?`, time.Now().UTC().Format(time.RFC3339Nano), hash); err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return &rec, nil
}

func (r *HubRepo) CreateRestoreToken(ctx context.Context, nodeID string, ttl time.Duration) (string, time.Time, error) {
	if ttl <= 0 {
		ttl = time.Hour
	}
	raw, err := auth.RandomTokenURL(24)
	if err != nil {
		return "", time.Time{}, err
	}
	now := time.Now().UTC()
	exp := now.Add(ttl)
	_, err = r.db.ExecContext(ctx, `
		INSERT INTO restore_tokens(token_hash, node_id, expires_at, created_at) VALUES(?, ?, ?, ?)
	`, auth.SHA256Hex(raw), nodeID, exp.Format(time.RFC3339Nano), now.Format(time.RFC3339Nano))
	return raw, exp, err
}

func (r *HubRepo) ConsumeRestoreToken(ctx context.Context, nodeID, rawToken string) error {
	hash := auth.SHA256Hex(rawToken)
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()

	var dbNodeID, expStr string
	var usedAt sql.NullString
	err = tx.QueryRowContext(ctx, `
		SELECT node_id, expires_at, used_at FROM restore_tokens WHERE token_hash = ?
	`, hash).Scan(&dbNodeID, &expStr, &usedAt)
	if errors.Is(err, sql.ErrNoRows) {
		return errors.New("invalid restore token")
	}
	if err != nil {
		return err
	}
	if dbNodeID != nodeID {
		return errors.New("restore token does not match node_id")
	}
	if usedAt.Valid && usedAt.String != "" {
		return errors.New("restore token already used")
	}
	exp, _ := time.Parse(time.RFC3339Nano, expStr)
	if time.Now().UTC().After(exp) {
		return errors.New("restore token expired")
	}
	if _, err := tx.ExecContext(ctx, `UPDATE restore_tokens SET used_at = ? WHERE token_hash = ?`, time.Now().UTC().Format(time.RFC3339Nano), hash); err != nil {
		return err
	}
	return tx.Commit()
}

// --- Domains (Cloudflare Zones) ---

func (r *HubRepo) UpsertDomain(ctx context.Context, zoneName, zoneID, cfToken string, autoDDNS bool) (*model.HubDomain, error) {
	enc, err := r.cipher.Encrypt(cfToken)
	if err != nil {
		return nil, err
	}
	now := time.Now().UTC()
	id := uuid.NewString()
	_, err = r.db.ExecContext(ctx, `
		INSERT INTO domains(id, zone_name, zone_id, cf_token_enc, auto_ddns, created_at, updated_at)
		VALUES(?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(zone_name) DO UPDATE SET
			zone_id=excluded.zone_id,
			cf_token_enc=CASE WHEN excluded.cf_token_enc != '' THEN excluded.cf_token_enc ELSE domains.cf_token_enc END,
			auto_ddns=excluded.auto_ddns,
			updated_at=excluded.updated_at
	`, id, strings.ToLower(strings.TrimSpace(zoneName)), strings.TrimSpace(zoneID), enc, boolInt(autoDDNS),
		now.Format(time.RFC3339Nano), now.Format(time.RFC3339Nano))
	if err != nil {
		return nil, err
	}
	return r.GetDomainByName(ctx, zoneName)
}

func (r *HubRepo) GetDomain(ctx context.Context, id string) (*model.HubDomain, string, error) {
	var d model.HubDomain
	var enc, created, updated string
	var auto int
	err := r.db.QueryRowContext(ctx, `
		SELECT id, zone_name, zone_id, cf_token_enc, auto_ddns, created_at, updated_at
		FROM domains WHERE id = ?
	`, id).Scan(&d.ID, &d.ZoneName, &d.ZoneID, &enc, &auto, &created, &updated)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, "", nil
	}
	if err != nil {
		return nil, "", err
	}
	d.AutoDDNS = auto != 0
	d.HasToken = enc != ""
	d.CreatedAt, _ = time.Parse(time.RFC3339Nano, created)
	d.UpdatedAt, _ = time.Parse(time.RFC3339Nano, updated)
	plain, err := r.cipher.Decrypt(enc)
	return &d, plain, err
}

func (r *HubRepo) GetDomainByName(ctx context.Context, zoneName string) (*model.HubDomain, error) {
	var d model.HubDomain
	var enc, created, updated string
	var auto int
	err := r.db.QueryRowContext(ctx, `
		SELECT id, zone_name, zone_id, cf_token_enc, auto_ddns, created_at, updated_at
		FROM domains WHERE zone_name = ?
	`, strings.ToLower(strings.TrimSpace(zoneName))).Scan(&d.ID, &d.ZoneName, &d.ZoneID, &enc, &auto, &created, &updated)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	d.AutoDDNS = auto != 0
	d.HasToken = enc != ""
	d.CreatedAt, _ = time.Parse(time.RFC3339Nano, created)
	d.UpdatedAt, _ = time.Parse(time.RFC3339Nano, updated)
	return &d, nil
}

func (r *HubRepo) ListDomains(ctx context.Context) ([]model.HubDomain, error) {
	rows, err := r.db.QueryContext(ctx, `
		SELECT id, zone_name, zone_id, cf_token_enc, auto_ddns, created_at, updated_at
		FROM domains ORDER BY zone_name ASC
	`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []model.HubDomain
	for rows.Next() {
		var d model.HubDomain
		var enc, created, updated string
		var auto int
		if err := rows.Scan(&d.ID, &d.ZoneName, &d.ZoneID, &enc, &auto, &created, &updated); err != nil {
			return nil, err
		}
		d.AutoDDNS = auto != 0
		d.HasToken = enc != ""
		d.CreatedAt, _ = time.Parse(time.RFC3339Nano, created)
		d.UpdatedAt, _ = time.Parse(time.RFC3339Nano, updated)
		out = append(out, d)
	}
	return out, rows.Err()
}

func (r *HubRepo) DeleteDomain(ctx context.Context, id string) error {
	_, err := r.db.ExecContext(ctx, `DELETE FROM domains WHERE id = ?`, id)
	return err
}

// --- Nodes ---

func (r *HubRepo) CreateNode(ctx context.Context, n model.HubNode) (*model.HubNode, error) {
	if n.ID == "" {
		n.ID = "node_" + strings.ReplaceAll(uuid.NewString(), "-", "")[:12]
	}
	if n.NodeKind == "" {
		n.NodeKind = model.NodeKindIPv6
	}
	if n.HostID == "" {
		n.HostID = n.MachineID
	}
	now := time.Now().UTC()
	n.CreatedAt = now
	n.UpdatedAt = now
	tgB, _ := json.Marshal(n.Tags)
	_, err := r.db.ExecContext(ctx, `
		INSERT INTO nodes(
			id, node_kind, host_id, name, tags_json, public_key_b64, machine_id, boot_id, driver, singbox_version, iface,
			ipv4_lan, ipv4_public, ipv6_base, ipv6_subnet, prefix_len, port_start, max_proxies,
			relay_public_addr, os_type, arch, ipv4_ready, ipv6_base_ready, ipv6_multi_ready, ipv6_multi_reason,
			version, last_seen_at, created_at, updated_at
		) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
	`, n.ID, n.NodeKind, n.HostID, n.Name, string(tgB), n.PublicKeyB64, n.MachineID, n.BootID, n.Driver, n.SingBoxVersion, n.Iface,
		n.IPv4LAN, n.IPv4Public, n.IPv6Base, n.IPv6Subnet, n.PrefixLen, n.PortStart, n.MaxProxies,
		n.RelayPublicAddr, n.OSType, n.Arch, boolInt(n.IPv4Ready), boolInt(n.IPv6BaseReady), boolInt(n.IPv6MultiReady), n.IPv6MultiReason,
		n.Version, now.Format(time.RFC3339Nano), now.Format(time.RFC3339Nano), now.Format(time.RFC3339Nano))
	if err != nil {
		return nil, err
	}
	return r.GetNode(ctx, n.ID)
}

func (r *HubRepo) GetNode(ctx context.Context, id string) (*model.HubNode, error) {
	row := r.db.QueryRowContext(ctx, `
		SELECT n.id, n.node_kind, n.host_id, n.name, n.tags_json, n.public_key_b64, n.machine_id, n.boot_id, n.driver, n.singbox_version, n.iface,
		       n.ipv4_lan, n.ipv4_public, n.pending_ipv4, n.pending_ipv4_hits,
		       n.ipv6_base, n.ipv6_subnet, n.prefix_len, n.port_start, n.max_proxies,
		       n.domain_id, n.subdomain, n.fqdn, n.cf_record_id,
		       n.db_epoch, n.last_applied_rev, n.session_epoch, n.revoked, n.version,
		       n.relay_public_addr, n.os_type, n.arch, n.ipv4_ready, n.ipv6_base_ready, n.ipv6_multi_ready, n.ipv6_multi_reason, n.exit_max_conns,
		       n.last_seen_at, n.created_at, n.updated_at,
		       CASE WHEN n.node_kind = 'exit'
		            THEN (SELECT COUNT(*) FROM hub_node_proxies p WHERE p.relay_exit_node_id = n.id)
		            ELSE (SELECT COUNT(*) FROM hub_node_proxies p WHERE p.node_id = n.id)
		       END
		FROM nodes n WHERE n.id = ?
	`, id)
	n, err := scanHubNode(row)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	return &n, nil
}

func (r *HubRepo) ListNodes(ctx context.Context) ([]model.HubNode, error) {
	rows, err := r.db.QueryContext(ctx, `
		SELECT n.id, n.node_kind, n.host_id, n.name, n.tags_json, n.public_key_b64, n.machine_id, n.boot_id, n.driver, n.singbox_version, n.iface,
		       n.ipv4_lan, n.ipv4_public, n.pending_ipv4, n.pending_ipv4_hits,
		       n.ipv6_base, n.ipv6_subnet, n.prefix_len, n.port_start, n.max_proxies,
		       n.domain_id, n.subdomain, n.fqdn, n.cf_record_id,
		       n.db_epoch, n.last_applied_rev, n.session_epoch, n.revoked, n.version,
		       n.relay_public_addr, n.os_type, n.arch, n.ipv4_ready, n.ipv6_base_ready, n.ipv6_multi_ready, n.ipv6_multi_reason, n.exit_max_conns,
		       n.last_seen_at, n.created_at, n.updated_at,
		       CASE WHEN n.node_kind = 'exit'
		            THEN (SELECT COUNT(*) FROM hub_node_proxies p WHERE p.relay_exit_node_id = n.id)
		            ELSE (SELECT COUNT(*) FROM hub_node_proxies p WHERE p.node_id = n.id)
		       END
		FROM nodes n ORDER BY n.name ASC
	`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []model.HubNode
	for rows.Next() {
		n, err := scanHubNode(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, n)
	}
	return out, rows.Err()
}

func (r *HubRepo) UpdateNodeSingBoxVersion(ctx context.Context, nodeID, sbVer string) error {
	if sbVer == "" {
		return nil
	}
	_, err := r.db.ExecContext(ctx, `UPDATE nodes SET singbox_version = ?, updated_at = ? WHERE id = ?`,
		sbVer, time.Now().UTC().Format(time.RFC3339Nano), nodeID)
	return err
}

func (r *HubRepo) UpdateNodeSessionInfo(ctx context.Context, nodeID, bootID, driver, subnet, base, version string, sessionEpoch int64) error {
	now := time.Now().UTC().Format(time.RFC3339Nano)
	_, err := r.db.ExecContext(ctx, `
		UPDATE nodes SET
			boot_id = COALESCE(NULLIF(?, ''), boot_id),
			driver = COALESCE(NULLIF(?, ''), driver),
			ipv6_subnet = COALESCE(NULLIF(?, ''), ipv6_subnet),
			ipv6_base = COALESCE(NULLIF(?, ''), ipv6_base),
			version = COALESCE(NULLIF(?, ''), version),
			session_epoch = ?,
			last_seen_at = ?,
			updated_at = ?
		WHERE id = ?
	`, bootID, driver, subnet, base, version, sessionEpoch, now, now, nodeID)
	return err
}

func (r *HubRepo) UpdateNodeIPv4State(ctx context.Context, nodeID, ipv4Public, pendingIP string, pendingHits int) error {
	_, err := r.db.ExecContext(ctx, `
		UPDATE nodes SET ipv4_public = ?, pending_ipv4 = ?, pending_ipv4_hits = ?, updated_at = ?
		WHERE id = ?
	`, ipv4Public, pendingIP, pendingHits, time.Now().UTC().Format(time.RFC3339Nano), nodeID)
	return err
}

func (r *HubRepo) UpdateNodeDNS(ctx context.Context, nodeID, domainID, subdomain, fqdn, cfRecordID string) error {
	_, err := r.db.ExecContext(ctx, `
		UPDATE nodes SET domain_id = ?, subdomain = ?, fqdn = ?, cf_record_id = ?, updated_at = ?
		WHERE id = ?
	`, domainID, subdomain, fqdn, cfRecordID, time.Now().UTC().Format(time.RFC3339Nano), nodeID)
	return err
}

func (r *HubRepo) UpdateNodeQuotaAndMeta(ctx context.Context, nodeID, name string, tags []string, portStart, maxProxies int) error {
	tgB, _ := json.Marshal(tags)
	_, err := r.db.ExecContext(ctx, `
		UPDATE nodes SET name = ?, tags_json = ?, port_start = ?, max_proxies = ?, updated_at = ?
		WHERE id = ?
	`, name, string(tgB), portStart, maxProxies, time.Now().UTC().Format(time.RFC3339Nano), nodeID)
	return err
}

func (r *HubRepo) SetNodeRevoked(ctx context.Context, nodeID string, revoked bool) error {
	_, err := r.db.ExecContext(ctx, `UPDATE nodes SET revoked = ?, updated_at = ? WHERE id = ?`,
		boolInt(revoked), time.Now().UTC().Format(time.RFC3339Nano), nodeID)
	return err
}

func (r *HubRepo) RebindNodeIdentity(ctx context.Context, nodeID, pubKeyB64, machineID, bootID, ipv4Pub, subnet, base string, prefixLen int) error {
	now := time.Now().UTC().Format(time.RFC3339Nano)
	_, err := r.db.ExecContext(ctx, `
		UPDATE nodes SET
			public_key_b64 = ?,
			machine_id = ?,
			boot_id = ?,
			ipv4_public = COALESCE(NULLIF(?, ''), ipv4_public),
			ipv6_subnet = COALESCE(NULLIF(?, ''), ipv6_subnet),
			ipv6_base = COALESCE(NULLIF(?, ''), ipv6_base),
			prefix_len = CASE WHEN ? > 0 THEN ? ELSE prefix_len END,
			revoked = 0,
			db_epoch = '',
			last_applied_rev = 0,
			updated_at = ?
		WHERE id = ?
	`, pubKeyB64, machineID, bootID, ipv4Pub, subnet, base, prefixLen, prefixLen, now, nodeID)
	return err
}

func (r *HubRepo) DeleteNode(ctx context.Context, nodeID string) error {
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()

	// Find accounts leased to this node so we can recompute remaining partitions cleanly
	var affectedAccs []string
	if rows, qerr := tx.QueryContext(ctx, `SELECT DISTINCT account_id FROM vpn_account_leases WHERE node_id = ?`, nodeID); qerr == nil {
		for rows.Next() {
			var accID string
			if rows.Scan(&accID) == nil {
				affectedAccs = append(affectedAccs, accID)
			}
		}
		_ = rows.Close()
	}
	_, _ = tx.ExecContext(ctx, `DELETE FROM vpn_account_leases WHERE node_id = ?`, nodeID)
	for _, accID := range affectedAccs {
		_, _ = recomputeAccountPartitionsTx(ctx, tx, accID)
	}
	_, _ = tx.ExecContext(ctx, `DELETE FROM relay_attachments WHERE relay_node_id = ? OR exit_node_id = ?`, nodeID, nodeID)
	_, _ = tx.ExecContext(ctx, `UPDATE exit_installers SET relay_node_id = '' WHERE relay_node_id = ?`, nodeID)
	_, _ = tx.ExecContext(ctx, `DELETE FROM exit_pending_cleanups WHERE exit_node_id = ?`, nodeID)
	_, _ = tx.ExecContext(ctx, `DELETE FROM quick_rotate_tokens WHERE node_id = ?`, nodeID)
	_, _ = tx.ExecContext(ctx, `DELETE FROM hub_node_proxies WHERE node_id = ?`, nodeID)
	_, _ = tx.ExecContext(ctx, `DELETE FROM hub_node_proxies_staging WHERE node_id = ?`, nodeID)
	_, err = tx.ExecContext(ctx, `DELETE FROM nodes WHERE id = ?`, nodeID)
	if err != nil {
		return err
	}
	return tx.Commit()
}

// --- Encrypted Mirror Sync (Outbox + Atomic Staging Swap) ---

// ApplyOutboxEvents applies ordered Node outbox events inside one SQLite TX.
func (r *HubRepo) ApplyOutboxEvents(ctx context.Context, nodeID, dbEpoch string, events []model.OutboxEvent) (int64, error) {
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()

	var curEpoch string
	var lastRev int64
	if err := tx.QueryRowContext(ctx, `SELECT db_epoch, last_applied_rev FROM nodes WHERE id = ?`, nodeID).Scan(&curEpoch, &lastRev); err != nil {
		return 0, err
	}
	if curEpoch == "" {
		curEpoch = dbEpoch
	} else if curEpoch != dbEpoch {
		return lastRev, fmt.Errorf("db_epoch mismatch: hub=%s node=%s", curEpoch, dbEpoch)
	}

	maxRev := lastRev
	for _, ev := range events {
		if ev.Rev <= lastRev {
			continue // idempotent dedupe
		}
		switch ev.EventType {
		case model.EventProxyUpsert, model.EventProxyPortMoved:
			var p model.Proxy
			if ev.EventType == model.EventProxyPortMoved {
				var move model.ProxyPortMoved
				if err := json.Unmarshal(ev.Payload, &move); err != nil {
					return lastRev, err
				}
				if err := applyMirrorPortMove(ctx, tx, nodeID, move); err != nil {
					return lastRev, err
				}
				p = move.Proxy
			} else if err := json.Unmarshal(ev.Payload, &p); err != nil {
				return lastRev, err
			}
			encPass, err := r.cipher.Encrypt(p.Password)
			if err != nil {
				return lastRev, err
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
			if _, err := tx.ExecContext(ctx, `
				INSERT INTO hub_node_proxies(
					node_id, port, backend, protocol, username, password_enc, egress_ip, egress_family,
					proxy_id, legacy_relay_port,
					ipv4_fallback, shared_base, enabled, auto_rotate_min, idle_disconnect_min, generation,
					note, vpn_lease_id, vpn_provider, vpn_location, vpn_server_ip,
					vpn_rotate_scope, vpn_rotate_pool_json, forward_json,
					relay_exit_node_id, relay_exit_slot_id,
					relay_strategy, relay_pool_scope, relay_exit_pool_json, relay_tag_filter_json,
					relay_failback_mode, relay_rotate_mode,
					expires_at, bandwidth_limit_bytes, bandwidth_used_bytes, speed_limit_kbps,
					ip_whitelist_json, auth_mode, disable_reason,
					last_rotated_at, updated_at
				) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
				ON CONFLICT(node_id, port) DO UPDATE SET
					proxy_id=excluded.proxy_id, legacy_relay_port=excluded.legacy_relay_port,
				backend=excluded.backend,
					protocol=excluded.protocol,
					username=excluded.username,
					password_enc=excluded.password_enc,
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
			`, nodeID, p.Port, backend, p.Protocol, p.Username, encPass, p.EgressIP, p.EgressFamily,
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
				time.Now().UTC().Format(time.RFC3339Nano)); err != nil {
				return lastRev, err
			}

			if p.RelayExitSlotID != "" && p.RelayExitNodeID != "" {
				if _, err := tx.ExecContext(ctx, `INSERT INTO exit_port_bindings(exit_node_id, slot_id, port)
                    SELECT id, ?, ? FROM nodes WHERE id = ? AND NOT revoked
                    ON CONFLICT(exit_node_id, slot_id) DO UPDATE SET port = excluded.port`,
					p.RelayExitSlotID, p.Port, p.RelayExitNodeID); err != nil {
					return lastRev, err
				}
			}
			if _, err := tx.ExecContext(ctx, `UPDATE quick_rotate_tokens SET proxy_id = ?
                WHERE node_id = ? AND port = ? AND proxy_id = ''`, p.ID, nodeID, p.Port); err != nil {
				return lastRev, err
			}

		case model.EventProxyDelete:
			var del struct {
				Port int `json:"port"`
			}
			if err := json.Unmarshal(ev.Payload, &del); err == nil && del.Port > 0 {
				if _, err := tx.ExecContext(ctx, `DELETE FROM hub_node_proxies WHERE node_id = ? AND port = ?`, nodeID, del.Port); err != nil {
					return lastRev, err
				}
				if err := deleteProxyHubDependencies(ctx, tx, nodeID, del.Port); err != nil {
					return lastRev, err
				}
			}

		case model.EventProxyDeleteBatch:
			var del struct {
				Ports []int `json:"ports"`
			}
			if err := json.Unmarshal(ev.Payload, &del); err == nil && len(del.Ports) > 0 {
				for _, port := range del.Ports {
					if port <= 0 {
						continue
					}
					if _, err := tx.ExecContext(ctx, `DELETE FROM hub_node_proxies WHERE node_id = ? AND port = ?`, nodeID, port); err != nil {
						return lastRev, err
					}
					if err := deleteProxyHubDependencies(ctx, tx, nodeID, port); err != nil {
						return lastRev, err
					}
				}
			}
		}
		if ev.Rev > maxRev {
			maxRev = ev.Rev
		}
	}

	if _, err := tx.ExecContext(ctx, `
		UPDATE nodes SET db_epoch = ?, last_applied_rev = ?, updated_at = ? WHERE id = ?
	`, curEpoch, maxRev, time.Now().UTC().Format(time.RFC3339Nano), nodeID); err != nil {
		return lastRev, err
	}
	if err := tx.Commit(); err != nil {
		return lastRev, err
	}
	return maxRev, nil
}

// InsertSnapshotStaging appends one snapshot page into the staging table (F5).
func (r *HubRepo) InsertSnapshotStaging(ctx context.Context, syncID, nodeID string, proxies []model.Proxy) error {
	if len(proxies) == 0 {
		return nil
	}
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()

	now := time.Now().UTC().Format(time.RFC3339Nano)
	for _, p := range proxies {
		encPass, err := r.cipher.Encrypt(p.Password)
		if err != nil {
			return err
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
		if _, err := tx.ExecContext(ctx, `
			INSERT INTO hub_node_proxies_staging(
				sync_id, node_id, port, backend, protocol, username, password_enc, egress_ip, egress_family,
					proxy_id, legacy_relay_port,
				ipv4_fallback, shared_base, enabled, auto_rotate_min, idle_disconnect_min, generation,
				note, vpn_lease_id, vpn_provider, vpn_location, vpn_server_ip,
				vpn_rotate_scope, vpn_rotate_pool_json, forward_json,
				relay_exit_node_id, relay_exit_slot_id,
				relay_strategy, relay_pool_scope, relay_exit_pool_json, relay_tag_filter_json,
				relay_failback_mode, relay_rotate_mode,
				expires_at, bandwidth_limit_bytes, bandwidth_used_bytes, speed_limit_kbps,
				ip_whitelist_json, auth_mode, disable_reason,
				last_rotated_at, updated_at
			) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
			ON CONFLICT(sync_id, node_id, port) DO UPDATE SET
				proxy_id=excluded.proxy_id, legacy_relay_port=excluded.legacy_relay_port,
				backend=excluded.backend, protocol=excluded.protocol, username=excluded.username, password_enc=excluded.password_enc,
				egress_ip=excluded.egress_ip, egress_family=excluded.egress_family,
				ipv4_fallback=excluded.ipv4_fallback, shared_base=excluded.shared_base,
				enabled=excluded.enabled, auto_rotate_min=excluded.auto_rotate_min,
				idle_disconnect_min=excluded.idle_disconnect_min,
				generation=excluded.generation, note=excluded.note,
				vpn_lease_id=excluded.vpn_lease_id, vpn_provider=excluded.vpn_provider,
				vpn_location=excluded.vpn_location, vpn_server_ip=excluded.vpn_server_ip,
				vpn_rotate_scope=excluded.vpn_rotate_scope, vpn_rotate_pool_json=excluded.vpn_rotate_pool_json,
				forward_json=excluded.forward_json,
				relay_exit_node_id=excluded.relay_exit_node_id, relay_exit_slot_id=excluded.relay_exit_slot_id,
				relay_strategy=excluded.relay_strategy, relay_pool_scope=excluded.relay_pool_scope,
				relay_exit_pool_json=excluded.relay_exit_pool_json, relay_tag_filter_json=excluded.relay_tag_filter_json,
				relay_failback_mode=excluded.relay_failback_mode, relay_rotate_mode=excluded.relay_rotate_mode,
				expires_at=excluded.expires_at, bandwidth_limit_bytes=excluded.bandwidth_limit_bytes,
				bandwidth_used_bytes=excluded.bandwidth_used_bytes, speed_limit_kbps=excluded.speed_limit_kbps,
				ip_whitelist_json=excluded.ip_whitelist_json, auth_mode=excluded.auth_mode,
				disable_reason=excluded.disable_reason,
				last_rotated_at=excluded.last_rotated_at, updated_at=excluded.updated_at
		`, syncID, nodeID, p.Port, backend, p.Protocol, p.Username, encPass, p.EgressIP, p.EgressFamily,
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
			lastRot, now); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// CommitSnapshotStaging atomically swaps staging rows into hub_node_proxies and updates (db_epoch, rev).
func (r *HubRepo) CommitSnapshotStaging(ctx context.Context, syncID, nodeID, dbEpoch string, rev int64) error {
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()

	if _, err := tx.ExecContext(ctx, `INSERT INTO exit_port_bindings(exit_node_id, slot_id, port)
        SELECT s.relay_exit_node_id, s.relay_exit_slot_id, s.port
        FROM hub_node_proxies_staging s
        JOIN nodes e ON e.id = s.relay_exit_node_id
        LEFT JOIN hub_node_proxies p ON p.node_id = s.node_id AND p.proxy_id = s.proxy_id
        WHERE s.sync_id = ? AND s.node_id = ? AND s.relay_exit_slot_id <> '' AND s.proxy_id <> ''
            AND (p.port IS NULL OR p.port <> s.port)
        ON CONFLICT(exit_node_id, slot_id) DO UPDATE SET port = excluded.port`, syncID, nodeID); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM hub_node_proxies WHERE node_id = ?`, nodeID); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `
		INSERT INTO hub_node_proxies(
			node_id, port, backend, protocol, username, password_enc, egress_ip, egress_family,
					proxy_id, legacy_relay_port,
			ipv4_fallback, shared_base, enabled, auto_rotate_min, idle_disconnect_min, generation,
			note, vpn_lease_id, vpn_provider, vpn_location, vpn_server_ip,
			vpn_rotate_scope, vpn_rotate_pool_json, forward_json,
			relay_exit_node_id, relay_exit_slot_id,
			relay_strategy, relay_pool_scope, relay_exit_pool_json, relay_tag_filter_json,
			relay_failback_mode, relay_rotate_mode,
			expires_at, bandwidth_limit_bytes, bandwidth_used_bytes, speed_limit_kbps,
			ip_whitelist_json, auth_mode, disable_reason,
			last_rotated_at, updated_at
		)
		SELECT node_id, port, backend, protocol, username, password_enc, egress_ip, egress_family,
					proxy_id, legacy_relay_port,
		       ipv4_fallback, shared_base, enabled, auto_rotate_min, idle_disconnect_min, generation,
		       note, vpn_lease_id, vpn_provider, vpn_location, vpn_server_ip,
		       vpn_rotate_scope, vpn_rotate_pool_json, forward_json,
		       relay_exit_node_id, relay_exit_slot_id,
		       relay_strategy, relay_pool_scope, relay_exit_pool_json, relay_tag_filter_json,
		       relay_failback_mode, relay_rotate_mode,
		       expires_at, bandwidth_limit_bytes, bandwidth_used_bytes, speed_limit_kbps,
		       ip_whitelist_json, auth_mode, disable_reason,
		       last_rotated_at, updated_at
		FROM hub_node_proxies_staging WHERE sync_id = ? AND node_id = ?
	`, syncID, nodeID); err != nil {
		return err
	}
	if err := reconcileQuickRotatePorts(ctx, tx, nodeID); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM hub_node_proxies_staging WHERE sync_id = ?`, syncID); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `
		UPDATE nodes SET db_epoch = ?, last_applied_rev = ?, updated_at = ? WHERE id = ?
	`, dbEpoch, rev, time.Now().UTC().Format(time.RFC3339Nano), nodeID); err != nil {
		return err
	}
	return tx.Commit()
}

// CleanupSnapshotStaging discards abandoned staging rows on failed snapshot sync.
func (r *HubRepo) CleanupSnapshotStaging(ctx context.Context, syncID string) {
	_, _ = r.db.ExecContext(ctx, `DELETE FROM hub_node_proxies_staging WHERE sync_id = ?`, syncID)
}

// ProxyQueryFilter filters Fleet Mirror proxy queries.
type ProxyQueryFilter struct {
	Port            int
	ProxyID         string
	NodeIDs         []string
	Backend         string
	RelayExitNodeID string
	Protocol        string
	Family          string
	Search          string
	IncludeSecrets  bool
	Limit           int
	Offset          int
}

// QueryFleetProxies reads mirrored proxies across nodes, decrypting passwords ONLY if IncludeSecrets is true.
func (r *HubRepo) QueryFleetProxies(ctx context.Context, f ProxyQueryFilter) ([]model.HubMirrorProxy, error) {
	var where []string
	var args []any

	if len(f.NodeIDs) > 0 {
		ph := make([]string, len(f.NodeIDs))
		for i, id := range f.NodeIDs {
			ph[i] = "?"
			args = append(args, id)
		}
		where = append(where, "p.node_id IN ("+strings.Join(ph, ",")+")")
	}
	if f.Port > 0 {
		where = append(where, "p.port = ?")
		args = append(args, f.Port)
	}
	if f.ProxyID != "" {
		where = append(where, "p.proxy_id = ?")
		args = append(args, f.ProxyID)
	}
	if f.Backend != "" {
		where = append(where, "p.backend = ?")
		args = append(args, f.Backend)
	}
	if f.RelayExitNodeID != "" {
		where = append(where, "p.relay_exit_node_id = ?")
		args = append(args, f.RelayExitNodeID)
	}
	if f.Protocol != "" {
		where = append(where, "p.protocol = ?")
		args = append(args, f.Protocol)
	}
	if f.Family != "" {
		where = append(where, "p.egress_family = ?")
		args = append(args, f.Family)
	}
	if f.Search != "" {
		q := "%" + f.Search + "%"
		where = append(where, "(CAST(p.port AS TEXT) LIKE ? OR p.username LIKE ? OR p.egress_ip LIKE ? OR p.note LIKE ? OR p.vpn_location LIKE ? OR p.vpn_provider LIKE ? OR p.forward_json LIKE ? OR n.name LIKE ? OR n.ipv4_public LIKE ? OR n.fqdn LIKE ? OR COALESCE(ex.name, '') LIKE ?)")
		args = append(args, q, q, q, q, q, q, q, q, q, q, q)
	}

	query := `
		SELECT p.node_id, n.node_kind, n.name, n.ipv4_public, n.fqdn,
		       p.proxy_id, p.legacy_relay_port, n.port_start, n.max_proxies,
		       p.port, p.backend, p.protocol, p.username, p.password_enc, p.egress_ip, p.egress_family,
		       p.ipv4_fallback, p.shared_base, p.enabled, p.auto_rotate_min, p.idle_disconnect_min, p.generation,
		       p.note, p.vpn_lease_id, p.vpn_provider, p.vpn_location, p.vpn_server_ip,
		       p.vpn_rotate_scope, p.vpn_rotate_pool_json, p.forward_json,
		       p.relay_exit_node_id, COALESCE(ex.name, ''), p.relay_exit_slot_id,
		       p.relay_strategy, p.relay_pool_scope, p.relay_exit_pool_json, p.relay_tag_filter_json,
		       p.relay_failback_mode, p.relay_rotate_mode,
		       p.expires_at, p.bandwidth_limit_bytes, p.bandwidth_used_bytes, p.speed_limit_kbps,
		       p.ip_whitelist_json, p.auth_mode, p.disable_reason,
		       p.last_rotated_at, p.updated_at,
		       CASE WHEN q.token_hash IS NOT NULL THEN 1 ELSE 0 END
		FROM hub_node_proxies p
		JOIN nodes n ON n.id = p.node_id
		LEFT JOIN nodes ex ON ex.id = p.relay_exit_node_id
		LEFT JOIN quick_rotate_tokens q ON q.node_id = p.node_id AND q.port = p.port
		    AND (q.proxy_id = '' OR q.proxy_id = p.proxy_id)
	`
	if len(where) > 0 {
		query += " WHERE " + strings.Join(where, " AND ")
	}
	query += " ORDER BY n.name ASC, p.port ASC"
	if f.Limit > 0 {
		query += fmt.Sprintf(" LIMIT %d OFFSET %d", f.Limit, max(f.Offset, 0))
	}

	rows, err := r.db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []model.HubMirrorProxy
	for rows.Next() {
		var m model.HubMirrorProxy
		var encPass, updated, poolJSON, forwardJSON, relayPoolJSON, relayTagJSON, wlJSON string
		var lastRot, expiresAt sql.NullString
		var v4fb, shared, enabled, hasQR int
		if err := rows.Scan(
			&m.NodeID, &m.NodeKind, &m.NodeName, &m.NodeIPv4, &m.NodeFQDN,
			&m.ProxyID, &m.LegacyRelayPort, &m.NodePortStart, &m.NodeMaxProxies,
			&m.Port, &m.Backend, &m.Protocol, &m.Username, &encPass, &m.EgressIP, &m.EgressFamily,
			&v4fb, &shared, &enabled, &m.AutoRotateMin, &m.IdleDisconnectMin, &m.Generation,
			&m.Note, &m.VPNLeaseID, &m.VPNProvider, &m.VPNLocation, &m.VPNServerIP,
			&m.VPNRotateScope, &poolJSON, &forwardJSON,
			&m.RelayExitNodeID, &m.RelayExitNodeName, &m.RelayExitSlotID,
			&m.RelayStrategy, &m.RelayPoolScope, &relayPoolJSON, &relayTagJSON,
			&m.RelayFailbackMode, &m.RelayRotateMode,
			&expiresAt, &m.BandwidthLimitBytes, &m.BandwidthUsedBytes, &m.SpeedLimitKbps,
			&wlJSON, &m.AuthMode, &m.DisableReason,
			&lastRot, &updated, &hasQR,
		); err != nil {
			return nil, err
		}
		if poolJSON != "" {
			_ = json.Unmarshal([]byte(poolJSON), &m.VPNRotatePool)
		}
		if forwardJSON != "" {
			var ft model.ProxyForwardInfo
			if json.Unmarshal([]byte(forwardJSON), &ft) == nil && (ft.Kind != "" || ft.Addr != "") {
				m.ForwardTarget = &ft
			}
		}
		if relayPoolJSON != "" {
			_ = json.Unmarshal([]byte(relayPoolJSON), &m.RelayExitPool)
		}
		if relayTagJSON != "" {
			_ = json.Unmarshal([]byte(relayTagJSON), &m.RelayTagFilter)
		}
		if wlJSON != "" {
			_ = json.Unmarshal([]byte(wlJSON), &m.IPWhitelist)
		}
		m.AuthMode = model.NormalizeAuthMode(m.AuthMode)
		if m.Backend == "" {
			m.Backend = model.BackendNative
		}
		if m.NodeKind == "" {
			m.NodeKind = model.NodeKindIPv6
		}
		m.IPv4Fallback = v4fb != 0
		m.SharedBase = shared != 0
		m.Enabled = enabled != 0
		m.HasRotateLink = hasQR != 0
		if f.IncludeSecrets && encPass != "" {
			if plain, err := r.cipher.Decrypt(encPass); err == nil {
				m.Password = plain
			}
		}
		if expiresAt.Valid && expiresAt.String != "" {
			if t, err := time.Parse(time.RFC3339Nano, expiresAt.String); err == nil {
				m.ExpiresAt = &t
			}
		}
		if lastRot.Valid && lastRot.String != "" {
			if t, err := time.Parse(time.RFC3339Nano, lastRot.String); err == nil {
				m.LastRotatedAt = &t
			}
		}
		m.UpdatedAt, _ = time.Parse(time.RFC3339Nano, updated)
		out = append(out, m)
	}
	return out, rows.Err()
}

// GetNodeProxiesDecrypted returns all mirrored proxies for a node with plaintext passwords (for F6 restore).
func (r *HubRepo) GetNodeProxiesDecrypted(ctx context.Context, nodeID string) ([]model.Proxy, error) {
	list, err := r.QueryFleetProxies(ctx, ProxyQueryFilter{
		NodeIDs:        []string{nodeID},
		IncludeSecrets: true,
	})
	if err != nil {
		return nil, err
	}
	out := make([]model.Proxy, 0, len(list))
	for _, m := range list {
		out = append(out, model.Proxy{
			ID:                  m.ProxyID,
			LegacyRelayPort:     m.LegacyRelayPort,
			Port:                m.Port,
			Backend:             m.Backend,
			Protocol:            m.Protocol,
			Username:            m.Username,
			Password:            m.Password,
			EgressIP:            m.EgressIP,
			EgressFamily:        m.EgressFamily,
			IPv4Fallback:        m.IPv4Fallback,
			SharedBase:          m.SharedBase,
			Enabled:             m.Enabled,
			AutoRotateMin:       m.AutoRotateMin,
			IdleDisconnectMin:   m.IdleDisconnectMin,
			Generation:          m.Generation,
			Note:                m.Note,
			VPNLeaseID:          m.VPNLeaseID,
			VPNProvider:         m.VPNProvider,
			VPNLocation:         m.VPNLocation,
			VPNServerIP:         m.VPNServerIP,
			VPNRotateScope:      m.VPNRotateScope,
			VPNRotatePool:       m.VPNRotatePool,
			ForwardTarget:       m.ForwardTarget,
			RelayExitNodeID:     m.RelayExitNodeID,
			RelayExitSlotID:     m.RelayExitSlotID,
			RelayStrategy:       m.RelayStrategy,
			RelayPoolScope:      m.RelayPoolScope,
			RelayExitPool:       m.RelayExitPool,
			RelayTagFilter:      m.RelayTagFilter,
			RelayFailbackMode:   m.RelayFailbackMode,
			RelayRotateMode:     m.RelayRotateMode,
			ExpiresAt:           m.ExpiresAt,
			BandwidthLimitBytes: m.BandwidthLimitBytes,
			BandwidthUsedBytes:  m.BandwidthUsedBytes,
			SpeedLimitKbps:      m.SpeedLimitKbps,
			IPWhitelist:         m.IPWhitelist,
			AuthMode:            m.AuthMode,
			DisableReason:       m.DisableReason,
			LastRotatedAt:       m.LastRotatedAt,
			UpdatedAt:           m.UpdatedAt,
		})
	}
	return out, nil
}

// GetMirroredProxy fetches a single mirrored proxy by (nodeID, port), optionally decrypting its password.
func (r *HubRepo) GetMirroredProxy(ctx context.Context, nodeID string, port int, includeSecrets bool) (*model.HubMirrorProxy, error) {
	list, err := r.QueryFleetProxies(ctx, ProxyQueryFilter{
		NodeIDs:        []string{nodeID},
		IncludeSecrets: includeSecrets,
		Port:           port,
	})
	if err != nil {
		return nil, err
	}
	for i := range list {
		if list[i].Port == port {
			m := list[i]
			return &m, nil
		}
	}
	return nil, nil
}

// --- Quick Rotate Tokens (128-bit token, SHA-256 stored, 1 per port) ---

func (r *HubRepo) IssueQuickRotateToken(ctx context.Context, nodeID string, port int) (string, error) {
	raw, err := auth.RandomTokenURL(16) // 128-bit entropy
	if err != nil {
		return "", err
	}
	hash := auth.SHA256Hex(raw)
	now := time.Now().UTC().Format(time.RFC3339Nano)
	_, err = r.db.ExecContext(ctx, `
		INSERT INTO quick_rotate_tokens(node_id, port, token_hash, created_at, proxy_id)
        VALUES(?, ?, ?, ?, COALESCE((SELECT proxy_id FROM hub_node_proxies WHERE node_id = ? AND port = ?), ''))
		ON CONFLICT(node_id, port) DO UPDATE SET
			token_hash=excluded.token_hash,
			proxy_id=excluded.proxy_id,
			last_rotated_at=NULL,
			created_at=excluded.created_at
	`, nodeID, port, hash, now, nodeID, port)
	return raw, err
}

func (r *HubRepo) RevokeQuickRotateToken(ctx context.Context, nodeID string, port int) error {
	_, err := r.db.ExecContext(ctx, `DELETE FROM quick_rotate_tokens WHERE node_id = ? AND port = ?`, nodeID, port)
	return err
}

type QuickRotateRecord struct {
	ProxyID       string
	NodeID        string
	Port          int
	LastRotatedAt *time.Time
}

func (r *HubRepo) LookupQuickRotateToken(ctx context.Context, rawToken string) (*QuickRotateRecord, error) {
	hash := auth.SHA256Hex(rawToken)
	var rec QuickRotateRecord
	var lastRot sql.NullString
	err := r.db.QueryRowContext(ctx, `
		SELECT node_id, port, proxy_id, last_rotated_at FROM quick_rotate_tokens WHERE token_hash = ?
	`, hash).Scan(&rec.NodeID, &rec.Port, &rec.ProxyID, &lastRot)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if lastRot.Valid && lastRot.String != "" {
		if t, err := time.Parse(time.RFC3339Nano, lastRot.String); err == nil {
			rec.LastRotatedAt = &t
		}
	}
	return &rec, nil
}

func (r *HubRepo) TouchQuickRotateTime(ctx context.Context, nodeID string, port int) error {
	_, err := r.db.ExecContext(ctx, `
		UPDATE quick_rotate_tokens SET last_rotated_at = ? WHERE node_id = ? AND port = ?
	`, time.Now().UTC().Format(time.RFC3339Nano), nodeID, port)
	return err
}

// ClaimQuickRotateCooldown atomically verifies cooldown and claims the rotation timestamp in a single TX.
// Returns retryAfterSec > 0 if the cooldown is still active (without mutating last_rotated_at).
func (r *HubRepo) ClaimQuickRotateCooldown(ctx context.Context, nodeID string, port int, cooldown time.Duration) (int, error) {
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()

	var lastRot sql.NullString
	if err := tx.QueryRowContext(ctx, `
		SELECT last_rotated_at FROM quick_rotate_tokens WHERE node_id = ? AND port = ?
	`, nodeID, port).Scan(&lastRot); err != nil {
		return 0, err
	}
	now := time.Now().UTC()
	if lastRot.Valid && lastRot.String != "" {
		if t, perr := time.Parse(time.RFC3339Nano, lastRot.String); perr == nil {
			elapsed := now.Sub(t)
			if elapsed < cooldown {
				retryAfter := int((cooldown - elapsed).Seconds()) + 1
				return retryAfter, nil
			}
		}
	}
	if _, err := tx.ExecContext(ctx, `
		UPDATE quick_rotate_tokens SET last_rotated_at = ? WHERE node_id = ? AND port = ?
	`, now.Format(time.RFC3339Nano), nodeID, port); err != nil {
		return 0, err
	}
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	return 0, nil
}

// --- Alerts ---

func (r *HubRepo) RecordAlert(ctx context.Context, severity, category, nodeID, message string) error {
	_, err := r.db.ExecContext(ctx, `
		INSERT INTO alerts(severity, category, node_id, message, created_at) VALUES(?, ?, ?, ?, ?)
	`, severity, category, nodeID, message, time.Now().UTC().Format(time.RFC3339Nano))
	return err
}

func (r *HubRepo) ListAlerts(ctx context.Context, limit int) ([]model.HubAlert, error) {
	if limit <= 0 {
		limit = 50
	}
	rows, err := r.db.QueryContext(ctx, `
		SELECT id, severity, category, node_id, message, created_at
		FROM alerts ORDER BY id DESC LIMIT ?
	`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []model.HubAlert
	for rows.Next() {
		var a model.HubAlert
		var created string
		if err := rows.Scan(&a.ID, &a.Severity, &a.Category, &a.NodeID, &a.Message, &created); err != nil {
			return nil, err
		}
		a.CreatedAt, _ = time.Parse(time.RFC3339Nano, created)
		out = append(out, a)
	}
	return out, rows.Err()
}

func scanHubNode(s rowScanner) (model.HubNode, error) {
	var n model.HubNode
	var tgJ, created, updated string
	var lastSeen sql.NullString
	var revoked, v4Ready, v6BaseReady, v6MultiReady int
	err := s.Scan(
		&n.ID, &n.NodeKind, &n.HostID, &n.Name, &tgJ, &n.PublicKeyB64, &n.MachineID, &n.BootID, &n.Driver, &n.SingBoxVersion, &n.Iface,
		&n.IPv4LAN, &n.IPv4Public, &n.PendingIPv4, &n.PendingIPv4Hits,
		&n.IPv6Base, &n.IPv6Subnet, &n.PrefixLen, &n.PortStart, &n.MaxProxies,
		&n.DomainID, &n.Subdomain, &n.FQDN, &n.CFRecordID,
		&n.DBEpoch, &n.LastAppliedRev, &n.SessionEpoch, &revoked, &n.Version,
		&n.RelayPublicAddr, &n.OSType, &n.Arch, &v4Ready, &v6BaseReady, &v6MultiReady, &n.IPv6MultiReason, &n.ExitMaxConns,
		&lastSeen, &created, &updated, &n.ProxyCount,
	)
	if err == nil {
		n.IPv4Ready = v4Ready != 0
		n.IPv6BaseReady = v6BaseReady != 0
		n.IPv6MultiReady = v6MultiReady != 0
	}
	if err != nil {
		return n, err
	}
	if n.NodeKind == "" {
		n.NodeKind = model.NodeKindIPv6
	}
	if n.HostID == "" {
		n.HostID = n.MachineID
	}
	_ = json.Unmarshal([]byte(tgJ), &n.Tags)
	if n.Tags == nil {
		n.Tags = []string{}
	}
	n.Revoked = revoked != 0
	if lastSeen.Valid && lastSeen.String != "" {
		if t, err := time.Parse(time.RFC3339Nano, lastSeen.String); err == nil {
			n.LastSeenAt = &t
		}
	}
	n.CreatedAt, _ = time.Parse(time.RFC3339Nano, created)
	n.UpdatedAt, _ = time.Parse(time.RFC3339Nano, updated)
	return n, nil
}

// --- VPN Accounts & Static Node Leases (C2 / C3 / H1) ---

func (r *HubRepo) CreateVPNAccount(ctx context.Context, name, provider, label, derivedSecretJSON string, meta map[string]string, maxConcurrent int) (*model.VPNAccount, error) {
	if strings.TrimSpace(name) == "" {
		return nil, errors.New("tên tài khoản VPN là bắt buộc")
	}
	if maxConcurrent < 1 {
		maxConcurrent = 1
	}
	secEnc, err := r.cipher.Encrypt(derivedSecretJSON)
	if err != nil {
		return nil, fmt.Errorf("encrypt vpn secret: %w", err)
	}
	metaB, _ := json.Marshal(meta)
	if len(metaB) == 0 || string(metaB) == "null" {
		metaB = []byte("{}")
	}
	now := time.Now().UTC()
	id := "vpn_" + strings.ReplaceAll(uuid.NewString(), "-", "")[:12]
	_, err = r.db.ExecContext(ctx, `
		INSERT INTO vpn_accounts(id, name, provider, label, secret_enc, meta_json, max_concurrent, created_at, updated_at)
		VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?)
	`, id, strings.TrimSpace(name), provider, strings.TrimSpace(label), secEnc, string(metaB), maxConcurrent,
		now.Format(time.RFC3339Nano), now.Format(time.RFC3339Nano))
	if err != nil {
		if strings.Contains(strings.ToLower(err.Error()), "unique") {
			return nil, fmt.Errorf("tài khoản VPN %q đã tồn tại", name)
		}
		return nil, err
	}
	acc, _, err := r.GetVPNAccount(ctx, id)
	return acc, err
}

func (r *HubRepo) GetVPNAccount(ctx context.Context, id string) (*model.VPNAccount, string, error) {
	var a model.VPNAccount
	var secEnc, metaStr, created, updated string
	err := r.db.QueryRowContext(ctx, `
		SELECT a.id, a.name, a.provider, a.label, a.secret_enc, a.meta_json, a.max_concurrent,
		       COALESCE((SELECT SUM(l.seat_budget) FROM vpn_account_leases l WHERE l.account_id = a.id), 0),
		       a.created_at, a.updated_at
		FROM vpn_accounts a WHERE a.id = ?
	`, id).Scan(&a.ID, &a.Name, &a.Provider, &a.Label, &secEnc, &metaStr, &a.MaxConcurrent, &a.AllocatedSeats, &created, &updated)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, "", nil
	}
	if err != nil {
		return nil, "", err
	}
	a.HasSecret = secEnc != ""
	if metaStr != "" {
		_ = json.Unmarshal([]byte(metaStr), &a.Meta)
	}
	a.CreatedAt, _ = time.Parse(time.RFC3339Nano, created)
	a.UpdatedAt, _ = time.Parse(time.RFC3339Nano, updated)
	plain, err := r.cipher.Decrypt(secEnc)
	return &a, plain, err
}

func (r *HubRepo) ListVPNAccounts(ctx context.Context) ([]model.VPNAccount, error) {
	rows, err := r.db.QueryContext(ctx, `
		SELECT a.id, a.name, a.provider, a.label, a.secret_enc, a.meta_json, a.max_concurrent,
		       COALESCE((SELECT SUM(l.seat_budget) FROM vpn_account_leases l WHERE l.account_id = a.id), 0),
		       a.created_at, a.updated_at
		FROM vpn_accounts a ORDER BY a.created_at DESC
	`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []model.VPNAccount
	for rows.Next() {
		var a model.VPNAccount
		var secEnc, metaStr, created, updated string
		if err := rows.Scan(&a.ID, &a.Name, &a.Provider, &a.Label, &secEnc, &metaStr, &a.MaxConcurrent, &a.AllocatedSeats, &created, &updated); err != nil {
			return nil, err
		}
		a.HasSecret = secEnc != ""
		if metaStr != "" {
			_ = json.Unmarshal([]byte(metaStr), &a.Meta)
		}
		a.CreatedAt, _ = time.Parse(time.RFC3339Nano, created)
		a.UpdatedAt, _ = time.Parse(time.RFC3339Nano, updated)
		out = append(out, a)
	}
	return out, rows.Err()
}

// UpdateVPNAccountSecretAndMeta updates a VPN account's encrypted secret and metadata (e.g. HMA credential refresh)
// and bumps lease revisions so affected VPN nodes receive the updated credentials.
func (r *HubRepo) UpdateVPNAccountSecretAndMeta(ctx context.Context, id, derivedSecretJSON string, meta map[string]string) (*model.VPNAccount, []string, error) {
	encSecret, err := r.cipher.Encrypt(derivedSecretJSON)
	if err != nil {
		return nil, nil, err
	}
	metaJSON := "{}"
	if len(meta) > 0 {
		if b, err := json.Marshal(meta); err == nil {
			metaJSON = string(b)
		}
	}
	now := time.Now().UTC().Format(time.RFC3339Nano)

	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, nil, err
	}
	defer tx.Rollback()

	res, err := tx.ExecContext(ctx, `
		UPDATE vpn_accounts SET secret_enc = ?, meta_json = ?, updated_at = ? WHERE id = ?
	`, encSecret, metaJSON, now, id)
	if err != nil {
		return nil, nil, err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return nil, nil, errors.New("không tìm thấy tài khoản VPN")
	}

	if _, err := tx.ExecContext(ctx, `
		UPDATE vpn_account_leases SET rev = rev + 1, updated_at = ? WHERE account_id = ?
	`, now, id); err != nil {
		return nil, nil, err
	}

	var nodeIDs []string
	rows, err := tx.QueryContext(ctx, `SELECT node_id FROM vpn_account_leases WHERE account_id = ?`, id)
	if err != nil {
		return nil, nil, err
	}
	for rows.Next() {
		var nid string
		if rows.Scan(&nid) == nil {
			nodeIDs = append(nodeIDs, nid)
		}
	}
	_ = rows.Close()

	if err := tx.Commit(); err != nil {
		return nil, nil, err
	}
	acc, _, err := r.GetVPNAccount(ctx, id)
	return acc, nodeIDs, err
}

// DeleteVPNAccount deletes a VPN account and all its node leases, returning affected node IDs.
func (r *HubRepo) DeleteVPNAccount(ctx context.Context, id string) ([]string, error) {
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()

	var nodeIDs []string
	rows, err := tx.QueryContext(ctx, `SELECT node_id FROM vpn_account_leases WHERE account_id = ?`, id)
	if err != nil {
		return nil, err
	}
	for rows.Next() {
		var nid string
		if rows.Scan(&nid) == nil {
			nodeIDs = append(nodeIDs, nid)
		}
	}
	_ = rows.Close()

	if _, err := tx.ExecContext(ctx, `DELETE FROM vpn_account_leases WHERE account_id = ?`, id); err != nil {
		return nil, err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM vpn_accounts WHERE id = ?`, id); err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return nodeIDs, nil
}

// UpsertVPNLease binds/updates a static seat_budget for (accountID, nodeID), enforces
// SUM(seat_budget) <= max_concurrent (C3), and recomputes disjoint server partitions (H1).
func (r *HubRepo) UpsertVPNLease(ctx context.Context, accountID, nodeID string, seatBudget int) (*model.VPNAccountLease, []string, error) {
	if seatBudget < 1 {
		return nil, nil, errors.New("seat_budget tối thiểu là 1")
	}
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, nil, err
	}
	defer tx.Rollback()

	var maxConc int
	var accName, provider string
	if err := tx.QueryRowContext(ctx, `SELECT name, provider, max_concurrent FROM vpn_accounts WHERE id = ?`, accountID).Scan(&accName, &provider, &maxConc); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, nil, errors.New("không tìm thấy tài khoản VPN")
		}
		return nil, nil, err
	}

	var nodeKind, nodeName string
	if err := tx.QueryRowContext(ctx, `SELECT node_kind, name FROM nodes WHERE id = ?`, nodeID).Scan(&nodeKind, &nodeName); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, nil, errors.New("không tìm thấy node")
		}
		return nil, nil, err
	}
	if nodeKind != model.NodeKindVPN {
		return nil, nil, fmt.Errorf("node %q là IPv6 node, chỉ có thể gán VPN lease cho VPN node (v6node-vpn)", nodeName)
	}

	var otherSeats int
	if err := tx.QueryRowContext(ctx, `
		SELECT COALESCE(SUM(seat_budget), 0) FROM vpn_account_leases WHERE account_id = ? AND node_id != ?
	`, accountID, nodeID).Scan(&otherSeats); err != nil {
		return nil, nil, err
	}
	if seatBudget < 1 || seatBudget > maxConc || otherSeats > maxConc-seatBudget {
		return nil, nil, fmt.Errorf("vượt quá max_concurrent của tài khoản %q (%d đã cấp cho node khác + %d > %d)", accName, otherSeats, seatBudget, maxConc)
	}

	now := time.Now().UTC().Format(time.RFC3339Nano)
	newID := "lease_" + strings.ReplaceAll(uuid.NewString(), "-", "")[:12]
	_, err = tx.ExecContext(ctx, `
		INSERT INTO vpn_account_leases(id, account_id, node_id, seat_budget, partition_index, partition_total, rev, created_at, updated_at)
		VALUES(?, ?, ?, ?, 0, 1, 1, ?, ?)
		ON CONFLICT(account_id, node_id) DO UPDATE SET
			seat_budget=excluded.seat_budget,
			rev=vpn_account_leases.rev + 1,
			updated_at=excluded.updated_at
	`, newID, accountID, nodeID, seatBudget, now, now)
	if err != nil {
		return nil, nil, err
	}

	affectedNodes, err := recomputeAccountPartitionsTx(ctx, tx, accountID)
	if err != nil {
		return nil, nil, err
	}

	var out model.VPNAccountLease
	var created, updated string
	if err := tx.QueryRowContext(ctx, `
		SELECT id, account_id, node_id, seat_budget, partition_index, partition_total, rev, created_at, updated_at
		FROM vpn_account_leases WHERE account_id = ? AND node_id = ?
	`, accountID, nodeID).Scan(
		&out.ID, &out.AccountID, &out.NodeID, &out.SeatBudget,
		&out.PartitionIndex, &out.PartitionTotal, &out.Rev, &created, &updated,
	); err != nil {
		return nil, nil, err
	}
	out.AccountName = accName
	out.Provider = provider
	out.NodeName = nodeName
	out.Owner = "hub"
	out.CreatedAt, _ = time.Parse(time.RFC3339Nano, created)
	out.UpdatedAt, _ = time.Parse(time.RFC3339Nano, updated)

	if err := tx.Commit(); err != nil {
		return nil, nil, err
	}
	return &out, affectedNodes, nil
}

// DeleteVPNLease removes a lease and recomputes partitions across remaining nodes for that account.
func (r *HubRepo) DeleteVPNLease(ctx context.Context, leaseID string) ([]string, error) {
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()

	var accountID, removedNodeID string
	if err := tx.QueryRowContext(ctx, `SELECT account_id, node_id FROM vpn_account_leases WHERE id = ?`, leaseID).Scan(&accountID, &removedNodeID); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, nil
		}
		return nil, err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM vpn_account_leases WHERE id = ?`, leaseID); err != nil {
		return nil, err
	}
	affected, err := recomputeAccountPartitionsTx(ctx, tx, accountID)
	if err != nil {
		return nil, err
	}
	affected = append(affected, removedNodeID)
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return affected, nil
}

func recomputeAccountPartitionsTx(ctx context.Context, tx *sql.Tx, accountID string) ([]string, error) {
	rows, err := tx.QueryContext(ctx, `
		SELECT id, node_id FROM vpn_account_leases WHERE account_id = ? ORDER BY node_id ASC
	`, accountID)
	if err != nil {
		return nil, err
	}
	type pair struct{ id, nodeID string }
	var list []pair
	for rows.Next() {
		var p pair
		if err := rows.Scan(&p.id, &p.nodeID); err != nil {
			_ = rows.Close()
			return nil, err
		}
		list = append(list, p)
	}
	_ = rows.Close()

	total := len(list)
	now := time.Now().UTC().Format(time.RFC3339Nano)
	affected := make([]string, 0, total)
	for idx, p := range list {
		affected = append(affected, p.nodeID)
		if _, err := tx.ExecContext(ctx, `
			UPDATE vpn_account_leases
			SET partition_index = ?, partition_total = ?, rev = rev + 1, updated_at = ?
			WHERE id = ?
		`, idx, total, now, p.id); err != nil {
			return nil, err
		}
	}
	return affected, nil
}

// ListVPNLeases returns leases (without decrypted secrets — safe for Web UI / API).
func (r *HubRepo) ListVPNLeases(ctx context.Context, accountID, nodeID string) ([]model.VPNAccountLease, error) {
	return r.queryVPNLeases(ctx, accountID, nodeID, false)
}

// ListVPNLeasesForNodeWithSecrets returns a node's leases WITH decrypted derived secrets (yamux push only).
func (r *HubRepo) ListVPNLeasesForNodeWithSecrets(ctx context.Context, nodeID string) ([]model.VPNAccountLease, error) {
	return r.queryVPNLeases(ctx, "", nodeID, true)
}

func (r *HubRepo) queryVPNLeases(ctx context.Context, accountID, nodeID string, includeSecret bool) ([]model.VPNAccountLease, error) {
	var where []string
	var args []any
	if accountID != "" {
		where = append(where, "l.account_id = ?")
		args = append(args, accountID)
	}
	if nodeID != "" {
		where = append(where, "l.node_id = ?")
		args = append(args, nodeID)
	}
	q := `
		SELECT l.id, l.account_id, a.name, a.provider, l.node_id, n.name,
		       l.seat_budget, l.partition_index, l.partition_total, l.rev,
		       a.meta_json, a.secret_enc, l.created_at, l.updated_at
		FROM vpn_account_leases l
		JOIN vpn_accounts a ON a.id = l.account_id
		JOIN nodes n ON n.id = l.node_id
	`
	if len(where) > 0 {
		q += " WHERE " + strings.Join(where, " AND ")
	}
	q += " ORDER BY a.name ASC, n.name ASC"

	rows, err := r.db.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []model.VPNAccountLease
	for rows.Next() {
		var l model.VPNAccountLease
		var metaStr, secEnc, created, updated string
		if err := rows.Scan(
			&l.ID, &l.AccountID, &l.AccountName, &l.Provider, &l.NodeID, &l.NodeName,
			&l.SeatBudget, &l.PartitionIndex, &l.PartitionTotal, &l.Rev,
			&metaStr, &secEnc, &created, &updated,
		); err != nil {
			return nil, err
		}
		l.Owner = "hub"
		if metaStr != "" {
			_ = json.Unmarshal([]byte(metaStr), &l.Meta)
		}
		if includeSecret && secEnc != "" {
			plain, err := r.cipher.Decrypt(secEnc)
			if err != nil {
				return nil, fmt.Errorf("decrypt lease %s secret: %w", l.ID, err)
			}
			l.DerivedSecretJSON = plain
		}
		l.CreatedAt, _ = time.Parse(time.RFC3339Nano, created)
		l.UpdatedAt, _ = time.Parse(time.RFC3339Nano, updated)
		out = append(out, l)
	}
	return out, rows.Err()
}
