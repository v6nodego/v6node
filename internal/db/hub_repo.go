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
	name TEXT UNIQUE NOT NULL,
	tags_json TEXT NOT NULL DEFAULT '[]',
	public_key_b64 TEXT NOT NULL,
	machine_id TEXT NOT NULL DEFAULT '',
	boot_id TEXT NOT NULL DEFAULT '',
	driver TEXT NOT NULL DEFAULT '',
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
	last_rotated_at TEXT,
	updated_at TEXT NOT NULL,
	PRIMARY KEY (sync_id, node_id, port)
);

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
	return &HubRepo{db: sqldb, cipher: cipher}, nil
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
	NodeName   string
	Tags       []string
	PortStart  int
	MaxProxies int
	ExpiresAt  time.Time
}

func (r *HubRepo) CreateEnrollToken(ctx context.Context, nodeName string, tags []string, portStart, maxProxies int, ttl time.Duration) (string, time.Time, error) {
	if ttl <= 0 {
		ttl = time.Hour
	}
	if portStart < 1024 {
		portStart = 60000
	}
	if maxProxies < 1 {
		maxProxies = 1000
	}
	raw, err := auth.RandomTokenURL(24)
	if err != nil {
		return "", time.Time{}, err
	}
	now := time.Now().UTC()
	exp := now.Add(ttl)
	tgB, _ := json.Marshal(tags)
	_, err = r.db.ExecContext(ctx, `
		INSERT INTO enroll_tokens(token_hash, node_name, tags_json, port_start, max_proxies, expires_at, created_at)
		VALUES(?, ?, ?, ?, ?, ?, ?)
	`, auth.SHA256Hex(raw), nodeName, string(tgB), portStart, maxProxies, exp.Format(time.RFC3339Nano), now.Format(time.RFC3339Nano))
	return raw, exp, err
}

// ConsumeEnrollToken validates and marks a single-use enroll token as used atomically.
func (r *HubRepo) ConsumeEnrollToken(ctx context.Context, rawToken string) (*EnrollTokenRecord, error) {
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
		SELECT node_name, tags_json, port_start, max_proxies, expires_at, used_at
		FROM enroll_tokens WHERE token_hash = ?
	`, hash).Scan(&rec.NodeName, &tgJ, &rec.PortStart, &rec.MaxProxies, &expStr, &usedAt)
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
	now := time.Now().UTC()
	n.CreatedAt = now
	n.UpdatedAt = now
	tgB, _ := json.Marshal(n.Tags)
	_, err := r.db.ExecContext(ctx, `
		INSERT INTO nodes(
			id, name, tags_json, public_key_b64, machine_id, boot_id, driver, iface,
			ipv4_lan, ipv4_public, ipv6_base, ipv6_subnet, prefix_len, port_start, max_proxies,
			version, last_seen_at, created_at, updated_at
		) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
	`, n.ID, n.Name, string(tgB), n.PublicKeyB64, n.MachineID, n.BootID, n.Driver, n.Iface,
		n.IPv4LAN, n.IPv4Public, n.IPv6Base, n.IPv6Subnet, n.PrefixLen, n.PortStart, n.MaxProxies,
		n.Version, now.Format(time.RFC3339Nano), now.Format(time.RFC3339Nano), now.Format(time.RFC3339Nano))
	if err != nil {
		return nil, err
	}
	return r.GetNode(ctx, n.ID)
}

func (r *HubRepo) GetNode(ctx context.Context, id string) (*model.HubNode, error) {
	row := r.db.QueryRowContext(ctx, `
		SELECT n.id, n.name, n.tags_json, n.public_key_b64, n.machine_id, n.boot_id, n.driver, n.iface,
		       n.ipv4_lan, n.ipv4_public, n.pending_ipv4, n.pending_ipv4_hits,
		       n.ipv6_base, n.ipv6_subnet, n.prefix_len, n.port_start, n.max_proxies,
		       n.domain_id, n.subdomain, n.fqdn, n.cf_record_id,
		       n.db_epoch, n.last_applied_rev, n.session_epoch, n.revoked, n.version,
		       n.last_seen_at, n.created_at, n.updated_at,
		       (SELECT COUNT(*) FROM hub_node_proxies p WHERE p.node_id = n.id)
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
		SELECT n.id, n.name, n.tags_json, n.public_key_b64, n.machine_id, n.boot_id, n.driver, n.iface,
		       n.ipv4_lan, n.ipv4_public, n.pending_ipv4, n.pending_ipv4_hits,
		       n.ipv6_base, n.ipv6_subnet, n.prefix_len, n.port_start, n.max_proxies,
		       n.domain_id, n.subdomain, n.fqdn, n.cf_record_id,
		       n.db_epoch, n.last_applied_rev, n.session_epoch, n.revoked, n.version,
		       n.last_seen_at, n.created_at, n.updated_at,
		       (SELECT COUNT(*) FROM hub_node_proxies p WHERE p.node_id = n.id)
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
		case model.EventProxyUpsert:
			var p model.Proxy
			if err := json.Unmarshal(ev.Payload, &p); err != nil {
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
			if _, err := tx.ExecContext(ctx, `
				INSERT INTO hub_node_proxies(
					node_id, port, protocol, username, password_enc, egress_ip, egress_family,
					ipv4_fallback, shared_base, enabled, auto_rotate_min, generation,
					note, last_rotated_at, updated_at
				) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
				ON CONFLICT(node_id, port) DO UPDATE SET
					protocol=excluded.protocol,
					username=excluded.username,
					password_enc=excluded.password_enc,
					egress_ip=excluded.egress_ip,
					egress_family=excluded.egress_family,
					ipv4_fallback=excluded.ipv4_fallback,
					shared_base=excluded.shared_base,
					enabled=excluded.enabled,
					auto_rotate_min=excluded.auto_rotate_min,
					generation=excluded.generation,
					note=excluded.note,
					last_rotated_at=excluded.last_rotated_at,
					updated_at=excluded.updated_at
			`, nodeID, p.Port, p.Protocol, p.Username, encPass, p.EgressIP, p.EgressFamily,
				boolInt(p.IPv4Fallback), boolInt(p.SharedBase), boolInt(p.Enabled),
				p.AutoRotateMin, p.Generation, p.Note, lastRot,
				time.Now().UTC().Format(time.RFC3339Nano)); err != nil {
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
				_, _ = tx.ExecContext(ctx, `DELETE FROM quick_rotate_tokens WHERE node_id = ? AND port = ?`, nodeID, del.Port)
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
		if _, err := tx.ExecContext(ctx, `
			INSERT INTO hub_node_proxies_staging(
				sync_id, node_id, port, protocol, username, password_enc, egress_ip, egress_family,
				ipv4_fallback, shared_base, enabled, auto_rotate_min, generation,
				note, last_rotated_at, updated_at
			) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
			ON CONFLICT(sync_id, node_id, port) DO UPDATE SET
				protocol=excluded.protocol, username=excluded.username, password_enc=excluded.password_enc,
				egress_ip=excluded.egress_ip, egress_family=excluded.egress_family,
				ipv4_fallback=excluded.ipv4_fallback, shared_base=excluded.shared_base,
				enabled=excluded.enabled, auto_rotate_min=excluded.auto_rotate_min,
				generation=excluded.generation, note=excluded.note,
				last_rotated_at=excluded.last_rotated_at, updated_at=excluded.updated_at
		`, syncID, nodeID, p.Port, p.Protocol, p.Username, encPass, p.EgressIP, p.EgressFamily,
			boolInt(p.IPv4Fallback), boolInt(p.SharedBase), boolInt(p.Enabled),
			p.AutoRotateMin, p.Generation, p.Note, lastRot, now); err != nil {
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

	if _, err := tx.ExecContext(ctx, `DELETE FROM hub_node_proxies WHERE node_id = ?`, nodeID); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `
		INSERT INTO hub_node_proxies(
			node_id, port, protocol, username, password_enc, egress_ip, egress_family,
			ipv4_fallback, shared_base, enabled, auto_rotate_min, generation,
			note, last_rotated_at, updated_at
		)
		SELECT node_id, port, protocol, username, password_enc, egress_ip, egress_family,
		       ipv4_fallback, shared_base, enabled, auto_rotate_min, generation,
		       note, last_rotated_at, updated_at
		FROM hub_node_proxies_staging WHERE sync_id = ? AND node_id = ?
	`, syncID, nodeID); err != nil {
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
	NodeIDs        []string
	Protocol       string
	Family         string
	Search         string
	IncludeSecrets bool
	Limit          int
	Offset         int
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
		where = append(where, "(CAST(p.port AS TEXT) LIKE ? OR p.username LIKE ? OR p.egress_ip LIKE ? OR p.note LIKE ? OR n.name LIKE ? OR n.ipv4_public LIKE ? OR n.fqdn LIKE ?)")
		args = append(args, q, q, q, q, q, q, q)
	}

	query := `
		SELECT p.node_id, n.name, n.ipv4_public, n.fqdn,
		       p.port, p.protocol, p.username, p.password_enc, p.egress_ip, p.egress_family,
		       p.ipv4_fallback, p.shared_base, p.enabled, p.auto_rotate_min, p.generation,
		       p.note, p.last_rotated_at, p.updated_at,
		       CASE WHEN q.token_hash IS NOT NULL THEN 1 ELSE 0 END
		FROM hub_node_proxies p
		JOIN nodes n ON n.id = p.node_id
		LEFT JOIN quick_rotate_tokens q ON q.node_id = p.node_id AND q.port = p.port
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
		var encPass, updated string
		var lastRot sql.NullString
		var v4fb, shared, enabled, hasQR int
		if err := rows.Scan(
			&m.NodeID, &m.NodeName, &m.NodeIPv4, &m.NodeFQDN,
			&m.Port, &m.Protocol, &m.Username, &encPass, &m.EgressIP, &m.EgressFamily,
			&v4fb, &shared, &enabled, &m.AutoRotateMin, &m.Generation,
			&m.Note, &lastRot, &updated, &hasQR,
		); err != nil {
			return nil, err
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
			Port:          m.Port,
			Protocol:      m.Protocol,
			Username:      m.Username,
			Password:      m.Password,
			EgressIP:      m.EgressIP,
			EgressFamily:  m.EgressFamily,
			IPv4Fallback:  m.IPv4Fallback,
			SharedBase:    m.SharedBase,
			Enabled:       m.Enabled,
			AutoRotateMin: m.AutoRotateMin,
			Generation:    m.Generation,
			Note:          m.Note,
			LastRotatedAt: m.LastRotatedAt,
			UpdatedAt:     m.UpdatedAt,
		})
	}
	return out, nil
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
		INSERT INTO quick_rotate_tokens(node_id, port, token_hash, created_at)
		VALUES(?, ?, ?, ?)
		ON CONFLICT(node_id, port) DO UPDATE SET
			token_hash=excluded.token_hash,
			last_rotated_at=NULL,
			created_at=excluded.created_at
	`, nodeID, port, hash, now)
	return raw, err
}

func (r *HubRepo) RevokeQuickRotateToken(ctx context.Context, nodeID string, port int) error {
	_, err := r.db.ExecContext(ctx, `DELETE FROM quick_rotate_tokens WHERE node_id = ? AND port = ?`, nodeID, port)
	return err
}

type QuickRotateRecord struct {
	NodeID        string
	Port          int
	LastRotatedAt *time.Time
}

func (r *HubRepo) LookupQuickRotateToken(ctx context.Context, rawToken string) (*QuickRotateRecord, error) {
	hash := auth.SHA256Hex(rawToken)
	var rec QuickRotateRecord
	var lastRot sql.NullString
	err := r.db.QueryRowContext(ctx, `
		SELECT node_id, port, last_rotated_at FROM quick_rotate_tokens WHERE token_hash = ?
	`, hash).Scan(&rec.NodeID, &rec.Port, &lastRot)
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
	var revoked int
	err := s.Scan(
		&n.ID, &n.Name, &tgJ, &n.PublicKeyB64, &n.MachineID, &n.BootID, &n.Driver, &n.Iface,
		&n.IPv4LAN, &n.IPv4Public, &n.PendingIPv4, &n.PendingIPv4Hits,
		&n.IPv6Base, &n.IPv6Subnet, &n.PrefixLen, &n.PortStart, &n.MaxProxies,
		&n.DomainID, &n.Subdomain, &n.FQDN, &n.CFRecordID,
		&n.DBEpoch, &n.LastAppliedRev, &n.SessionEpoch, &revoked, &n.Version,
		&lastSeen, &created, &updated, &n.ProxyCount,
	)
	if err != nil {
		return n, err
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
