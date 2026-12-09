package db

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"
	"unicode"

	"github.com/google/uuid"

	"v6node/internal/auth"
	"v6node/internal/model"
)

// ExitInstallerConsumeRecord captures the reusable installer settings matched during enrollment.
type ExitInstallerConsumeRecord struct {
	ID            string
	InstallerName string
	NamePrefix    string
	RelayNodeID   string
	Tags          []string
	MaxProxies    int
}

// CreateExitInstaller persists a reusable MeshCentral-style Windows Exit Installer profile.
// The raw token is stored both hashed (SHA-256 for fast lookup) and AES-256-GCM encrypted
// (so re-downloading the .exe always produces the exact same deterministic SHA-256 binary).
func (r *HubRepo) CreateExitInstaller(ctx context.Context, req model.CreateExitInstallerRequest) (*model.ExitInstaller, error) {
	name := strings.TrimSpace(req.Name)
	if name == "" {
		return nil, errors.New("tên bộ cài không được để trống")
	}
	prefix := strings.TrimSpace(req.NamePrefix)
	transport := strings.ToLower(strings.TrimSpace(req.RelayTransport))
	if transport == "" {
		transport = "auto"
	}
	switch transport {
	case "auto", "quic", "tcp":
	default:
		return nil, fmt.Errorf("relay_transport không hợp lệ: %q (chỉ hỗ trợ auto, quic, tcp)", req.RelayTransport)
	}
	mode := strings.ToLower(strings.TrimSpace(req.InstallMode))
	if mode == "" {
		mode = "auto"
	}
	switch mode {
	case "auto", "service", "portable":
	default:
		return nil, fmt.Errorf("install_mode không hợp lệ: %q (chỉ hỗ trợ auto, service, portable)", req.InstallMode)
	}
	if req.MaxUses < 0 {
		return nil, errors.New("max_uses không được âm (0 = không giới hạn)")
	}
	if req.ExpiresHours < 0 {
		return nil, errors.New("expires_hours không được âm (0 = không hết hạn)")
	}

	relayID := strings.TrimSpace(req.RelayNodeID)
	if relayID != "" {
		var kind string
		err := r.db.QueryRowContext(ctx, `SELECT node_kind FROM nodes WHERE id = ?`, relayID).Scan(&kind)
		if errors.Is(err, sql.ErrNoRows) {
			return nil, errors.New("không tìm thấy Relay Node đã chọn")
		}
		if err != nil {
			return nil, err
		}
		if kind != model.NodeKindRelay {
			return nil, errors.New("node đã chọn không phải là Relay Node")
		}
	}

	rawTok, err := auth.RandomTokenURL(24)
	if err != nil {
		return nil, err
	}
	rawTok = "v6ei_" + rawTok
	tokHash := auth.SHA256Hex(rawTok)
	tokEnc, err := r.cipher.Encrypt(rawTok)
	if err != nil {
		return nil, fmt.Errorf("encrypt exit installer token: %w", err)
	}

	cleanTags := make([]string, 0, len(req.Tags))
	seenTag := make(map[string]bool)
	for _, t := range req.Tags {
		t = strings.TrimSpace(t)
		if t != "" && !seenTag[t] {
			seenTag[t] = true
			cleanTags = append(cleanTags, t)
		}
	}
	tagsJSON, _ := json.Marshal(cleanTags)

	now := time.Now().UTC()
	var expVal any
	if req.ExpiresHours > 0 {
		expVal = now.Add(time.Duration(req.ExpiresHours) * time.Hour).Format(time.RFC3339Nano)
	}

	id := "inst_" + strings.ReplaceAll(uuid.NewString(), "-", "")[:12]
	_, err = r.db.ExecContext(ctx, `
		INSERT INTO exit_installers(
			id, name, name_prefix, token_hash, token_enc, relay_node_id,
			relay_transport, install_mode, tags_json, max_uses, used_count,
			expires_at, revoked, created_at, updated_at
		) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?, 0, ?, ?)
	`, id, name, prefix, tokHash, tokEnc, relayID,
		transport, mode, string(tagsJSON), req.MaxUses,
		expVal, now.Format(time.RFC3339Nano), now.Format(time.RFC3339Nano))
	if err != nil {
		return nil, err
	}
	inst, _, err := r.GetExitInstallerWithToken(ctx, id)
	return inst, err
}

// ListExitInstallers lists all reusable Windows Exit Installer profiles (without decrypted tokens).
func (r *HubRepo) ListExitInstallers(ctx context.Context) ([]model.ExitInstaller, error) {
	rows, err := r.db.QueryContext(ctx, `
		SELECT e.id, e.name, e.name_prefix, e.relay_node_id, COALESCE(n.name, ''),
		       e.relay_transport, e.install_mode, e.tags_json, e.max_uses, e.used_count,
		       e.expires_at, e.revoked, e.last_used_at, e.created_at, e.updated_at
		FROM exit_installers e
		LEFT JOIN nodes n ON n.id = e.relay_node_id
		ORDER BY e.created_at DESC
	`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []model.ExitInstaller
	for rows.Next() {
		inst, err := scanExitInstaller(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, inst)
	}
	return out, rows.Err()
}

// GetExitInstallerWithToken fetches an installer profile AND decrypts its raw token (for Hub .exe stamping only).
func (r *HubRepo) GetExitInstallerWithToken(ctx context.Context, id string) (*model.ExitInstaller, string, error) {
	var inst model.ExitInstaller
	var tagsStr, tokEnc, created, updated string
	var expAt, lastUsed sql.NullString
	var revoked int
	err := r.db.QueryRowContext(ctx, `
		SELECT e.id, e.name, e.name_prefix, e.token_enc, e.relay_node_id, COALESCE(n.name, ''),
		       e.relay_transport, e.install_mode, e.tags_json, e.max_uses, e.used_count,
		       e.expires_at, e.revoked, e.last_used_at, e.created_at, e.updated_at
		FROM exit_installers e
		LEFT JOIN nodes n ON n.id = e.relay_node_id
		WHERE e.id = ?
	`, id).Scan(
		&inst.ID, &inst.Name, &inst.NamePrefix, &tokEnc, &inst.RelayNodeID, &inst.RelayNodeName,
		&inst.RelayTransport, &inst.InstallMode, &tagsStr, &inst.MaxUses, &inst.UsedCount,
		&expAt, &revoked, &lastUsed, &created, &updated,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, "", nil
	}
	if err != nil {
		return nil, "", err
	}
	_ = json.Unmarshal([]byte(tagsStr), &inst.Tags)
	if inst.Tags == nil {
		inst.Tags = []string{}
	}
	inst.Revoked = revoked != 0
	if expAt.Valid && expAt.String != "" {
		if t, perr := time.Parse(time.RFC3339Nano, expAt.String); perr == nil {
			inst.ExpiresAt = &t
		}
	}
	if lastUsed.Valid && lastUsed.String != "" {
		if t, perr := time.Parse(time.RFC3339Nano, lastUsed.String); perr == nil {
			inst.LastUsedAt = &t
		}
	}
	inst.CreatedAt, _ = time.Parse(time.RFC3339Nano, created)
	inst.UpdatedAt, _ = time.Parse(time.RFC3339Nano, updated)

	plainTok, err := r.cipher.Decrypt(tokEnc)
	if err != nil {
		return nil, "", fmt.Errorf("decrypt exit installer token: %w", err)
	}
	return &inst, plainTok, nil
}

// RevokeExitInstaller marks an installer profile as revoked so no new machines can enroll with it
// (already enrolled machines retain their own Ed25519 keys and stay online).
func (r *HubRepo) RevokeExitInstaller(ctx context.Context, id string) error {
	res, err := r.db.ExecContext(ctx, `
		UPDATE exit_installers SET revoked = 1, updated_at = ? WHERE id = ?
	`, time.Now().UTC().Format(time.RFC3339Nano), id)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return errors.New("không tìm thấy bộ cài Exit")
	}
	return nil
}

// DeleteExitInstaller deletes an installer profile record permanently.
func (r *HubRepo) DeleteExitInstaller(ctx context.Context, id string) error {
	_, err := r.db.ExecContext(ctx, `DELETE FROM exit_installers WHERE id = ?`, id)
	return err
}

// ConsumeExitInstallerToken atomically validates a reusable installer token and increments used_count.
func (r *HubRepo) ConsumeExitInstallerToken(ctx context.Context, rawToken string) (*ExitInstallerConsumeRecord, error) {
	hash := auth.SHA256Hex(rawToken)
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()

	var rec ExitInstallerConsumeRecord
	var tagsStr string
	var maxUses, usedCount, revoked int
	var expAt sql.NullString
	err = tx.QueryRowContext(ctx, `
		SELECT id, name, name_prefix, relay_node_id, tags_json, max_uses, used_count, expires_at, revoked
		FROM exit_installers WHERE token_hash = ?
	`, hash).Scan(&rec.ID, &rec.InstallerName, &rec.NamePrefix, &rec.RelayNodeID, &tagsStr, &maxUses, &usedCount, &expAt, &revoked)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, errors.New("invalid enroll token")
	}
	if err != nil {
		return nil, err
	}
	if revoked != 0 {
		return nil, errors.New("bộ cài Exit này đã bị thu hồi trên Central Hub")
	}
	now := time.Now().UTC()
	if expAt.Valid && expAt.String != "" {
		if t, perr := time.Parse(time.RFC3339Nano, expAt.String); perr == nil && now.After(t) {
			return nil, errors.New("bộ cài Exit này đã hết hạn sử dụng")
		}
	}
	if maxUses > 0 && usedCount >= maxUses {
		return nil, fmt.Errorf("bộ cài Exit %q đã đạt giới hạn tối đa (%d/%d máy)", rec.InstallerName, usedCount, maxUses)
	}
	_ = json.Unmarshal([]byte(tagsStr), &rec.Tags)
	rec.MaxProxies = 500

	nowStr := now.Format(time.RFC3339Nano)
	if _, err := tx.ExecContext(ctx, `
		UPDATE exit_installers SET used_count = used_count + 1, last_used_at = ?, updated_at = ? WHERE id = ?
	`, nowStr, nowStr, rec.ID); err != nil {
		return nil, err
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return &rec, nil
}

// PickUniqueNodeName generates a collision-free node name from an optional prefix and Windows/Linux hostname.
func (r *HubRepo) PickUniqueNodeName(ctx context.Context, prefix, hostname string) (string, error) {
	base := composeExitNodeBaseName(prefix, hostname)
	var dummy int
	err := r.db.QueryRowContext(ctx, `SELECT 1 FROM nodes WHERE name = ?`, base).Scan(&dummy)
	if errors.Is(err, sql.ErrNoRows) {
		return base, nil
	}
	if err != nil {
		return "", err
	}
	for i := 2; i <= 999; i++ {
		cand := fmt.Sprintf("%s-%d", base, i)
		err := r.db.QueryRowContext(ctx, `SELECT 1 FROM nodes WHERE name = ?`, cand).Scan(&dummy)
		if errors.Is(err, sql.ErrNoRows) {
			return cand, nil
		}
		if err != nil {
			return "", err
		}
	}
	return fmt.Sprintf("%s-%s", base, strings.ReplaceAll(uuid.NewString(), "-", "")[:6]), nil
}

func composeExitNodeBaseName(prefix, hostname string) string {
	clean := func(s string) string {
		s = strings.TrimSpace(s)
		var b strings.Builder
		lastDash := false
		for _, r := range s {
			if unicode.IsLetter(r) || unicode.IsDigit(r) || r == '-' || r == '_' || r == '.' {
				b.WriteRune(r)
				lastDash = false
			} else if !lastDash && b.Len() > 0 {
				b.WriteByte('-')
				lastDash = true
			}
		}
		return strings.Trim(b.String(), "-_.")
	}
	p := clean(prefix)
	h := clean(hostname)
	var base string
	switch {
	case p != "" && h != "":
		base = p + "-" + h
	case h != "":
		base = h
	case p != "":
		base = p
	default:
		base = "win-exit"
	}
	if len(base) > 48 {
		base = strings.TrimRight(base[:48], "-_.")
	}
	if base == "" {
		base = "win-exit"
	}
	return base
}

func scanExitInstaller(s rowScanner) (model.ExitInstaller, error) {
	var inst model.ExitInstaller
	var tagsStr, created, updated string
	var expAt, lastUsed sql.NullString
	var revoked int
	if err := s.Scan(
		&inst.ID, &inst.Name, &inst.NamePrefix, &inst.RelayNodeID, &inst.RelayNodeName,
		&inst.RelayTransport, &inst.InstallMode, &tagsStr, &inst.MaxUses, &inst.UsedCount,
		&expAt, &revoked, &lastUsed, &created, &updated,
	); err != nil {
		return inst, err
	}
	_ = json.Unmarshal([]byte(tagsStr), &inst.Tags)
	if inst.Tags == nil {
		inst.Tags = []string{}
	}
	inst.Revoked = revoked != 0
	if expAt.Valid && expAt.String != "" {
		if t, err := time.Parse(time.RFC3339Nano, expAt.String); err == nil {
			inst.ExpiresAt = &t
		}
	}
	if lastUsed.Valid && lastUsed.String != "" {
		if t, err := time.Parse(time.RFC3339Nano, lastUsed.String); err == nil {
			inst.LastUsedAt = &t
		}
	}
	inst.CreatedAt, _ = time.Parse(time.RFC3339Nano, created)
	inst.UpdatedAt, _ = time.Parse(time.RFC3339Nano, updated)
	return inst, nil
}
