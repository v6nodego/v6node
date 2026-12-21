package db

import (
	"context"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"v6node/internal/model"
)

var ErrProxyPortChanged = errors.New("proxy tại cổng nguồn đã thay đổi")

func (r *NodeRepo) migrateProxyIDs(ctx context.Context) error {
	if _, err := r.db.ExecContext(ctx, `CREATE UNIQUE INDEX IF NOT EXISTS idx_proxy_id ON proxies(proxy_id) WHERE proxy_id <> ''`); err != nil {
		return err
	}
	var missing bool
	if err := r.db.QueryRowContext(ctx, `SELECT EXISTS(SELECT 1 FROM proxies WHERE proxy_id = '')`).Scan(&missing); err != nil || !missing {
		return err
	}
	proxies, err := r.ListProxies(ctx)
	if err != nil {
		return err
	}
	backfill := proxies[:0]
	for _, p := range proxies {
		if p.ID != "" {
			continue
		}
		if p.Backend == model.BackendRelay {
			p.LegacyRelayPort = p.Port
		}
		backfill = append(backfill, p)
	}
	_, err = r.UpsertProxiesBatch(ctx, backfill)
	return err
}

// MoveProxyPort rekeys a proxy and its dependencies in one revision.
func (r *NodeRepo) MoveProxyPort(ctx context.Context, oldPort int, p *model.Proxy) (int64, error) {
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()

	p.UpdatedAt = time.Now().UTC()
	res, err := tx.ExecContext(ctx, `UPDATE proxies SET port = ? WHERE port = ? AND proxy_id = ?`, p.Port, oldPort, p.ID)
	if err != nil {
		return 0, err
	}
	if rows, err := res.RowsAffected(); err != nil {
		return 0, err
	} else if rows != 1 {
		return 0, ErrProxyPortChanged
	}
	if _, err := tx.ExecContext(ctx, `UPDATE managed_addrs SET port = ? WHERE port = ?`, p.Port, oldPort); err != nil {
		return 0, err
	}
	if _, err := tx.ExecContext(ctx, `UPDATE port_forward_overrides SET port = ? WHERE port = ?`, p.Port, oldPort); err != nil {
		return 0, err
	}
	if _, err := tx.ExecContext(ctx, `DELETE FROM port_credentials_history WHERE port = ?`, oldPort); err != nil {
		return 0, err
	}

	for _, prefix := range []string{model.AutoWARPLeasePrefix, model.LocalMicroWARPLeasePrefix} {
		if p.VPNLeaseID != prefix+strconv.Itoa(oldPort) {
			continue
		}
		newID := prefix + strconv.Itoa(p.Port)
		// A source switch can leave health history for a now-unused local lease.
		if _, err := tx.ExecContext(ctx, `DELETE FROM vpn_server_health WHERE account_id = ?`, newID); err != nil {
			return 0, err
		}
		if _, err := tx.ExecContext(ctx, `UPDATE vpn_server_health SET account_id = ? WHERE account_id = ?`, newID, p.VPNLeaseID); err != nil {
			return 0, err
		}
		if _, err := tx.ExecContext(ctx, `UPDATE vpn_leases SET id = ?, account_id = ?,
			account_name = CASE WHEN provider = 'warp' THEN ? ELSE account_name END
			WHERE id = ? AND owner = 'node'`, newID, newID, fmt.Sprintf("WARP Auto :%d", p.Port), p.VPNLeaseID); err != nil {
			return 0, err
		}
		if strings.HasSuffix(p.VPNLocation, ":"+p.VPNLeaseID) {
			p.VPNLocation = strings.TrimSuffix(p.VPNLocation, p.VPNLeaseID) + newID
		}
		for i, location := range p.VPNRotatePool {
			if strings.HasSuffix(location, ":"+p.VPNLeaseID) {
				p.VPNRotatePool[i] = strings.TrimSuffix(location, p.VPNLeaseID) + newID
			}
		}
		p.VPNLeaseID = newID
		break
	}
	if err := upsertProxyTx(ctx, tx, p); err != nil {
		return 0, err
	}
	rev, err := r.appendOutboxTx(ctx, tx, model.EventProxyPortMoved, model.ProxyPortMoved{OldPort: oldPort, Proxy: *p})
	if err != nil {
		return 0, err
	}
	return rev, tx.Commit()
}

func (r *NodeRepo) UpdateExitSlotPorts(ctx context.Context, slots []model.ExitSlot) error {
	if len(slots) == 0 {
		return nil
	}
	tx, err := r.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	for _, slot := range slots {
		if _, err := tx.ExecContext(ctx, `UPDATE exit_slots SET relay_port = ? WHERE slot_id = ?`, slot.RelayPort, slot.SlotID); err != nil {
			return err
		}
		if slot.EgressIP != "" && !slot.SharedBase {
			if _, err := tx.ExecContext(ctx, `UPDATE managed_addrs SET port = ? WHERE ip = ?`, slot.RelayPort, slot.EgressIP); err != nil {
				return err
			}
		}
	}
	return tx.Commit()
}
