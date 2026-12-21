package proxyengine

import (
	"errors"
	"fmt"
	"net"
	"strconv"

	"v6node/internal/model"
)

var ErrProxyPortInUse = errors.New("cổng đích đang được sử dụng")

// MoveProxyPort reserves the destination before persisting the move. activate
// updates backend routing after commit and before the new listener accepts.
func (e *Engine) MoveProxyPort(oldPort int, p *model.Proxy, persist func() error, activate func()) error {
	e.slotsMu.Lock()
	defer e.slotsMu.Unlock()
	if e.ctx.Err() != nil {
		return e.ctx.Err()
	}
	if e.slots[p.Port] != nil {
		return ErrProxyPortInUse
	}
	ln, err := net.Listen("tcp4", net.JoinHostPort(e.listenHost, strconv.Itoa(p.Port)))
	if err != nil {
		return fmt.Errorf("%w: %w", ErrProxyPortInUse, err)
	}
	defer func() {
		if ln != nil {
			_ = ln.Close()
		}
	}()

	old := e.slots[oldPort]
	var upstream *UpstreamTarget
	if old != nil {
		p.BandwidthUsedBytes = max(p.BandwidthUsedBytes, old.TotalUsedBytes())
		upstream = old.cfg.Load().Upstream
	}
	if err := persist(); err != nil {
		return err
	}
	if old != nil {
		delete(e.slots, oldPort)
		old.cancel()
		_ = old.listener.Close()
		old.closeConnections(true)
	}
	if activate != nil {
		activate()
	}
	if p.Enabled {
		slot := newPortSlot(e.ctx, p.Port, ln, toPortConfig(*p, upstream), p.BandwidthUsedBytes)
		if old != nil {
			slot.portTraffic = old.portTraffic
			slot.lastActivityUnix.Store(old.lastActivityUnix.Load())
		}
		slot.dirty.Store(true)
		e.slots[p.Port] = slot
		ln = nil
		e.wg.Add(1)
		go e.acceptLoop(slot)
	}
	return nil
}
