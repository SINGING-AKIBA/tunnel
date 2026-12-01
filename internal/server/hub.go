package server

import (
	"sort"
	"sync"
	"time"
)

// ControlHub 管理所有在线客户端的控制连接。
type ControlHub struct {
	mu    sync.RWMutex
	ctls  map[string]*Control // runID -> control
	start time.Time
}

func newControlHub() *ControlHub {
	return &ControlHub{
		ctls:  make(map[string]*Control),
		start: time.Now(),
	}
}

// Register 注册一个客户端控制连接。
func (h *ControlHub) Register(c *Control) error {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.ctls[c.runID] = c
	return nil
}

// Unregister 注销一个客户端。
func (h *ControlHub) Unregister(c *Control) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if cur, ok := h.ctls[c.runID]; ok && cur == c {
		delete(h.ctls, c.runID)
	}
}

// Get 按 runID 取控制连接。
func (h *ControlHub) Get(runID string) *Control {
	h.mu.RLock()
	defer h.mu.RUnlock()
	return h.ctls[runID]
}

// GetByFingerprint 按客户端指纹（hostname+ip）查找已存在的控制连接。
func (h *ControlHub) GetByFingerprint(fp string) *Control {
	h.mu.RLock()
	defer h.mu.RUnlock()
	for _, c := range h.ctls {
		if c.fingerprint() == fp {
			return c
		}
	}
	return nil
}

// CloseWireGuardDevice disconnects active control sessions when a device is
// disabled, revoked, removed or has its public key rotated.
func (h *ControlHub) CloseWireGuardDevice(deviceID string) {
	if deviceID == "" {
		return
	}
	h.mu.RLock()
	var list []*Control
	for _, control := range h.ctls {
		if control.info != nil && control.info.WireGuardDeviceID == deviceID {
			list = append(list, control)
		}
	}
	h.mu.RUnlock()
	for _, control := range list {
		control.Close()
	}
}

// All 返回所有客户端的快照（按接入时间排序）。
func (h *ControlHub) All() []*Control {
	h.mu.RLock()
	defer h.mu.RUnlock()
	list := make([]*Control, 0, len(h.ctls))
	for _, c := range h.ctls {
		list = append(list, c)
	}
	sort.Slice(list, func(i, j int) bool {
		return list[i].loginTime.Before(list[j].loginTime)
	})
	return list
}

// Count 在线客户端数。
func (h *ControlHub) Count() int {
	h.mu.RLock()
	defer h.mu.RUnlock()
	return len(h.ctls)
}

// StartTime 服务启动时间。
func (h *ControlHub) StartTime() time.Time { return h.start }

// CloseAll 关闭所有客户端连接（服务退出时调用）。
func (h *ControlHub) CloseAll() {
	h.mu.Lock()
	list := make([]*Control, 0, len(h.ctls))
	for _, c := range h.ctls {
		list = append(list, c)
	}
	h.ctls = make(map[string]*Control)
	h.mu.Unlock()

	for _, c := range list {
		c.Close()
	}
}
