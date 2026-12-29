package diagnostics

import (
	"context"
	"encoding/hex"
	"errors"
	"slices"
	"time"

	"tunnel/internal/msg"
	"tunnel/internal/util"
)

const (
	ListMaintenance = "list_maintenance"
	RunMaintenance  = "run_maintenance"
	MaxLocalTasks   = 16
)

// LocalTask 由本机面板确认后构造。Run 捕获已审核的本机配置，不接受远程参数。
// 返回的说明可以展示，原始错误和程序输出不出现在 MCP 或审计中。
type LocalTask struct {
	Kind   string
	Target string
	Run    func(context.Context) (string, error)
}

func IsMaintenance(name string) bool {
	return name == ListMaintenance || name == RunMaintenance
}

func ValidTaskIDs(ids []string) bool {
	if len(ids) == 0 || len(ids) > MaxLocalTasks {
		return false
	}
	for i, id := range ids {
		if len(id) != 32 || slices.Contains(ids[:i], id) {
			return false
		}
		if _, err := hex.DecodeString(id); err != nil {
			return false
		}
	}
	return true
}

func prepareTasks(policy Policy, tasks []LocalTask) ([]msg.MaintenanceItem, error) {
	if policy.AllowMaintenance != (len(tasks) > 0) || len(tasks) > MaxLocalTasks {
		return nil, errors.New("请确认本机运维任务，单次最多 16 项")
	}
	var items []msg.MaintenanceItem
	for _, t := range tasks {
		if t.Run == nil || t.Target == "" || t.Kind == "" {
			return nil, errors.New("本机任务不完整")
		}
		id, err := util.SecureRandomToken(16)
		if err != nil {
			return nil, err
		}
		items = append(items, msg.MaintenanceItem{ID: id, Kind: t.Kind, Target: t.Target, State: "ready"})
	}
	return items, nil
}

// Maintenance 每次先验证整个选择。重试已提交的同一批编号只返回现状。
func (s *Session) Maintenance(grant, name string, ids []string) ([]msg.MaintenanceItem, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	a := s.active
	if !s.validLocked(a) || grant == "" || a.grant != grant || !IsMaintenance(name) || !s.status.Policy.Allows(name, true) {
		return nil, false
	}
	items := s.status.Maintenance
	if name == ListMaintenance {
		if len(ids) != 0 {
			return nil, false
		}
		return slices.Clone(items), true
	}
	if !ValidTaskIDs(ids) {
		return nil, false
	}
	var indices []int
	known := 0
	for i, item := range items {
		if slices.Contains(ids, item.ID) {
			known++
			if item.State == "ready" {
				indices = append(indices, i)
			}
		}
	}
	if known != len(ids) || len(indices) != 0 && (known != len(indices) || s.jobDone != nil) {
		return nil, false
	}
	if len(indices) > 0 {
		s.jobDone = make(chan struct{})
		for _, i := range indices {
			items[i].State = "queued"
		}
		go s.runTasks(a, indices)
	}
	return slices.Clone(items), true
}

// WaitMaintenance 在控制连接关闭后等待最后一批本机任务收尾。
func (s *Session) WaitMaintenance() {
	s.mu.Lock()
	done := s.jobDone
	s.mu.Unlock()
	if done != nil {
		<-done
	}
}

// 保持本机批准的顺序，防止先开放映射后安装软件。任一项失败时跳过本批后续项。
func (s *Session) runTasks(a *access, indices []int) {
	s.mu.Lock()
	defer func() {
		close(s.jobDone)
		s.jobDone = nil
		s.mu.Unlock()
	}()
	for n, i := range indices {
		if !s.validLocked(a) {
			return
		}
		item := &s.status.Maintenance[i]
		title := item.Kind + " · " + item.Target
		item.State = "running"
		s.recordLocked(title, "开始")
		s.mu.Unlock()
		ctx, cancel := context.WithTimeout(a.ctx, 15*time.Minute)
		detail, err := a.tasks[i].Run(ctx)
		timedOut := ctx.Err() != nil
		cancel()
		s.mu.Lock()
		if !s.validLocked(a) {
			s.recordLocked(title, "授权已结束，请在本机核对结果")
			return
		}
		item.Detail = detail
		if timedOut || err != nil {
			if timedOut {
				item.Detail = "任务超时，请在本机核对"
			}
			item.State = "failed"
			s.recordLocked(title, "失败")
			for _, skip := range indices[n+1:] {
				t := &s.status.Maintenance[skip]
				t.State, t.Detail = "skipped", "前序任务失败，未执行"
				s.recordLocked(t.Kind+" · "+t.Target, "已跳过")
			}
			return
		}
		item.State = "succeeded"
		s.recordLocked(title, "完成")
	}
}
