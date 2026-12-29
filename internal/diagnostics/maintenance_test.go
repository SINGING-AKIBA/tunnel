package diagnostics

import (
	"context"
	"errors"
	"sync/atomic"
	"testing"
	"testing/synctest"
)

func TestMaintenanceFailsClosed(t *testing.T) {
	for _, revoke := range []bool{false, true} {
		synctest.Test(t, func(t *testing.T) {
			var s Session
			defer s.Stop()
			p := Policy{Duration: "15m", AllowMaintenance: true}
			var second atomic.Bool
			wait := make(chan struct{})
			tasks := []LocalTask{
				{Kind: "install", Target: "app", Run: func(ctx context.Context) (string, error) {
					select {
					case <-wait:
					case <-ctx.Done():
					}
					return "软件包不可用", errors.New("不可公开的内部错误")
				}},
				{Kind: "enable_mapping", Target: "local", Run: func(context.Context) (string, error) {
					second.Store(true)
					return "", nil
				}},
			}
			for _, bad := range []Policy{{Duration: Permanent, AllowMaintenance: true}, {Duration: "15m"}} {
				if _, _, err := s.StartPublic(t.Context(), "https://example.test/mcp", "g", bad, tasks...); err == nil {
					t.Fatal("不匹配的计划获得授权")
				}
			}
			if _, _, err := s.StartPublic(t.Context(), "https://example.test/mcp", "g", p, tasks...); err != nil {
				t.Fatal(err)
			}
			s.Acknowledge("g", p, nil)
			ops := s.Status().Maintenance
			if _, ok := s.Maintenance("g", RunMaintenance, []string{ops[1].ID, ops[0].ID}); !ok {
				t.Fatal("未提交任务")
			}
			synctest.Wait()
			if revoke {
				s.Stop()
			} else {
				close(wait)
			}
			synctest.Wait()
			if second.Load() {
				t.Fatal("授权撤销或前序任务失败后仍然执行")
			}
			if !revoke {
				got := s.Status().Maintenance
				if got[0].State != "failed" || got[0].Detail != "软件包不可用" || got[1].State != "skipped" {
					t.Fatal("未返回逐项结果")
				}
			} else if _, ok := s.Maintenance("g", ListMaintenance, nil); ok {
				t.Fatal("授权结束后仍可查询")
			}
		})
	}
}

func TestMaintenanceOnlyRunsApprovedLocalTasksOnce(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var s Session
		defer s.Stop()
		var calls atomic.Int32
		plan := []LocalTask{{Kind: "install", Target: "Example.Reader", Run: func(context.Context) (string, error) {
			calls.Add(1)
			return "操作完成", nil
		}}}
		policy := Policy{Duration: "15m", AllowMaintenance: true}
		if _, _, err := s.StartPublic(t.Context(), "https://test.invalid/mcp", "grant", policy, plan...); err != nil {
			t.Fatal(err)
		}
		if _, ok := s.Maintenance("grant", ListMaintenance, nil); ok {
			t.Fatal("服务端确认授权前可查看计划")
		}
		s.Acknowledge("grant", policy, nil)
		items, ok := s.Maintenance("grant", ListMaintenance, nil)
		if !ok || len(items) != 1 || items[0].State != "ready" || len(items[0].ID) != 32 {
			t.Fatal("未列出本机批准的任务")
		}
		id := items[0].ID
		items[0].Target = "other"
		for _, ids := range [][]string{nil, {id, id}, {id, "unknown"}, {"Example.Reader"}} {
			if _, ok := s.Maintenance("grant", RunMaintenance, ids); ok {
				t.Fatal("接受了重复、空或未知任务编号")
			}
		}
		if _, ok := s.Maintenance("other", RunMaintenance, []string{id}); ok {
			t.Fatal("其他设备的凭据可用")
		}
		if _, ok := s.QueryPublic("grant", RunMaintenance); ok || calls.Load() != 0 {
			t.Fatal("未经选择就执行了操作")
		}
		for range 2 {
			if _, ok := s.Maintenance("grant", RunMaintenance, []string{id}); !ok {
				t.Fatal("提交或幂等重试失败")
			}
			synctest.Wait()
		}
		item := s.Status().Maintenance[0]
		if item.State != "succeeded" || item.Target != "Example.Reader" || calls.Load() != 1 {
			t.Fatal("回执不正确或重复执行了任务")
		}
	})
}

func TestRevokeWaitsForRunningMaintenanceOnShutdown(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var s Session
		cleanup := make(chan struct{})
		plan := LocalTask{Kind: "check", Target: "apt/jq", Run: func(ctx context.Context) (string, error) {
			<-ctx.Done()
			<-cleanup
			return "", ctx.Err()
		}}
		p := Policy{Duration: "15m", AllowMaintenance: true}
		if _, _, err := s.StartPublic(t.Context(), "https://test.invalid/mcp", "g", p, plan); err != nil {
			t.Fatal(err)
		}
		s.Acknowledge("g", p, nil)
		if _, ok := s.Maintenance("g", RunMaintenance, []string{s.Status().Maintenance[0].ID}); !ok {
			t.Fatal("未提交任务")
		}
		synctest.Wait()
		s.Stop()
		if _, _, err := s.StartPublic(t.Context(), "https://test.invalid/mcp", "other", p, plan); err == nil {
			s.Stop()
			t.Error("前一次任务清理期间接受了新的运维清单")
		}
		var done atomic.Bool
		go func() { s.WaitMaintenance(); done.Store(true) }()
		synctest.Wait()
		if done.Load() {
			t.Fatal("未等本机任务清理完毕就退出")
		}
		close(cleanup)
		synctest.Wait()
		if !done.Load() {
			t.Fatal("任务完成后没有退出")
		}
		s.WaitMaintenance()
	})
}

func TestMaintenanceBatchesRemainIndependent(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var s Session
		defer s.Stop()
		hold := make(chan struct{})
		p := Policy{Duration: "1h", AllowMaintenance: true}
		tasks := []LocalTask{
			{Kind: "check", Target: "apt/jq", Run: func(context.Context) (string, error) { <-hold; return "1.0", nil }},
			{Kind: "check", Target: "apt/curl", Run: func(context.Context) (string, error) { return "2.0", nil }},
		}
		if _, _, err := s.StartPublic(t.Context(), "https://test.invalid/mcp", "g", p, tasks...); err != nil {
			t.Fatal(err)
		}
		s.Acknowledge("g", p, nil)
		items := s.Status().Maintenance
		run := func(ids ...string) bool { _, ok := s.Maintenance("g", RunMaintenance, ids); return ok }
		first, second := items[0].ID, items[1].ID
		if !run(first) {
			t.Fatal("未提交第一批")
		}
		synctest.Wait()
		if !run(first) || run(second) || run(first, second) {
			t.Fatal("重复提交或并发校验不正确")
		}
		close(hold)
		s.WaitMaintenance()
		if run(first, second) || s.Status().Maintenance[1].State != "ready" || !run(second) {
			t.Fatal("第二批被之前的提交影响")
		}
		s.WaitMaintenance()
		if s.Status().Maintenance[1].Detail != "2.0" {
			t.Fatal("第二批结果丢失")
		}
	})
}
