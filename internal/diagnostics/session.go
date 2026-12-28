package diagnostics

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"tunnel/internal/msg"
	"tunnel/internal/util"
)

const serverName = "diagnostics.tunnel.invalid"
const Lifetime = time.Hour

func GrantHash(token string) string {
	return fmt.Sprintf("%x", sha256.Sum256([]byte(token)))
}

// Device 仅在本机开启会话时交付一次。证书是该会话唯一的信任锚。
type Device struct {
	Address     string `json:"address"`
	Certificate []byte `json:"certificate"`
	Token       string `json:"token"`
}

type Event struct {
	Time   time.Time `json:"time"`
	Task   string    `json:"task"`
	Status string    `json:"status"`
}
type Status struct {
	Policy
	SessionID   string                `json:"sessionId,omitempty"`
	PendingDNS  *DNSRequest           `json:"pendingDNS,omitempty"`
	Confirmed   bool                  `json:"confirmed,omitempty"`
	Address     string                `json:"address,omitempty"`
	Public      bool                  `json:"public,omitempty"`
	Expires     time.Time             `json:"expires"`
	Events      []Event               `json:"events"`
	Maintenance []msg.MaintenanceItem `json:"maintenance,omitempty"`
}

type Session struct {
	// VPNStatus 在客户端构造时设置，只返回允许公开的状态字段。
	VPNStatus func() VPNStatus
	mu        sync.Mutex
	status    Status
	active    *access
	jobDone   chan struct{}
}

type access struct {
	ctx       context.Context
	cancel    context.CancelFunc
	server    *http.Server
	grant     string
	ready     chan error
	answered  bool
	busy      bool
	lastDNS   time.Time
	dnsID     string
	dnsResult string
	tasks     []LocalTask
}

func (s *Session) Status() Status {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.expireDNSLocked()
	st := s.status
	if st.PendingDNS != nil {
		req := *st.PendingDNS
		st.PendingDNS = &req
	}
	st.Events = append([]Event(nil), st.Events...)
	st.Maintenance = append([]msg.MaintenanceItem(nil), st.Maintenance...)
	return st
}

func (s *Session) recordLocked(name, result string) {
	events := append(s.status.Events, Event{time.Now(), name, result})
	s.status.Events = events[max(0, len(events)-50):]
}

func (s *Session) Start(port int, shutdown <-chan struct{}) (Device, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.active != nil {
		return Device{}, errors.New("已有诊断授权，请先撤销")
	}
	select {
	case <-shutdown:
		return Device{}, errors.New("客户端正在退出")
	default:
	}
	token, err := util.SecureRandomToken(32)
	if err != nil {
		return Device{}, err
	}
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return Device{}, err
	}
	expires := time.Now().Add(Lifetime).Truncate(time.Second)
	cert := &x509.Certificate{
		DNSNames: []string{serverName}, NotBefore: time.Now().Add(-time.Minute), NotAfter: expires,
		KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, cert, cert, pub, key)
	if err != nil {
		return Device{}, err
	}
	ln, err := net.Listen("tcp4", fmt.Sprintf("127.0.0.1:%d", port))
	if err != nil {
		return Device{}, err
	}
	dev := Device{ln.Addr().String(), der, token}
	ctx, cancel := context.WithDeadline(context.Background(), expires)
	srv := &http.Server{
		BaseContext:       func(net.Listener) context.Context { return ctx },
		ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 5 * time.Second, WriteTimeout: 12 * time.Second,
		IdleTimeout: 10 * time.Second, MaxHeaderBytes: 4096,
		ErrorLog: log.New(io.Discard, "", 0),
	}
	srv.SetKeepAlivesEnabled(false)
	a := &access{ctx: ctx, cancel: cancel, server: srv}
	srv.Handler = s.handler(a, token)
	tlsLn := tls.NewListener(ln, &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: key}},
	})
	s.beginLocked(a, dev.Address, shutdown)
	go func() {
		defer tlsLn.Close()
		_ = srv.Serve(tlsLn)
		s.stop(a)
	}()
	return dev, nil
}

// StartPublic 不监听本地端口。授权只在当前已验证的控制连接中生效。
func (s *Session) StartPublic(parent context.Context, endpoint, grant string, policy Policy, tasks ...LocalTask) (context.Context, <-chan error, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.active != nil || parent.Err() != nil || grant == "" || endpoint == "" {
		return nil, nil, errors.New("已有授权或控制连接不可用")
	}
	if policy.AllowMaintenance && s.jobDone != nil {
		return nil, nil, errors.New("上一批运维任务正在结束，请稍后重试")
	}
	items, err := prepareTasks(policy, tasks)
	if err != nil {
		return nil, nil, err
	}
	ctx, cancel, err := policy.Context(parent)
	if err != nil {
		return nil, nil, err
	}
	a := &access{ctx: ctx, cancel: cancel, grant: grant, ready: make(chan error, 1)}
	s.beginLocked(a, endpoint, nil)
	s.status.Policy = policy
	s.status.Maintenance = items
	a.tasks = append([]LocalTask(nil), tasks...)
	return ctx, a.ready, nil
}

// Acknowledge 只接受一次与本机授权策略相符的应答。失败原因由本机定义。
func (s *Session) Acknowledge(grant string, policy Policy, result error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if a := s.active; a != nil && !a.answered && a.grant == grant && grant != "" && s.status.Policy == policy && a.ctx.Err() == nil {
		a.answered = true
		s.status.Confirmed = result == nil
		if result != nil {
			s.recordLocked("会话", result.Error())
		}
		a.ready <- result
	}
}

func (s *Session) beginLocked(a *access, address string, shutdown <-chan struct{}) {
	s.active = a
	s.status.SessionID = util.RandomToken(8)
	s.status.Address = address
	s.status.Expires, _ = a.ctx.Deadline()
	s.status.Public = a.grant != ""
	s.recordLocked("会话", "开启")
	go func() {
		select {
		case <-a.ctx.Done():
		case <-shutdown:
		}
		s.stop(a)
	}()
}

func (s *Session) Stop() string { return s.stop(nil) }

// 变更公网入口不影响正在使用的本机命令行会话。
func (s *Session) StopPublic() {
	s.mu.Lock()
	a := s.active
	s.mu.Unlock()
	if a != nil && a.grant != "" {
		s.stop(a)
	}
}

func (s *Session) stop(expected *access) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	a := s.active
	if a == nil || (expected != nil && a != expected) {
		return ""
	}
	a.cancel()
	if a.server != nil {
		_ = a.server.Close()
	}
	s.active = nil
	s.status = Status{Events: s.status.Events}
	s.recordLocked("会话", "已关闭")
	return a.grant
}

func (s *Session) handler(a *access, token string) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "no-store")
		if subtle.ConstantTimeCompare([]byte(r.Header.Get("Authorization")), []byte("Bearer "+token)) != 1 {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		name, valid := strings.CutPrefix(r.URL.Path, "/v1/")
		_, known := Tasks[name]
		if !valid || !known || r.Method != http.MethodPost || r.ContentLength != 0 || r.URL.RawQuery != "" {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		result, code := s.query(r.Context(), a, name)
		if code != http.StatusOK {
			w.WriteHeader(code)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(result)
	}
}

func (s *Session) QueryPublic(grant, name string) (Result, bool) {
	s.mu.Lock()
	a := s.active
	s.mu.Unlock()
	if a == nil || grant == "" || a.grant != grant {
		return Result{}, false
	}
	result, code := s.query(a.ctx, a, name)
	return result, code == http.StatusOK
}

// 两种入口共用任务白名单、并发限制、超时和审计。旧会话不能借用新授权。
func (s *Session) query(parent context.Context, a *access, name string) (Result, int) {
	s.mu.Lock()
	if !s.validLocked(a) || IsMaintenance(name) || !s.status.Policy.Allows(name, a.grant != "") {
		s.mu.Unlock()
		return Result{}, http.StatusForbidden
	}
	if a.busy {
		s.mu.Unlock()
		return Result{}, http.StatusTooManyRequests
	}
	if name == RequestDNS || name == DNSResult {
		defer s.mu.Unlock()
		return s.dnsQueryLocked(a, name)
	}
	a.busy = true
	s.recordLocked(name, "开始")
	s.mu.Unlock()
	ctx, cancel := context.WithTimeout(parent, 8*time.Second)
	defer cancel()
	var result Result
	var err error
	if name == GetVPN && s.VPNStatus != nil {
		result.Output = s.VPNStatus().String()
	} else {
		result, err = run(ctx, name)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	a.busy = false
	if err != nil || ctx.Err() != nil || !s.validLocked(a) {
		s.recordLocked(name, "失败或已取消")
		return Result{}, http.StatusInternalServerError
	}
	s.recordLocked(name, "完成")
	return result, http.StatusOK
}
