package wireguard

import (
	"encoding/json"
	"errors"
	"net/http"
	"strconv"
	"strings"
	"time"
)

type API struct {
	registry    *Registry
	authorize   func(*http.Request) bool
	sync        func(State) error
	fingerprint func() string
	ready       func() error
}

func NewAPI(registry *Registry, authorize func(*http.Request) bool) http.Handler {
	return NewAPIWithSync(registry, authorize, nil)
}

// NewAPIWithSync creates the management API and synchronizes successful mutations
// with the configured WireGuard data plane.
func NewAPIWithSync(registry *Registry, authorize func(*http.Request) bool, syncFn func(State) error) http.Handler {
	return NewAPIWithSyncAndFingerprint(registry, authorize, syncFn, nil)
}

// NewAPIWithSyncAndFingerprint binds each new invitation to the control-plane
// TLS certificate so the client can authenticate the server before sending it.
func NewAPIWithSyncAndFingerprint(registry *Registry, authorize func(*http.Request) bool, syncFn func(State) error, fingerprint func() string) http.Handler {
	return NewAPIWithReadiness(registry, authorize, syncFn, fingerprint, nil)
}

// NewAPIWithReadiness prevents enrollment invitations from being issued while
// the server-side WireGuard data plane is not ready.
func NewAPIWithReadiness(registry *Registry, authorize func(*http.Request) bool, syncFn func(State) error, fingerprint func() string, ready func() error) http.Handler {
	if authorize == nil {
		authorize = func(*http.Request) bool { return false }
	}
	return &API{registry: registry, authorize: authorize, sync: syncFn, fingerprint: fingerprint, ready: ready}
}

func (a *API) syncState(w http.ResponseWriter) bool {
	if a.sync == nil {
		return true
	}
	if err := a.sync(a.registry.Snapshot()); err != nil {
		http.Error(w, "wireguard data plane sync failed", http.StatusServiceUnavailable)
		return false
	}
	return true
}

func (a *API) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if !a.authorize(r) {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	if r.URL.Path == "/api/wireguard/audit" {
		a.audit(w, r)
		return
	}
	const usersPrefix = "/api/wireguard/users/"
	if strings.HasPrefix(r.URL.Path, usersPrefix) {
		a.userQuota(w, r, strings.TrimPrefix(r.URL.Path, usersPrefix))
		return
	}
	const enrollmentsPrefix = "/api/wireguard/enrollments"
	if r.URL.Path == enrollmentsPrefix+"/cleanup" {
		if r.Method != http.MethodPost {
			w.Header().Set("Allow", "POST")
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		cleaned, err := a.registry.CleanupExpiredEnrollments(time.Now().UTC())
		if err != nil {
			http.Error(w, "清理过期邀请码失败: "+err.Error(), http.StatusInternalServerError)
			return
		}
		writeJSON(w, http.StatusOK, map[string]int{"cleaned": cleaned})
		return
	}
	if r.URL.Path == enrollmentsPrefix || r.URL.Path == enrollmentsPrefix+"/" {
		a.enrollments(w, r, "")
		return
	}
	if strings.HasPrefix(r.URL.Path, enrollmentsPrefix+"/") {
		a.enrollments(w, r, strings.TrimPrefix(r.URL.Path, enrollmentsPrefix+"/"))
		return
	}
	const prefix = "/api/wireguard/devices"
	if r.URL.Path == prefix || r.URL.Path == prefix+"/" {
		a.collection(w, r)
		return
	}
	if strings.HasPrefix(r.URL.Path, prefix+"/") {
		a.device(w, r, strings.TrimPrefix(r.URL.Path, prefix+"/"))
		return
	}
	http.NotFound(w, r)
}

func (a *API) enrollments(w http.ResponseWriter, r *http.Request, id string) {
	if id != "" && strings.Contains(id, "/") {
		http.NotFound(w, r)
		return
	}
	switch r.Method {
	case http.MethodGet:
		if id != "" {
			http.NotFound(w, r)
			return
		}
		writeJSON(w, http.StatusOK, a.registry.ListEnrollments())
	case http.MethodPost:
		if id != "" {
			http.NotFound(w, r)
			return
		}
		if a.ready != nil {
			if err := a.ready(); err != nil {
				http.Error(w, err.Error(), http.StatusServiceUnavailable)
				return
			}
		}
		var request struct {
			UserID     string `json:"userId"`
			DeviceID   string `json:"deviceId"`
			DeviceName string `json:"deviceName"`
			TTLSeconds int    `json:"ttlSeconds"`
		}
		if !decodeJSON(w, r, &request) {
			return
		}
		ttl := 10 * time.Minute
		if request.TTLSeconds > 0 {
			ttl = time.Duration(request.TTLSeconds) * time.Second
		}
		view, code, err := a.registry.CreateEnrollmentWithName(request.UserID, request.DeviceID, request.DeviceName, ttl)
		if err != nil {
			writeRegistryError(w, err)
			return
		}
		if a.fingerprint != nil {
			fingerprint := strings.TrimSpace(a.fingerprint())
			if fingerprint == "" {
				_ = a.registry.RevokeEnrollment(view.ID)
				http.Error(w, "control TLS certificate is unavailable", http.StatusServiceUnavailable)
				return
			}
			code, err = FormatEnrollmentCode(fingerprint, code)
			if err != nil {
				_ = a.registry.RevokeEnrollment(view.ID)
				http.Error(w, "failed to bind invitation to control TLS identity", http.StatusInternalServerError)
				return
			}
		}
		writeJSON(w, http.StatusCreated, map[string]any{"code": code, "enrollment": view})
	case http.MethodDelete:
		if id == "" {
			http.Error(w, "enrollment id is required", http.StatusBadRequest)
			return
		}
		if err := a.registry.RevokeEnrollment(id); err != nil {
			writeRegistryError(w, err)
			return
		}
		w.WriteHeader(http.StatusNoContent)
	default:
		w.Header().Set("Allow", "GET, POST, DELETE")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

func (a *API) audit(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet {
		w.Header().Set("Allow", "GET")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
		return
	}
	limit := 100
	if value := strings.TrimSpace(r.URL.Query().Get("limit")); value != "" {
		parsed, err := strconv.Atoi(value)
		if err != nil || parsed < 1 {
			http.Error(w, "limit must be an integer between 1 and 1000", http.StatusBadRequest)
			return
		}
		limit = parsed
		if limit > 1000 {
			limit = 1000
		}
	}
	writeJSON(w, http.StatusOK, a.registry.ListAudit(limit))
}

func (a *API) userQuota(w http.ResponseWriter, r *http.Request, userID string) {
	if userID == "" || strings.Contains(userID, "/") {
		http.NotFound(w, r)
		return
	}
	switch r.Method {
	case http.MethodGet:
		quota, ok := a.registry.GetQuota(userID)
		if !ok {
			quota = UserQuota{Period: QuotaPeriodLifetime}
		}
		usage, _ := a.registry.GetUsage(userID)
		writeJSON(w, http.StatusOK, map[string]any{"userId": userID, "quota": quota, "usage": usage})
	case http.MethodPut:
		var request UserQuota
		if !decodeJSON(w, r, &request) {
			return
		}
		if err := a.registry.SetQuota(userID, request); err != nil {
			writeRegistryError(w, err)
			return
		}
		if !a.syncState(w) {
			return
		}
		quota, _ := a.registry.GetQuota(userID)
		writeJSON(w, http.StatusOK, map[string]any{"userId": userID, "quota": quota})
	default:
		w.Header().Set("Allow", "GET, PUT")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

func (a *API) collection(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		writeJSON(w, http.StatusOK, a.registry.List())
	case http.MethodPost:
		var request struct {
			UserID    string
			DeviceID  string
			PublicKey string
		}
		if !decodeJSON(w, r, &request) {
			return
		}
		device, err := a.registry.CreateDevice(request.UserID, request.DeviceID, request.PublicKey)
		if err != nil {
			writeRegistryError(w, err)
			return
		}
		if !a.syncState(w) {
			return
		}
		writeJSON(w, http.StatusCreated, device)
	default:
		w.Header().Set("Allow", "GET, POST")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

func (a *API) device(w http.ResponseWriter, r *http.Request, deviceID string) {
	if deviceID == "" || strings.Contains(deviceID, "/") {
		http.NotFound(w, r)
		return
	}
	switch r.Method {
	case http.MethodGet:
		device, err := a.registry.Get(deviceID)
		if err != nil {
			writeRegistryError(w, err)
			return
		}
		writeJSON(w, http.StatusOK, device)
	case http.MethodPatch:
		var request struct {
			Approved  *bool  `json:"approved"`
			Enabled   *bool  `json:"enabled"`
			PublicKey string `json:"publicKey"`
		}
		if !decodeJSON(w, r, &request) {
			return
		}
		var (
			device Device
			err    error
		)
		if request.Approved != nil {
			device, err = a.registry.SetApproval(deviceID, *request.Approved)
		} else if request.PublicKey != "" {
			device, err = a.registry.RotateKey(deviceID, request.PublicKey)
		} else if request.Enabled != nil {
			device, err = a.registry.SetEnabled(deviceID, *request.Enabled)
		} else {
			http.Error(w, "approved, enabled or publicKey is required", http.StatusBadRequest)
			return
		}
		if err != nil {
			writeRegistryError(w, err)
			return
		}
		if !a.syncState(w) {
			return
		}
		writeJSON(w, http.StatusOK, device)
	case http.MethodDelete:
		if err := a.registry.Revoke(deviceID); err != nil {
			writeRegistryError(w, err)
			return
		}
		if !a.syncState(w) {
			return
		}
		w.WriteHeader(http.StatusNoContent)
	default:
		w.Header().Set("Allow", "GET, PATCH, DELETE")
		http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
	}
}

func decodeJSON(w http.ResponseWriter, r *http.Request, target any) bool {
	r.Body = http.MaxBytesReader(w, r.Body, 64<<10)
	defer r.Body.Close()
	decoder := json.NewDecoder(r.Body)
	if err := decoder.Decode(target); err != nil {
		http.Error(w, "invalid json", http.StatusBadRequest)
		return false
	}
	return true
}

func writeJSON(w http.ResponseWriter, status int, value any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(value)
}

func writeRegistryError(w http.ResponseWriter, err error) {
	status := http.StatusInternalServerError
	switch {
	case errors.Is(err, ErrNotFound):
		status = http.StatusNotFound
	case errors.Is(err, ErrDuplicate), errors.Is(err, ErrApprovalPending), errors.Is(err, ErrApprovalNotPending), errors.Is(err, ErrAddressExhaust):
		status = http.StatusConflict
	case errors.Is(err, ErrInvalidKey), errors.Is(err, ErrInvalidDeviceName), errors.Is(err, ErrInvalidAllowed), errors.Is(err, ErrInvalidQuota):
		status = http.StatusBadRequest
	case errors.Is(err, ErrRevoked):
		status = http.StatusGone
	case errors.Is(err, ErrQuotaExceeded):
		status = http.StatusTooManyRequests
	}
	http.Error(w, registryErrorMessage(err), status)
}

func registryErrorMessage(err error) string {
	switch {
	case errors.Is(err, ErrApprovalPending):
		return "设备等待管理员批准，批准后客户端会自动连接"
	case errors.Is(err, ErrApprovalNotPending):
		return "设备当前不处于待批准状态"
	case errors.Is(err, ErrInvalidKey):
		return "WireGuard 公钥格式无效：必须是 Base64 编码，解码后恰好为 32 字节"
	case errors.Is(err, ErrInvalidDeviceName):
		return "设备名称最多 64 个字符"
	case errors.Is(err, ErrDuplicate):
		return "设备 ID 或 WireGuard 公钥已存在"
	case errors.Is(err, ErrAddressExhaust):
		return "WireGuard 地址池已耗尽"
	case errors.Is(err, ErrInvalidAllowed):
		return "WireGuard Allowed IPs 配置无效"
	case errors.Is(err, ErrQuotaExceeded):
		return "用户设备数量或流量配额已超限"
	case errors.Is(err, ErrInvalidQuota):
		return "WireGuard 用户配额配置无效"
	case errors.Is(err, ErrNotFound):
		return "未找到 WireGuard 设备"
	case errors.Is(err, ErrRevoked):
		return "WireGuard 设备已撤销"
	default:
		return err.Error()
	}
}
