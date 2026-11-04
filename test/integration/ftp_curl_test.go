package integration

import (
	"bufio"
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"tunnel/internal/client"
	"tunnel/internal/config"
	"tunnel/internal/msg"
	"tunnel/internal/server"
)

type curlFTPServer struct {
	control       net.Listener
	passive       map[int]*net.TCPListener
	freePorts     chan int
	tlsConfig     *tls.Config
	dataTimeout   time.Duration
	filesMu       sync.Mutex
	files         map[string][]byte
	connectionsMu sync.Mutex
	connections   map[net.Conn]struct{}
	wg            sync.WaitGroup
	closeOnce     sync.Once
}

func newCurlFTPServer(t *testing.T, controlPort, passiveStart, passiveEnd int, tlsConfig *tls.Config) *curlFTPServer {
	t.Helper()
	control, err := net.Listen("tcp", net.JoinHostPort("127.0.0.2", strconv.Itoa(controlPort)))
	if err != nil {
		t.Fatalf("启动测试 FTP 控制服务失败: %v", err)
	}
	return newCurlFTPServerWithControl(t, control, passiveStart, passiveEnd, tlsConfig)
}

// newCurlFTPServerWithControl 允许测试显式 FTPS 与隐式 FTPS 两种控制连接入口。
func newCurlFTPServerWithControl(t *testing.T, control net.Listener, passiveStart, passiveEnd int, tlsConfig *tls.Config) *curlFTPServer {
	t.Helper()
	s := &curlFTPServer{
		control:     control,
		passive:     make(map[int]*net.TCPListener),
		freePorts:   make(chan int, passiveEnd-passiveStart+1),
		tlsConfig:   tlsConfig,
		dataTimeout: 10 * time.Second,
		files:       map[string][]byte{"seed.txt": []byte("initial file\n")},
		connections: make(map[net.Conn]struct{}),
	}
	for port := passiveStart; port <= passiveEnd; port++ {
		ln, err := net.Listen("tcp", net.JoinHostPort("127.0.0.2", strconv.Itoa(port)))
		if err != nil {
			s.close()
			t.Fatalf("启动 FTP 被动端口 %d 失败: %v", port, err)
		}
		s.passive[port] = ln.(*net.TCPListener)
		s.freePorts <- port
	}
	s.wg.Add(1)
	go s.acceptLoop()
	t.Cleanup(s.close)
	return s
}

func (s *curlFTPServer) close() {
	s.closeOnce.Do(func() {
		_ = s.control.Close()
		for _, ln := range s.passive {
			_ = ln.Close()
		}
		s.connectionsMu.Lock()
		for conn := range s.connections {
			_ = conn.Close()
		}
		s.connectionsMu.Unlock()
		s.wg.Wait()
	})
}

func (s *curlFTPServer) acceptLoop() {
	defer s.wg.Done()
	for {
		conn, err := s.control.Accept()
		if err != nil {
			return
		}
		s.connectionsMu.Lock()
		s.connections[conn] = struct{}{}
		s.connectionsMu.Unlock()
		s.wg.Add(1)
		go s.serve(conn)
	}
}

func (s *curlFTPServer) serve(rawConn net.Conn) {
	defer s.wg.Done()
	defer func() {
		s.connectionsMu.Lock()
		delete(s.connections, rawConn)
		s.connectionsMu.Unlock()
		_ = rawConn.Close()
	}()

	conn := net.Conn(rawConn)
	reader := bufio.NewReader(conn)
	secureData := false
	reservedPort := 0
	renameFrom := ""
	_, _ = fmt.Fprint(conn, "220 tunnel FTP integration ready\r\n")

	defer func() {
		if reservedPort != 0 {
			s.releasePassive(reservedPort)
		}
	}()

	for {
		_ = conn.SetDeadline(time.Now().Add(30 * time.Second))
		line, err := reader.ReadString('\n')
		if err != nil {
			return
		}
		commandLine := strings.TrimSpace(line)
		command, argument, _ := strings.Cut(commandLine, " ")
		command = strings.ToUpper(command)
		argument = ftpFileName(argument)

		reply := func(format string, args ...any) bool {
			_, writeErr := fmt.Fprintf(conn, format, args...)
			return writeErr == nil
		}

		switch command {
		case "USER":
			if !reply("331 password required\r\n") {
				return
			}
		case "PASS":
			if !reply("230 logged in\r\n") {
				return
			}
		case "SYST":
			if !reply("215 UNIX Type: L8\r\n") {
				return
			}
		case "FEAT":
			if !reply("211-Features\r\n EPSV\r\n PASV\r\n UTF8\r\n SIZE\r\n211 End\r\n") {
				return
			}
		case "OPTS", "TYPE", "NOOP", "PBSZ", "REST", "CDUP":
			if !reply("200 command okay\r\n") {
				return
			}
		case "PWD":
			if !reply("257 \"/\" is current directory\r\n") {
				return
			}
		case "CWD":
			if !reply("250 directory changed\r\n") {
				return
			}
		case "AUTH":
			if strings.EqualFold(argument, "TLS") && s.tlsConfig != nil {
				if !reply("234 proceed with TLS\r\n") {
					return
				}
				tlsConn := tls.Server(conn, s.tlsConfig.Clone())
				_ = tlsConn.SetDeadline(time.Now().Add(10 * time.Second))
				if err := tlsConn.Handshake(); err != nil {
					return
				}
				conn = tlsConn
				reader = bufio.NewReader(conn)
			} else if !reply("502 TLS not available\r\n") {
				return
			}
		case "PROT":
			if strings.EqualFold(argument, "P") && s.tlsConfig != nil {
				secureData = true
				if !reply("200 private data protection enabled\r\n") {
					return
				}
			} else {
				secureData = false
				if !reply("200 clear data protection enabled\r\n") {
					return
				}
			}
		case "EPSV", "PASV":
			if command == "EPSV" && strings.EqualFold(argument, "ALL") {
				if !reply("200 EPSV ALL accepted\r\n") {
					return
				}
				continue
			}
			if reservedPort != 0 {
				s.releasePassive(reservedPort)
				reservedPort = 0
			}
			select {
			case reservedPort = <-s.freePorts:
			case <-time.After(500 * time.Millisecond):
				if !reply("425 no passive data ports available\r\n") {
					return
				}
				continue
			}
			if command == "EPSV" {
				if !reply("229 Entering Extended Passive Mode (|||%d|)\r\n", reservedPort) {
					return
				}
			} else {
				if !reply("227 Entering Passive Mode (127,0,0,1,%d,%d)\r\n", reservedPort/256, reservedPort%256) {
					return
				}
			}
		case "LIST", "NLST", "MLSD", "STOR", "RETR":
			if reservedPort == 0 {
				if !reply("425 use PASV or EPSV first\r\n") {
					return
				}
				continue
			}
			port := reservedPort
			reservedPort = 0
			var file []byte
			if command == "RETR" {
				s.filesMu.Lock()
				file, _ = s.files[argument]
				s.filesMu.Unlock()
				if file == nil {
					s.releasePassive(port)
					if !reply("550 file not found\r\n") {
						return
					}
					continue
				}
			}
			if !reply("150 opening data connection\r\n") {
				s.releasePassive(port)
				return
			}
			dataConn, acceptErr := s.acceptData(port, secureData)
			if acceptErr != nil {
				s.releasePassive(port)
				if !reply("425 data connection failed\r\n") {
					return
				}
				continue
			}
			var transferErr error
			switch command {
			case "STOR":
				var uploaded []byte
				uploaded, transferErr = io.ReadAll(io.LimitReader(dataConn, 1<<20))
				if transferErr == nil {
					s.filesMu.Lock()
					s.files[argument] = uploaded
					s.filesMu.Unlock()
				}
			case "RETR":
				_, transferErr = dataConn.Write(file)
			case "LIST", "NLST", "MLSD":
				_, transferErr = dataConn.Write(s.directoryListing(command))
			}
			_ = dataConn.Close()
			s.releasePassive(port)
			if transferErr != nil {
				if !reply("426 data transfer failed\r\n") {
					return
				}
			} else if !reply("226 transfer complete\r\n") {
				return
			}
		case "SIZE":
			s.filesMu.Lock()
			file, ok := s.files[argument]
			s.filesMu.Unlock()
			if ok {
				if !reply("213 %d\r\n", len(file)) {
					return
				}
			} else if !reply("550 file not found\r\n") {
				return
			}
		case "MDTM":
			if !reply("213 20261103000000\r\n") {
				return
			}
		case "RNFR":
			s.filesMu.Lock()
			_, ok := s.files[argument]
			s.filesMu.Unlock()
			if ok {
				renameFrom = argument
				if !reply("350 ready for destination name\r\n") {
					return
				}
			} else if !reply("550 file not found\r\n") {
				return
			}
		case "RNTO":
			if renameFrom == "" {
				if !reply("503 RNFR required first\r\n") {
					return
				}
				continue
			}
			s.filesMu.Lock()
			file, ok := s.files[renameFrom]
			if ok {
				delete(s.files, renameFrom)
				s.files[argument] = file
			}
			s.filesMu.Unlock()
			renameFrom = ""
			if ok {
				if !reply("250 file renamed\r\n") {
					return
				}
			} else if !reply("550 file not found\r\n") {
				return
			}
		case "DELE":
			s.filesMu.Lock()
			_, ok := s.files[argument]
			delete(s.files, argument)
			s.filesMu.Unlock()
			if ok {
				if !reply("250 file deleted\r\n") {
					return
				}
			} else if !reply("550 file not found\r\n") {
				return
			}
		case "MKD":
			if !reply("257 directory created\r\n") {
				return
			}
		case "RMD":
			if !reply("250 directory removed\r\n") {
				return
			}
		case "QUIT":
			_ = reply("221 goodbye\r\n")
			return
		case "":
			continue
		default:
			if !reply("200 command okay\r\n") {
				return
			}
		}
	}
}

func ftpFileName(path string) string {
	path = strings.TrimSpace(path)
	path = strings.TrimPrefix(path, "/")
	if index := strings.LastIndex(path, "/"); index >= 0 {
		path = path[index+1:]
	}
	return path
}

func (s *curlFTPServer) reservePassive() (int, bool) {
	select {
	case port := <-s.freePorts:
		return port, true
	case <-time.After(500 * time.Millisecond):
		return 0, false
	}
}

func (s *curlFTPServer) releasePassive(port int) {
	if port == 0 {
		return
	}
	select {
	case s.freePorts <- port:
	default:
	}
}

func (s *curlFTPServer) acceptData(port int, secure bool) (net.Conn, error) {
	listener := s.passive[port]
	timeout := s.dataTimeout
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	_ = listener.SetDeadline(time.Now().Add(timeout))
	conn, err := listener.Accept()
	if err != nil {
		return nil, err
	}
	if secure {
		if s.tlsConfig == nil {
			_ = conn.Close()
			return nil, fmt.Errorf("TLS data requested without server certificate")
		}
		tlsConn := tls.Server(conn, s.tlsConfig.Clone())
		_ = tlsConn.SetDeadline(time.Now().Add(10 * time.Second))
		if err := tlsConn.Handshake(); err != nil {
			_ = tlsConn.Close()
			return nil, err
		}
		return tlsConn, nil
	}
	return conn, nil
}

func (s *curlFTPServer) directoryListing(command string) []byte {
	s.filesMu.Lock()
	names := make([]string, 0, len(s.files))
	files := make(map[string][]byte, len(s.files))
	for name, content := range s.files {
		names = append(names, name)
		files[name] = append([]byte(nil), content...)
	}
	s.filesMu.Unlock()
	sort.Strings(names)
	var listing strings.Builder
	for _, name := range names {
		switch command {
		case "NLST":
			fmt.Fprintf(&listing, "%s\r\n", name)
		case "MLSD":
			fmt.Fprintf(&listing, "type=file;size=%d;modify=20261103000000; %s\r\n", len(files[name]), name)
		default:
			fmt.Fprintf(&listing, "-rw-r--r-- 1 test test %d Jan 03 00:00 %s\r\n", len(files[name]), name)
		}
	}
	return []byte(listing.String())
}

func freeLoopbackPairRange(t *testing.T, count int) int {
	t.Helper()
	for attempt := 0; attempt < 100; attempt++ {
		base := freeLoopbackPairPort(t)
		if base+count > 65535 {
			continue
		}
		listeners := make([]net.Listener, 0, count*2)
		valid := true
		for port := base; port < base+count && valid; port++ {
			for _, host := range []string{"127.0.0.2", "127.0.0.1"} {
				ln, err := net.Listen("tcp", net.JoinHostPort(host, strconv.Itoa(port)))
				if err != nil {
					valid = false
					break
				}
				listeners = append(listeners, ln)
			}
		}
		for _, ln := range listeners {
			_ = ln.Close()
		}
		if valid {
			return base
		}
	}
	t.Fatal("无法申请连续的 FTP 被动端口")
	return 0
}

func clientBuildFTPRangeProxiesForTest(name string, controlPort, passiveStart, passiveEnd int) []*msg.ProxyConf {
	proxies := []*msg.ProxyConf{{
		Name: name, Group: name, AppProtocol: "ftp-control",
		Type: "tcp", LocalIP: "127.0.0.2", LocalPort: controlPort,
		RemotePort: controlPort, PassivePortStart: passiveStart,
		PassivePortEnd: passiveEnd, Enabled: true,
	}}
	for port := passiveStart; port <= passiveEnd; port++ {
		proxies = append(proxies, &msg.ProxyConf{
			Name: fmt.Sprintf("%s-pasv-%d", name, port), Group: name,
			AppProtocol: "ftp-passive", Type: "tcp",
			LocalIP: "127.0.0.2", LocalPort: port, RemotePort: port,
			Enabled: true,
		})
	}
	return proxies
}

func startFTPCurlTunnel(t *testing.T, name string, controlPort, passiveStart, passiveEnd int) *client.Client {
	t.Helper()
	bindPort := freePort(t)
	token := "ftp-curl-integration-token"
	allowPorts := fmt.Sprintf("%d,%d-%d", controlPort, passiveStart, passiveEnd)
	srvStore := newSrvStore(t, config.ServerConfig{
		BindAddr: "127.0.0.1", BindPort: bindPort,
		DashboardPort: freePort(t), DashboardUser: "admin",
		DashboardPwd: "admin", Token: token, LogLevel: "error",
		AllowPorts: allowPorts,
	})
	srv := server.New(srvStore)
	go func() { _ = srv.Run() }()
	waitListen(t, bindPort)

	cliStore := newCliStore(t, config.ClientConfig{
		ServerAddr: "127.0.0.1", ServerPort: bindPort, Token: token,
		DashboardPort: freePort(t), DashboardUser: "admin",
		DashboardPwd: "admin", LogLevel: "error",
		Proxies: clientBuildFTPRangeProxiesForTest(name, controlPort, passiveStart, passiveEnd),
	})
	cli := client.New(cliStore)
	go cli.Run()
	waitStatus(t, cli, client.StatusOnline, 10*time.Second)
	waitProxyOnline(t, cli, name, 10*time.Second)
	for port := passiveStart; port <= passiveEnd; port++ {
		waitProxyOnline(t, cli, fmt.Sprintf("%s-pasv-%d", name, port), 10*time.Second)
	}
	t.Cleanup(func() {
		cli.Close()
		srv.Close()
	})
	return cli
}

func curlFTPCommand(args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	base := []string{"--silent", "--show-error", "--fail", "--connect-timeout", "5", "--max-time", "15", "--user", "test:test"}
	cmd := exec.CommandContext(ctx, "curl", append(base, args...)...)
	return cmd.CombinedOutput()
}

func runCurlFTP(t *testing.T, args ...string) []byte {
	t.Helper()
	if _, err := exec.LookPath("curl"); err != nil {
		t.Skip("当前环境未安装 curl，跳过真实 FTP 客户端集成测试")
	}
	output, err := curlFTPCommand(args...)
	if err != nil {
		t.Fatalf("curl FTP 命令失败: %v\n%s\nargs=%v", err, output, args)
	}
	return output
}

func openRawFTPControl(t *testing.T, port int) (net.Conn, *bufio.Reader) {
	t.Helper()
	conn, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", strconv.Itoa(port)), 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	reader := bufio.NewReader(conn)
	read := func(prefix string) {
		t.Helper()
		line, err := reader.ReadString('\n')
		if err != nil || !strings.HasPrefix(line, prefix) {
			t.Fatalf("FTP 响应错误: want=%q got=%q err=%v", prefix, line, err)
		}
	}
	send := func(command, prefix string) {
		t.Helper()
		if _, err := fmt.Fprintf(conn, "%s\r\n", command); err != nil {
			t.Fatal(err)
		}
		read(prefix)
	}
	read("220")
	send("USER test", "331")
	send("PASS test", "230")
	return conn, reader
}

func TestFTPRealClientPASVEPSVFileOperationsAndConcurrentSessions(t *testing.T) {
	if _, err := exec.LookPath("curl"); err != nil {
		t.Skip("当前环境未安装 curl，跳过真实 FTP 客户端集成测试")
	}
	passiveStart := freeLoopbackPairRange(t, 2)
	controlPort := freeLoopbackPairPort(t)
	for controlPort >= passiveStart && controlPort <= passiveStart+1 {
		controlPort = freeLoopbackPairPort(t)
	}
	ftp := newCurlFTPServer(t, controlPort, passiveStart, passiveStart+1, nil)
	startFTPCurlTunnel(t, "ftp-curl", controlPort, passiveStart, passiveStart+1)
	baseURL := fmt.Sprintf("ftp://127.0.0.1:%d/", controlPort)

	pasvListing := runCurlFTP(t, "--disable-epsv", "--list-only", baseURL)
	if !strings.Contains(string(pasvListing), "seed.txt") {
		t.Fatalf("PASV 目录列表缺少预置文件: %s", pasvListing)
	}
	epsvListing := runCurlFTP(t, "--list-only", baseURL)
	if !strings.Contains(string(epsvListing), "seed.txt") {
		t.Fatalf("EPSV 目录列表缺少预置文件: %s", epsvListing)
	}

	source := filepath.Join(t.TempDir(), "upload.txt")
	want := []byte("upload/download through passive tunnel\n")
	if err := os.WriteFile(source, want, 0o600); err != nil {
		t.Fatal(err)
	}
	runCurlFTP(t, "--upload-file", source, baseURL+"upload.txt")

	download := filepath.Join(t.TempDir(), "download.txt")
	runCurlFTP(t, "--output", download, baseURL+"upload.txt")
	got, err := os.ReadFile(download)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != string(want) {
		t.Fatalf("FTP 下载内容不一致: got=%q want=%q", got, want)
	}

	runCurlFTP(t, "--quote", "RNFR upload.txt", "--quote", "RNTO renamed.txt", "--list-only", baseURL)
	renamedListing := runCurlFTP(t, "--list-only", baseURL)
	if !strings.Contains(string(renamedListing), "renamed.txt") || strings.Contains(string(renamedListing), "upload.txt") {
		t.Fatalf("FTP 重命名结果错误: %s", renamedListing)
	}
	runCurlFTP(t, "--quote", "DELE renamed.txt", "--list-only", baseURL)
	ftp.filesMu.Lock()
	_, stillExists := ftp.files["renamed.txt"]
	ftp.filesMu.Unlock()
	if stillExists {
		t.Fatal("FTP DELE 后文件仍存在")
	}

	// PASV 地址必须是服务端对外地址，不能把内网 FTP 服务地址泄露给访客。
	pasvConn, pasvReader := openRawFTPControl(t, controlPort)
	if _, err := fmt.Fprint(pasvConn, "PASV\r\n"); err != nil {
		t.Fatal(err)
	}
	pasvLine, err := pasvReader.ReadString('\n')
	if err != nil || !strings.HasPrefix(pasvLine, "227") {
		t.Fatalf("读取 PASV 响应失败: line=%q err=%v", pasvLine, err)
	}
	start, end := strings.Index(pasvLine, "("), strings.Index(pasvLine, ")")
	if start < 0 || end <= start {
		t.Fatalf("PASV 响应格式错误: %s", pasvLine)
	}
	pasvFields := strings.Split(pasvLine[start+1:end], ",")
	if len(pasvFields) != 6 {
		t.Fatalf("PASV 地址字段数量错误: %s", pasvLine)
	}
	pasvHost := strings.Join(pasvFields[:4], ".")
	if pasvHost == "127.0.0.2" {
		t.Fatalf("PASV 响应泄露了内网地址: %s", pasvLine)
	}
	if pasvHost != "127.0.0.1" {
		t.Fatalf("PASV 响应未使用配置的对外地址: got=%s", pasvHost)
	}
	_ = pasvConn.Close()

	// 被动数据端口无人连接时应超时并释放端口，不能长期占用端口池。
	ftp.dataTimeout = 200 * time.Millisecond
	timeoutConn, timeoutReader := openRawFTPControl(t, controlPort)
	if _, err := fmt.Fprint(timeoutConn, "EPSV\r\n"); err != nil {
		t.Fatal(err)
	}
	if line, err := timeoutReader.ReadString('\n'); err != nil || !strings.HasPrefix(line, "229") {
		t.Fatalf("预留被动端口失败: line=%q err=%v", line, err)
	}
	if _, err := fmt.Fprint(timeoutConn, "LIST\r\n"); err != nil {
		t.Fatal(err)
	}
	if line, err := timeoutReader.ReadString('\n'); err != nil || !strings.HasPrefix(line, "150") {
		t.Fatalf("开始被动传输失败: line=%q err=%v", line, err)
	}
	timeoutStarted := time.Now()
	if line, err := timeoutReader.ReadString('\n'); err != nil || !strings.HasPrefix(line, "425") {
		t.Fatalf("未连接数据端口时应返回 425: line=%q err=%v", line, err)
	}
	if time.Since(timeoutStarted) > 2*time.Second {
		t.Fatalf("被动数据连接超时回收过慢: %s", time.Since(timeoutStarted))
	}
	if _, err := fmt.Fprint(timeoutConn, "EPSV\r\n"); err != nil {
		t.Fatal(err)
	}
	if line, err := timeoutReader.ReadString('\n'); err != nil || !strings.HasPrefix(line, "229") {
		t.Fatalf("数据连接超时后应释放端口池: line=%q err=%v", line, err)
	}
	_ = timeoutConn.Close()

	var wg sync.WaitGroup
	errs := make(chan error, 2)
	for i := 0; i < 2; i++ {
		i := i
		wg.Add(1)
		go func() {
			defer wg.Done()
			path := filepath.Join(t.TempDir(), fmt.Sprintf("parallel-%d.txt", i))
			content := []byte(fmt.Sprintf("parallel session %d", i))
			if err := os.WriteFile(path, content, 0o600); err != nil {
				errs <- err
				return
			}
			_, err := curlFTPCommand("--upload-file", path, baseURL+fmt.Sprintf("parallel-%d.txt", i))
			if err != nil {
				errs <- fmt.Errorf("并发 FTP 上传 %d 失败: %w", i, err)
			}
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Error(err)
	}
	ftp.filesMu.Lock()
	for i := 0; i < 2; i++ {
		name := fmt.Sprintf("parallel-%d.txt", i)
		if string(ftp.files[name]) != fmt.Sprintf("parallel session %d", i) {
			t.Errorf("并发会话文件内容错误: %s=%q", name, ftp.files[name])
		}
	}
	ftp.filesMu.Unlock()

	first, firstReader := openRawFTPControl(t, controlPort)
	second, secondReader := openRawFTPControl(t, controlPort)
	if _, err := first.Write([]byte("EPSV\r\n")); err != nil {
		t.Fatal(err)
	}
	if line, err := firstReader.ReadString('\n'); err != nil || !strings.HasPrefix(line, "229") {
		t.Fatalf("第一个会话应预留 EPSV 端口: %q %v", line, err)
	}
	if _, err := second.Write([]byte("EPSV\r\n")); err != nil {
		t.Fatal(err)
	}
	if line, err := secondReader.ReadString('\n'); err != nil || !strings.HasPrefix(line, "229") {
		t.Fatalf("第二个会话应预留另一个 EPSV 端口: %q %v", line, err)
	}
	third, thirdReader := openRawFTPControl(t, controlPort)
	if _, err := third.Write([]byte("EPSV\r\n")); err != nil {
		t.Fatal(err)
	}
	if line, err := thirdReader.ReadString('\n'); err != nil || !strings.HasPrefix(line, "425") {
		t.Fatalf("端口池耗尽时应返回 425: %q %v", line, err)
	}
	_ = first.Close()
	recovered := false
	for attempt := 0; attempt < 10; attempt++ {
		if _, err := third.Write([]byte("EPSV\r\n")); err != nil {
			t.Fatal(err)
		}
		line, err := thirdReader.ReadString('\n')
		if err != nil {
			t.Fatalf("重试 EPSV 读取失败: %v", err)
		}
		if strings.HasPrefix(line, "229") {
			recovered = true
			break
		}
		if !strings.HasPrefix(line, "425") {
			t.Fatalf("端口回收重试返回意外响应: %q", line)
		}
		time.Sleep(100 * time.Millisecond)
	}
	if !recovered {
		t.Fatal("控制连接断开后被动端口没有回收")
	}
	_ = second.Close()
	_ = third.Close()
}

func TestImplicitFTPSCurlThroughTunnel(t *testing.T) {
	if _, err := exec.LookPath("curl"); err != nil {
		t.Skip("当前环境未安装 curl，跳过隐式 FTPS 客户端集成测试")
	}
	passivePort := freeLoopbackPairPort(t)
	controlPort := freeLoopbackPairPort(t)
	for controlPort == passivePort {
		controlPort = freeLoopbackPairPort(t)
	}
	tlsConfig := testFTPSConfig(t)
	control, err := tls.Listen("tcp", net.JoinHostPort("127.0.0.2", strconv.Itoa(controlPort)), tlsConfig)
	if err != nil {
		t.Fatalf("启动隐式 FTPS 控制服务失败: %v", err)
	}
	newCurlFTPServerWithControl(t, control, passivePort, passivePort, tlsConfig)
	startFTPCurlTunnel(t, "ftps-implicit-curl", controlPort, passivePort, passivePort)

	baseURL := fmt.Sprintf("ftps://127.0.0.1:%d/", controlPort)
	listing := runCurlFTP(t, "--insecure", "--list-only", baseURL)
	if !strings.Contains(string(listing), "seed.txt") {
		t.Fatalf("隐式 FTPS 目录列表缺少预置文件: %s", listing)
	}
	source := filepath.Join(t.TempDir(), "implicit-secure.txt")
	want := []byte("implicit FTPS control and data TLS\n")
	if err := os.WriteFile(source, want, 0o600); err != nil {
		t.Fatal(err)
	}
	runCurlFTP(t, "--insecure", "--upload-file", source, baseURL+"implicit-secure.txt")
	download := filepath.Join(t.TempDir(), "implicit-secure-download.txt")
	runCurlFTP(t, "--insecure", "--output", download, baseURL+"implicit-secure.txt")
	got, err := os.ReadFile(download)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != string(want) {
		t.Fatalf("隐式 FTPS 下载内容不一致: got=%q want=%q", got, want)
	}
}

func TestExplicitFTPSCurlThroughTunnel(t *testing.T) {
	if _, err := exec.LookPath("curl"); err != nil {
		t.Skip("当前环境未安装 curl，跳过 FTPS 客户端集成测试")
	}
	passivePort := freeLoopbackPairPort(t)
	controlPort := freeLoopbackPairPort(t)
	for controlPort == passivePort {
		controlPort = freeLoopbackPairPort(t)
	}
	tlsConfig := testFTPSConfig(t)
	newCurlFTPServer(t, controlPort, passivePort, passivePort, tlsConfig)
	startFTPCurlTunnel(t, "ftps-curl", controlPort, passivePort, passivePort)
	baseURL := fmt.Sprintf("ftp://127.0.0.1:%d/", controlPort)
	listing := runCurlFTP(t, "--ssl-reqd", "--insecure", "--list-only", baseURL)
	if !strings.Contains(string(listing), "seed.txt") {
		t.Fatalf("显式 FTPS 目录列表缺少预置文件: %s", listing)
	}
	source := filepath.Join(t.TempDir(), "secure.txt")
	want := []byte("explicit FTPS control and data TLS\n")
	if err := os.WriteFile(source, want, 0o600); err != nil {
		t.Fatal(err)
	}
	runCurlFTP(t, "--ssl-reqd", "--insecure", "--upload-file", source, baseURL+"secure.txt")
	download := filepath.Join(t.TempDir(), "secure-download.txt")
	runCurlFTP(t, "--ssl-reqd", "--insecure", "--output", download, baseURL+"secure.txt")
	got, err := os.ReadFile(download)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != string(want) {
		t.Fatalf("FTPS 下载内容不一致: got=%q want=%q", got, want)
	}
}
