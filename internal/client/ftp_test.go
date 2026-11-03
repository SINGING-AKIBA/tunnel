package client

import "testing"

func TestBuildFTPProxies(t *testing.T) {
	proxies, err := buildFTPProxies("ftp", "127.0.0.1", 21, 50000, 50003, true)
	if err != nil {
		t.Fatalf("生成 FTP 映射失败: %v", err)
	}
	if len(proxies) != 5 {
		t.Fatalf("期望 1 条控制连接和 4 条被动端口映射，得到 %d", len(proxies))
	}
	control := proxies[0]
	if control.AppProtocol != "ftp-control" || control.LocalPort != 21 || control.RemotePort != 21 {
		t.Fatalf("FTP 控制连接配置错误: %+v", control)
	}
	if control.PassivePortStart != 50000 || control.PassivePortEnd != 50003 {
		t.Fatalf("FTP 被动端口范围未保存: %+v", control)
	}
	for i, proxy := range proxies[1:] {
		wantPort := 50000 + i
		if proxy.AppProtocol != "ftp-passive" || proxy.Group != "ftp" || proxy.LocalPort != wantPort || proxy.RemotePort != wantPort {
			t.Fatalf("被动端口映射错误: %+v", proxy)
		}
	}
}

func TestBuildFTPProxiesRejectsUnsafeRanges(t *testing.T) {
	tests := []struct {
		name string
		control, start, end int
	}{
		{name: "empty range", control: 21, start: 0, end: 0},
		{name: "privileged passive port", control: 21, start: 20, end: 30},
		{name: "reversed range", control: 21, start: 50100, end: 50000},
		{name: "control overlaps passive", control: 50001, start: 50000, end: 50002},
		{name: "too many ports", control: 21, start: 50000, end: 50128},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if _, err := buildFTPProxies("ftp", "", tt.control, tt.start, tt.end, true); err == nil {
				t.Fatal("非法 FTP 端口范围必须拒绝")
			}
		})
	}
}
