package client

import (
	"net"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"tunnel/internal/config"
)

func newClientForLifecycleTest(t *testing.T) *Client {
	t.Helper()
	store, err := config.NewStore(filepath.Join(t.TempDir(), "client.json"), config.DefaultClientConfig)
	if err != nil {
		t.Fatal(err)
	}
	return New(store)
}

func TestClientCloseWaitsForActiveReadSession(t *testing.T) {
	cli := newClientForLifecycleTest(t)
	clientConn, peer := net.Pipe()
	defer peer.Close()
	if !cli.beginSession(clientConn) {
		t.Fatal("未关闭的客户端应允许启动会话")
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		defer cli.endSession()
		_ = cli.readLoop(clientConn)
	}()

	cli.Close()
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("Close 应关闭控制连接并等待 readLoop 退出")
	}
	if cli.beginSession(clientConn) {
		t.Fatal("Close 后不能再启动新会话")
	}
}

func TestClientCloseSerializesWorkerWaitGroupStarts(t *testing.T) {
	cli := newClientForLifecycleTest(t)
	var starter sync.WaitGroup
	starter.Add(1)
	go func() {
		defer starter.Done()
		for i := 0; i < 1000; i++ {
			if !cli.startWorker() {
				return
			}
			go func() {
				defer cli.workerWg.Done()
				time.Sleep(time.Millisecond)
			}()
		}
	}()

	cli.Close()
	starter.Wait()
	if cli.startWorker() {
		cli.workerWg.Done()
		t.Fatal("Close 返回后不应再允许增加工作连接 WaitGroup")
	}
}
