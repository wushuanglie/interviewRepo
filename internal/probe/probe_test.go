package probe

import (
	"context"
	"net"
	"testing"
	"time"

	"mdnsscanner/internal/mock"
	"mdnsscanner/internal/target"
)

// startMock 在随机端口启动模拟 mDNS 服务器，返回其地址。
func startMock(t *testing.T) *net.UDPAddr {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = mock.Serve(pc) }()
	t.Cleanup(func() { _ = pc.Close() })
	return pc.LocalAddr().(*net.UDPAddr)
}

// findSilentPort 占用一个端口但不应答（读后即弃），用于模拟无响应目标。
func findSilentPort(t *testing.T) int {
	t.Helper()
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		buf := make([]byte, 1024)
		for {
			if _, _, err := pc.ReadFrom(buf); err != nil {
				return
			}
		}
	}()
	t.Cleanup(func() { _ = pc.Close() })
	return pc.LocalAddr().(*net.UDPAddr).Port
}

// TestProbeOneMockServer 端到端验证单目标探测（合包模式）：
// UDP 发包 → 模拟器应答 → 解析聚合 → banner 深度须达到示例数据集水平。
func TestProbeOneMockServer(t *testing.T) {
	addr := startMock(t)
	b, err := ProbeOne(context.Background(), "127.0.0.1", addr.Port, Options{Timeout: 2 * time.Second})
	if err != nil {
		t.Fatalf("probe: %v", err)
	}
	if b.Host != mock.HostName {
		t.Errorf("host = %q, want %q", b.Host, mock.HostName)
	}
	if len(b.Services) != 6 {
		t.Fatalf("services = %d, want 6", len(b.Services))
	}
	if len(b.PTRAnswers) != 6 {
		t.Errorf("ptr answers = %v", b.PTRAnswers)
	}
	if b.IPv6 != mock.IPv6 {
		t.Errorf("ipv6 = %q", b.IPv6)
	}
}

// TestProbeOneSplitMode 验证分类型逐包模式同样可用。
func TestProbeOneSplitMode(t *testing.T) {
	addr := startMock(t)
	b, err := ProbeOne(context.Background(), "127.0.0.1", addr.Port, Options{Timeout: 2 * time.Second, Split: true})
	if err != nil {
		t.Fatalf("probe split: %v", err)
	}
	if len(b.Services) != 6 {
		t.Fatalf("services = %d, want 6", len(b.Services))
	}
}

// TestProbeOneNoResponse 验证无响应目标返回 ErrNoResponse。
func TestProbeOneNoResponse(t *testing.T) {
	port := findSilentPort(t)
	_, err := ProbeOne(context.Background(), "127.0.0.1", port, Options{Timeout: 300 * time.Millisecond})
	if err == nil {
		t.Fatal("want ErrNoResponse, got nil")
	}
}

// TestRunEngine 验证并发引擎对多任务（存活 + 静默）的调度与结果收集。
func TestRunEngine(t *testing.T) {
	addr := startMock(t)
	silent := findSilentPort(t)

	tasks := []target.Task{
		{IP: net.ParseIP("127.0.0.1"), Port: addr.Port},
		{IP: net.ParseIP("127.0.0.1"), Port: silent},
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()

	var hits, misses int
	for r := range Run(ctx, tasks, Options{Concurrency: 4, Timeout: 500 * time.Millisecond}) {
		if r.Err != nil {
			misses++
			continue
		}
		hits++
		if r.Banner.Host != mock.HostName {
			t.Errorf("host = %q", r.Banner.Host)
		}
	}
	if hits != 1 || misses != 1 {
		t.Errorf("hits=%d misses=%d, want 1/1", hits, misses)
	}
}
