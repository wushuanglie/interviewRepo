// Package e2e 提供 CLI 级端到端验证：编译真实二进制 → 启动模拟器 → 运行 CLI → 断言输出。
package e2e

import (
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"testing"

	"mdnsscanner/internal/mock"
)

func TestCLIEndToEnd(t *testing.T) {
	if testing.Short() {
		t.Skip("short 模式跳过 CLI 编译")
	}

	// 1. 启动模拟 mDNS 服务器（随机端口）
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	go func() { _ = mock.Serve(pc) }()
	defer pc.Close()
	port := pc.LocalAddr().(*net.UDPAddr).Port

	// 2. 编译 CLI 二进制
	exe := filepath.Join(t.TempDir(), "mdnsscanner")
	if runtime.GOOS == "windows" {
		exe += ".exe"
	}
	build := exec.Command("go", "build", "-o", exe, ".")
	build.Dir = ".."
	build.Env = append(os.Environ(), "GOFLAGS=")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build: %v\n%s", err, out)
	}

	// 3. 运行 CLI（text 格式，对齐示例）
	run := exec.Command(exe, "-i", "127.0.0.1", "-p", strconv.Itoa(port), "-t", "3s", "-v", "1")
	out, err := run.CombinedOutput()
	if err != nil {
		t.Fatalf("run: %v\n%s", err, out)
	}
	got := string(out)

	// 4. 断言输出覆盖示例数据集全部深度字段
	for _, want := range []string{
		"target: 127.0.0.1:" + strconv.Itoa(port),
		"host: slw-nas.local",
		"9/tcp workstation",
		"Name=slw-nas [24:5e:be:69:a3:13]",
		"IPv4=192.168.1.100",
		"IPv6=fe80::265e:beff:fe69:a313",
		"Hostname=slw-nas.local",
		"TTL=10",
		"5000/tcp http",
		"path=/",
		"445/tcp smb",
		"5000/tcp qdiscover",
		"accessType=https,accessPort=86,model=TS-X64,displayModel=TS-464C,fwVer=5.2.9,fwBuildNum=20260214",
		"device-info",
		"model=Xserve",
		"548/tcp afpovertcp",
		"answers",
		"_workstation._tcp.local",
		"_http._tcp.local",
		"_smb._tcp.local",
		"_qdiscover._tcp.local",
		"_device-info._tcp.local",
		"_afpovertcp._tcp.local",
	} {
		if !strings.Contains(got, want) {
			t.Errorf("text 输出缺少关键内容: %q", want)
		}
	}

	// 5. 验证 json 输出模式
	runJSON := exec.Command(exe, "-i", "127.0.0.1", "-p", strconv.Itoa(port), "-t", "3s", "-f", "json")
	outJSON, err := runJSON.Output()
	if err != nil {
		t.Fatalf("run json: %v", err)
	}
	for _, want := range []string{
		`"host": "slw-nas.local"`,
		`"service": "workstation"`,
		`"name": "slw-nas [24:5e:be:69:a3:13]"`,
		`"fwBuildNum": "20260214"`,
		`"model": "TS-X64"`,
	} {
		if !strings.Contains(string(outJSON), want) {
			t.Errorf("json 输出缺少关键内容: %q", want)
		}
	}
}
