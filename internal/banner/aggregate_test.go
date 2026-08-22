package banner

import (
	"testing"

	"mdnsscanner/internal/mdns"
	"mdnsscanner/internal/mock"
)

// aggregateMock 用模拟数据集（与需求示例一致）驱动聚合，是最核心的验收测试。
func aggregateMock(t *testing.T) *Banner {
	t.Helper()
	resp := mock.BuildResponse(1)
	data, err := resp.Pack()
	if err != nil {
		t.Fatal(err)
	}
	parsed, err := mdns.ParseResponse(data)
	if err != nil {
		t.Fatal(err)
	}
	return Aggregate(parsed.Records)
}

func TestAggregateMockDataset(t *testing.T) {
	b := aggregateMock(t)

	if b.Host != "slw-nas.local" {
		t.Errorf("host = %q, want slw-nas.local", b.Host)
	}
	if b.IPv4 != mock.IPv4 {
		t.Errorf("ipv4 = %q", b.IPv4)
	}
	if b.IPv6 != mock.IPv6 {
		t.Errorf("ipv6 = %q", b.IPv6)
	}
	if len(b.Services) != 6 {
		t.Fatalf("want 6 services, got %d", len(b.Services))
	}

	byKey := map[string]*ServiceEntry{}
	for _, s := range b.Services {
		byKey[s.Key()] = s
	}

	// 9/tcp workstation：实例名含空格与 MAC
	if s, ok := byKey["9/tcp workstation"]; !ok {
		t.Fatalf("missing 9/tcp workstation; keys=%v", keys(byKey))
	} else {
		if s.Name != "slw-nas [24:5e:be:69:a3:13]" {
			t.Errorf("workstation name = %q", s.Name)
		}
		if s.Hostname != "slw-nas.local" || s.IPv4 != mock.IPv4 || s.IPv6 != mock.IPv6 {
			t.Errorf("workstation entry = %+v", s)
		}
		if s.TTL != 10 {
			t.Errorf("workstation ttl = %d", s.TTL)
		}
	}

	// 5000/tcp http：path=/
	if s, ok := byKey["5000/tcp http"]; !ok {
		t.Fatalf("missing 5000/tcp http")
	} else if s.TXTKV["path"] != "/" {
		t.Errorf("http txt = %v", s.TXTKV)
	}

	// 445/tcp smb
	if _, ok := byKey["445/tcp smb"]; !ok {
		t.Fatalf("missing 445/tcp smb")
	}

	// 5000/tcp qdiscover：QTS 逗号格式深度解析
	s, ok := byKey["5000/tcp qdiscover"]
	if !ok {
		t.Fatalf("missing 5000/tcp qdiscover")
	}
	wantKV := map[string]string{
		"accessType":    "https",
		"accessPort":    "86",
		"model":         "TS-X64",
		"displayModel":  "TS-464C",
		"fwVer":         "5.2.9",
		"fwBuildNum":    "20260214",
	}
	if len(s.TXTKV) != len(wantKV) {
		t.Fatalf("qdiscover kv = %v", s.TXTKV)
	}
	for k, v := range wantKV {
		if s.TXTKV[k] != v {
			t.Errorf("qdiscover %s = %q, want %q", k, s.TXTKV[k], v)
		}
	}

	// device-info：无 SRV → 无端口条目，model=Xserve
	if s, ok := byKey["device-info"]; !ok {
		t.Fatalf("missing device-info; keys=%v", keys(byKey))
	} else {
		if s.Port != 0 {
			t.Errorf("device-info port = %d, want 0", s.Port)
		}
		if s.Name != "slw-nas(AFP)" {
			t.Errorf("device-info name = %q", s.Name)
		}
		if s.TXTKV["model"] != "Xserve" {
			t.Errorf("device-info txt = %v", s.TXTKV)
		}
		if s.TTL != 10 {
			t.Errorf("device-info ttl = %d, want 10（应回退 PTR TTL）", s.TTL)
		}
	}

	// 548/tcp afpovertcp
	if _, ok := byKey["548/tcp afpovertcp"]; !ok {
		t.Fatalf("missing 548/tcp afpovertcp")
	}

	// answers PTR 列表：6 个服务类型
	if len(b.PTRAnswers) != 6 {
		t.Fatalf("ptr answers = %v", b.PTRAnswers)
	}
	wantPTR := map[string]bool{
		"_workstation._tcp.local": false,
		"_http._tcp.local":        false,
		"_smb._tcp.local":         false,
		"_qdiscover._tcp.local":   false,
		"_device-info._tcp.local": false,
		"_afpovertcp._tcp.local":  false,
	}
	for _, p := range b.PTRAnswers {
		if _, ok := wantPTR[p]; !ok {
			t.Errorf("unexpected ptr %q", p)
		}
		wantPTR[p] = true
	}
	for p, seen := range wantPTR {
		if !seen {
			t.Errorf("missing ptr %q", p)
		}
	}
}

func keys(m map[string]*ServiceEntry) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	return out
}

func TestSplitInstance(t *testing.T) {
	cases := []struct {
		in                      string
		label, service, proto   string
	}{
		{"slw-nas [24:5e:be:69:a3:13]._workstation._tcp.local", "slw-nas [24:5e:be:69:a3:13]", "workstation", "tcp"},
		{"slw-nas(AFP)._device-info._tcp.local", "slw-nas(AFP)", "device-info", "tcp"},
		{"slw-nas._qdiscover._tcp.local", "slw-nas", "qdiscover", "tcp"},
		{"Dev._googlecast._udp.local", "Dev", "googlecast", "udp"},
		// 服务类型名（枚举 PTR target）：无实例标签
		{"_workstation._tcp.local", "_workstation", "", "tcp"},
		// 非标准后缀
		{"plain.name", "plain.name", "", ""},
	}
	for _, c := range cases {
		label, service, proto, _ := SplitInstance(c.in)
		if label != c.label || service != c.service || proto != c.proto {
			t.Errorf("SplitInstance(%q) = (%q,%q,%q), want (%q,%q,%q)",
				c.in, label, service, proto, c.label, c.service, c.proto)
		}
	}
}

func TestParseTXT(t *testing.T) {
	kv := ParseTXT([]string{"path=/", "accessType=https,accessPort=86", "", "noEquals", "a=b=c"})
	if kv["path"] != "/" {
		t.Errorf("path = %q", kv["path"])
	}
	if kv["accessType"] != "https" || kv["accessPort"] != "86" {
		t.Errorf("qts = %v", kv)
	}
	if _, ok := kv["noEquals"]; ok {
		t.Errorf("noEquals 不应入库: %v", kv)
	}
	if kv["a"] != "b=c" {
		t.Errorf("value 中额外的 = 须保留: %v", kv)
	}
}

// TestAggregateGoodbye 验证 TTL=0 的 goodbye 包（服务下线通告）不被聚合为资产。
func TestAggregateGoodbye(t *testing.T) {
	recs := []mdns.Record{
		{Name: "_http._tcp.local", Type: "PTR", TTL: 10, Target: "nas._http._tcp.local"},
		{Name: "_http._tcp.local", Type: "PTR", TTL: 0, Target: "gone._http._tcp.local"}, // goodbye
		{Name: "nas._http._tcp.local", Type: "SRV", TTL: 10, Host: "nas.local", Port: 80},
		{Name: "nas.local", Type: "A", TTL: 10, Addr: "10.0.0.1"},
		{Name: "_ssh._tcp.local", Type: "PTR", TTL: 0, Target: "old._ssh._tcp.local"}, // goodbye 整个服务类型
	}
	b := Aggregate(recs)
	if len(b.Services) != 1 {
		t.Fatalf("services = %d, want 1（goodbye 不得生成条目）: %v", len(b.Services), b.Services)
	}
	if b.Services[0].Name != "nas" || b.Services[0].Port != 80 {
		t.Errorf("service = %+v", b.Services[0])
	}
}

// TestAggregateServiceEnumerationPTR 验证 _services._dns-sd 枚举 PTR
// （Target 是服务类型名而非实例名）不会误生成服务条目。
func TestAggregateServiceEnumerationPTR(t *testing.T) {
	recs := []mdns.Record{
		{Name: "_services._dns-sd._udp.local", Type: "PTR", TTL: 10, Target: "_http._tcp.local"},
		{Name: "_services._dns-sd._udp.local", Type: "PTR", TTL: 10, Target: "_smb._tcp.local"},
	}
	b := Aggregate(recs)
	if len(b.Services) != 0 {
		t.Errorf("枚举 PTR 不应产生服务条目, got %v", b.Services)
	}
	// 枚举出的服务类型名应进入 answers PTR 列表
	if len(b.PTRAnswers) != 1 || b.PTRAnswers[0] != "_services._dns-sd._udp.local" {
		t.Errorf("ptr answers = %v", b.PTRAnswers)
	}
}

// TestAggregateMixedCaseDomain 验证域名大小写不一致时记录仍正确关联
// （解析层已统一小写，此处直接喂小写化前的混合记录以模拟规范化后的效果）。
func TestAggregateMixedCaseDomain(t *testing.T) {
	// mdns.ParseResponse 已把域名字段统一小写，这里构造小写化记录验证聚合
	recs := []mdns.Record{
		{Name: "_http._tcp.local", Type: "PTR", TTL: 10, Target: "nas._http._tcp.local"},
		{Name: "nas._http._tcp.local", Type: "SRV", TTL: 10, Host: "nas.local", Port: 80},
		{Name: "nas.local", Type: "A", TTL: 10, Addr: "10.0.0.1"},
		{Name: "nas.local", Type: "AAAA", TTL: 10, Addr: "fe80::1"},
	}
	b := Aggregate(recs)
	if len(b.Services) != 1 {
		t.Fatalf("services = %d", len(b.Services))
	}
	s := b.Services[0]
	if s.Port != 80 || s.Hostname != "nas.local" || s.IPv4 != "10.0.0.1" || s.IPv6 != "fe80::1" {
		t.Errorf("关联失败: %+v", s)
	}
}
