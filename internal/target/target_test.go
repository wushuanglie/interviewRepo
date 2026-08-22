package target

import (
	"net"
	"testing"
)

func ipEq(a, b string) bool {
	return net.ParseIP(a).Equal(net.ParseIP(b))
}

func TestExpandIPsSingle(t *testing.T) {
	ips, err := ExpandIPs("192.168.1.1")
	if err != nil {
		t.Fatal(err)
	}
	if len(ips) != 1 || !ipEq(ips[0].String(), "192.168.1.1") {
		t.Fatalf("got %v", ips)
	}
}

func TestExpandIPsCIDR(t *testing.T) {
	// /29 = 8 地址，去网络/广播后 6 个：.1 ~ .6
	ips, err := ExpandIPs("192.168.1.0/29")
	if err != nil {
		t.Fatal(err)
	}
	if len(ips) != 6 {
		t.Fatalf("want 6 ips, got %d: %v", len(ips), ips)
	}
	if !ipEq(ips[0].String(), "192.168.1.1") || !ipEq(ips[5].String(), "192.168.1.6") {
		t.Fatalf("range = %v", ips)
	}
}

func TestExpandIPsCIDRFull(t *testing.T) {
	// /31 与 /32 不去边缘地址
	ips, err := ExpandIPs("10.0.0.0/31")
	if err != nil {
		t.Fatal(err)
	}
	if len(ips) != 2 {
		t.Fatalf("want 2 ips, got %v", ips)
	}
	ips, err = ExpandIPs("10.0.0.7/32")
	if err != nil {
		t.Fatal(err)
	}
	if len(ips) != 1 {
		t.Fatalf("want 1 ip, got %v", ips)
	}
}

func TestExpandIPsRange(t *testing.T) {
	// 末段简写
	ips, err := ExpandIPs("192.168.1.1-3")
	if err != nil {
		t.Fatal(err)
	}
	if len(ips) != 3 || !ipEq(ips[2].String(), "192.168.1.3") {
		t.Fatalf("got %v", ips)
	}
	// 完整 IP 范围
	ips, err = ExpandIPs("192.168.1.250-192.168.2.2")
	if err != nil {
		t.Fatal(err)
	}
	if len(ips) != 9 { // .250~.255 共 6 个 + 192.168.2.0~.2 共 3 个
		t.Fatalf("want 9 ips, got %d", len(ips))
	}
}

func TestExpandIPsMixed(t *testing.T) {
	ips, err := ExpandIPs("10.1.1.1, 10.1.2.0/30")
	if err != nil {
		t.Fatal(err)
	}
	if len(ips) != 3 {
		t.Fatalf("want 3 ips, got %v", ips)
	}
}

func TestExpandIPsErrors(t *testing.T) {
	for _, bad := range []string{"abc", "10.0.0.0/8", "10.0.0.1-", "300.1.1.1", ""} {
		if _, err := ExpandIPs(bad); err == nil {
			t.Errorf("input %q: want error, got nil", bad)
		}
	}
}

func TestExpandPorts(t *testing.T) {
	ports, err := ExpandPorts("5353")
	if err != nil || len(ports) != 1 || ports[0] != 5353 {
		t.Fatalf("got %v, %v", ports, err)
	}
	ports, err = ExpandPorts("5000-5002,80")
	if err != nil {
		t.Fatal(err)
	}
	if len(ports) != 4 || ports[0] != 5000 || ports[3] != 80 {
		t.Fatalf("got %v", ports)
	}
	// 去重
	ports, err = ExpandPorts("80,80,79-81")
	if err != nil {
		t.Fatal(err)
	}
	if len(ports) != 3 {
		t.Fatalf("dedup failed: %v", ports)
	}
	if _, err := ExpandPorts("0"); err == nil {
		t.Error("port 0 should be rejected")
	}
	if _, err := ExpandPorts("70000"); err == nil {
		t.Error("port 70000 should be rejected")
	}
}

func TestGenerate(t *testing.T) {
	tasks, err := Generate("192.168.1.1-2", "5353-5354")
	if err != nil {
		t.Fatal(err)
	}
	if len(tasks) != 4 {
		t.Fatalf("want 4 tasks, got %d", len(tasks))
	}
	want := "192.168.1.1:5353"
	if tasks[0].String() != want {
		t.Fatalf("first task = %s, want %s", tasks[0], want)
	}
}
