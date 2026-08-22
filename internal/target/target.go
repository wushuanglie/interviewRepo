// Package target 负责解析 IP 网段与端口范围，生成探测任务。
package target

import (
	"fmt"
	"net"
	"strconv"
	"strings"
)

// Task 表示一个探测任务（IP + 端口）。
type Task struct {
	IP   net.IP
	Port int
}

// String 返回 "ip:port" 形式。
func (t Task) String() string {
	return net.JoinHostPort(t.IP.String(), strconv.Itoa(t.Port))
}

// maxIPs 单次扫描 IP 数量上限，防止误输入 /8 之类超大网段拖垮内存。
const maxIPs = 1 << 18

// ExpandIPs 解析 IP 输入，返回 IP 列表。
// 支持格式（可逗号组合）：
//   - 单 IP:      192.168.1.1
//   - CIDR:       192.168.1.0/24
//   - 连字符范围:  192.168.1.1-192.168.1.10 或 192.168.1.1-10（末段简写）
func ExpandIPs(input string) ([]net.IP, error) {
	var ips []net.IP
	for _, part := range strings.Split(input, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		var list []net.IP
		var err error
		switch {
		case strings.Contains(part, "/"):
			list, err = expandCIDR(part)
		case strings.Contains(part, "-"):
			list, err = expandRange(part)
		default:
			ip := net.ParseIP(part)
			if ip == nil {
				return nil, fmt.Errorf("invalid ip: %q", part)
			}
			list = []net.IP{ip}
		}
		if err != nil {
			return nil, err
		}
		ips = append(ips, list...)
		if len(ips) > maxIPs {
			return nil, fmt.Errorf("too many ips (>%d), please split the scan", maxIPs)
		}
	}
	if len(ips) == 0 {
		return nil, fmt.Errorf("no valid ip in input %q", input)
	}
	return ips, nil
}

// expandCIDR 展开 CIDR 网段；掩码小于 /31 时跳过网络地址与广播地址。
func expandCIDR(s string) ([]net.IP, error) {
	ip, ipnet, err := net.ParseCIDR(s)
	if err != nil {
		return nil, err
	}
	ones, bits := ipnet.Mask.Size()
	if bits != 32 {
		return nil, fmt.Errorf("only ipv4 cidr supported: %q", s)
	}
	n := 1 << uint(bits-ones)
	if n-2 > maxIPs {
		return nil, fmt.Errorf("cidr %s too large (%d hosts), max %d", s, n-2, maxIPs)
	}
	skipEdge := bits-ones >= 2
	var ips []net.IP
	for cur := ip.Mask(ipnet.Mask); ipnet.Contains(cur); incIP(cur) {
		if skipEdge && (isEdge(cur, ipnet, 0) || isEdge(cur, ipnet, 1)) {
			continue
		}
		ips = append(ips, cloneIP(cur))
	}
	return ips, nil
}

// isEdge 判断 ip 是否为网段的网络地址（edge=0）或广播地址（edge=1），仅 IPv4。
func isEdge(ip net.IP, ipnet *net.IPNet, edge byte) bool {
	b := ip.To4()
	m := ipnet.Mask
	last := len(m) - 1
	if edge == 0 {
		for i := 0; i < len(m); i++ {
			if b[i]&m[i] != b[i] {
				return false
			}
		}
		return true
	}
	for i := 0; i < last; i++ {
		if b[i]|^m[i] != b[i] {
			return false
		}
	}
	return b[last]|^m[last] == b[last]
}

// expandRange 展开 IPv4 连字符范围，如 192.168.1.1-10。
func expandRange(s string) ([]net.IP, error) {
	lo, hi, ok := strings.Cut(s, "-")
	if !ok {
		return nil, fmt.Errorf("invalid ip range: %q", s)
	}
	start := net.ParseIP(strings.TrimSpace(lo))
	if start == nil || start.To4() == nil {
		return nil, fmt.Errorf("invalid range start ip: %q", lo)
	}
	hi = strings.TrimSpace(hi)
	var end net.IP
	if strings.Count(hi, ".") == 3 {
		end = net.ParseIP(hi)
	} else {
		// 末段简写：192.168.1.1-10 → 192.168.1.10
		parts := strings.Split(strings.TrimSpace(lo), ".")
		if n, err := strconv.Atoi(hi); err == nil && n >= 0 && n <= 255 && len(parts) == 4 {
			parts[3] = hi
			end = net.ParseIP(strings.Join(parts, "."))
		}
	}
	if end == nil || end.To4() == nil {
		return nil, fmt.Errorf("invalid range end ip: %q", hi)
	}
	s4, e4 := ipToUint32(start.To4()), ipToUint32(end.To4())
	if e4 < s4 {
		s4, e4 = e4, s4
	}
	if e4-s4+1 > maxIPs {
		return nil, fmt.Errorf("ip range %s too large (%d hosts), max %d", s, e4-s4+1, maxIPs)
	}
	var ips []net.IP
	for v := s4; ; v++ {
		ips = append(ips, uint32ToIP(v))
		if v == e4 {
			break
		}
	}
	return ips, nil
}

func ipToUint32(ip net.IP) uint32 {
	b := ip.To4()
	return uint32(b[0])<<24 | uint32(b[1])<<16 | uint32(b[2])<<8 | uint32(b[3])
}

func uint32ToIP(v uint32) net.IP {
	return net.IPv4(byte(v>>24), byte(v>>16), byte(v>>8), byte(v))
}

func cloneIP(ip net.IP) net.IP {
	return append(net.IP(nil), ip...)
}

// incIP 就地将 IPv4 地址加一（大端进位）。
func incIP(ip net.IP) {
	for i := len(ip) - 1; i >= 0; i-- {
		ip[i]++
		if ip[i] != 0 {
			return
		}
	}
}

// ExpandPorts 解析端口输入，支持 5353、5000-6000 及逗号组合，自动去重。
func ExpandPorts(input string) ([]int, error) {
	var ports []int
	seen := map[int]bool{}
	for _, part := range strings.Split(input, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		lo, hi, ranged := strings.Cut(part, "-")
		l, err := parsePort(lo)
		if err != nil {
			return nil, err
		}
		h := l
		if ranged {
			h, err = parsePort(hi)
			if err != nil {
				return nil, err
			}
		}
		if h < l {
			l, h = h, l
		}
		for p := l; p <= h; p++ {
			if !seen[p] {
				seen[p] = true
				ports = append(ports, p)
			}
		}
	}
	if len(ports) == 0 {
		return nil, fmt.Errorf("no valid port in input %q", input)
	}
	return ports, nil
}

func parsePort(s string) (int, error) {
	p, err := strconv.Atoi(strings.TrimSpace(s))
	if err != nil || p < 1 || p > 65535 {
		return 0, fmt.Errorf("invalid port: %q", s)
	}
	return p, nil
}

// Generate 生成全部 (ip, port) 探测任务。
func Generate(ipInput, portInput string) ([]Task, error) {
	ips, err := ExpandIPs(ipInput)
	if err != nil {
		return nil, err
	}
	ports, err := ExpandPorts(portInput)
	if err != nil {
		return nil, err
	}
	tasks := make([]Task, 0, len(ips)*len(ports))
	for _, ip := range ips {
		for _, p := range ports {
			tasks = append(tasks, Task{IP: ip, Port: p})
		}
	}
	return tasks, nil
}
