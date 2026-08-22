// Package banner 将 mDNS 响应记录聚合为深度识别的资产 banner。
package banner

import (
	"strconv"
	"strings"

	"mdnsscanner/internal/mdns"
)

// ServiceEntry 是一个 mDNS 服务实例的深度识别结果。
type ServiceEntry struct {
	Port     int    // SRV 端口；实例无 SRV 时为 0（如 device-info）
	Proto    string // "tcp" 或 "udp"
	Service  string // 服务类型名，如 "workstation"
	Name     string // 实例标签，如 "slw-nas [24:5e:be:69:a3:13]"（原样保留任意字节）
	Hostname string // SRV 目标主机名，如 "slw-nas.local"
	IPv4     string
	IPv6     string
	TTL      uint32
	TXT      []string          // TXT 原始行（保持报文顺序）
	TXTKV    map[string]string // 解析后的键值对（含 QTS 逗号格式增强解析）
}

// Key 返回条目标识，如 "9/tcp workstation"；无端口时返回服务类型名（如 "device-info"）。
func (e *ServiceEntry) Key() string {
	if e.Port > 0 && e.Proto != "" {
		return strconv.Itoa(e.Port) + "/" + e.Proto + " " + e.Service
	}
	if e.Service != "" {
		return e.Service
	}
	return e.Name
}

// Banner 是单目标的完整深度识别结果。
type Banner struct {
	Host       string // 主机名（SRV 目标中出现次数最多者）
	IPv4       string // 全局兜底 IPv4（首个 A 记录）
	IPv6       string // 全局兜底 IPv6（首个 AAAA 记录）
	Services   []*ServiceEntry
	PTRAnswers []string // 去重后的服务类型列表（按报文出现顺序）
}

// instance 聚合同一实例全名下的 PTR/SRV/TXT 记录。
type instance struct {
	ptr *mdns.Record
	srv *mdns.Record
	txt *mdns.Record
}

// Aggregate 将一次或多次响应的全部记录聚合成 banner。
// 聚合规则：PTR(服务类型→实例) + SRV(实例→主机:端口) + TXT(实例→属性) + A/AAAA(主机→地址)。
func Aggregate(recs []mdns.Record) *Banner {
	b := &Banner{}
	instances := map[string]*instance{}
	var order []string
	ptrSeen := map[string]bool{}

	addr4 := map[string]string{}
	addr6 := map[string]string{}
	var hostOrder []string
	hostCount := map[string]int{}

	get := func(name string) *instance {
		if inst, ok := instances[name]; ok {
			return inst
		}
		inst := &instance{}
		instances[name] = inst
		order = append(order, name)
		return inst
	}

	for i := range recs {
		r := &recs[i]
		if r.TTL == 0 {
			// TTL=0 为 goodbye 包（服务下线通告，RFC 6762 §10.1），不得聚合为资产
			continue
		}
		switch r.Type {
		case "PTR":
			// PTRAnswers 收集服务类型（记录 Name）
			if !ptrSeen[r.Name] {
				ptrSeen[r.Name] = true
				b.PTRAnswers = append(b.PTRAnswers, r.Name)
			}
			// Target 可能是服务实例，也可能是服务类型名（_services._dns-sd 枚举结果）
			label, _, _, svcType := SplitInstance(r.Target)
			if svcType != "" && label != "" && !strings.HasPrefix(label, "_") {
				inst := get(r.Target)
				if inst.ptr == nil {
					inst.ptr = r
				}
			}
		case "SRV":
			inst := get(r.Name)
			if inst.srv == nil {
				inst.srv = r
			}
			if hostCount[r.Host] == 0 {
				hostOrder = append(hostOrder, r.Host)
			}
			hostCount[r.Host]++
		case "TXT":
			inst := get(r.Name)
			if inst.txt == nil {
				inst.txt = r
			}
		case "A":
			addr4[r.Name] = r.Addr
			if b.IPv4 == "" {
				b.IPv4 = r.Addr
			}
		case "AAAA":
			addr6[r.Name] = r.Addr
			if b.IPv6 == "" {
				b.IPv6 = r.Addr
			}
		}
	}

	// 主机名推断：SRV 目标出现次数最多者优先，同数取先出现者
	for _, h := range hostOrder {
		if hostCount[h] > hostCount[b.Host] {
			b.Host = h
		}
	}

	for _, full := range order {
		inst := instances[full]
		label, service, proto, _ := SplitInstance(full)
		e := &ServiceEntry{Service: service, Proto: proto, Name: label}
		if inst.srv != nil {
			e.Port = int(inst.srv.Port)
			e.Hostname = inst.srv.Host
			e.TTL = inst.srv.TTL
			e.IPv4 = addr4[inst.srv.Host]
			e.IPv6 = addr6[inst.srv.Host]
		}
		if e.TTL == 0 && inst.ptr != nil {
			e.TTL = inst.ptr.TTL
		}
		if e.Hostname == "" {
			e.Hostname = b.Host
		}
		if e.IPv4 == "" {
			e.IPv4 = b.IPv4
		}
		if e.IPv6 == "" {
			e.IPv6 = b.IPv6
		}
		if inst.txt != nil {
			e.TXT = inst.txt.TXT
			e.TXTKV = ParseTXT(inst.txt.TXT)
		}
		b.Services = append(b.Services, e)
	}
	return b
}

// SplitInstance 拆分实例全名。
// 示例："slw-nas [24:5e:be:69:a3:13]._workstation._tcp.local"
// 返回 label="slw-nas [24:5e:be:69:a3:13]", service="workstation",
// proto="tcp", svcType="_tcp.local"。
// 无标准 _tcp/_udp.local 后缀时，label=全名，其余为空。
// 注意实例标签内部可含 "."，因此取最后一个 "." 分割（且必须存在带下划线的服务段）。
func SplitInstance(full string) (label, service, proto, svcType string) {
	lower := strings.ToLower(full)
	for _, suf := range []string{"._tcp.local", "._udp.local"} {
		if strings.HasSuffix(lower, suf) {
			svcType = full[len(full)-len(suf):]
			proto = suf[2:5] // "tcp" / "udp"
			head := full[:len(full)-len(suf)]
			if i := strings.LastIndex(head, "."); i >= 0 {
				label = head[:i]
				service = strings.TrimPrefix(head[i+1:], "_")
			} else {
				// 无实例标签：target 本身就是服务类型（如 _services._dns-sd 枚举结果）
				label = head
			}
			return
		}
	}
	label = full
	return
}

// KV 是有序键值对。
type KV struct {
	Key   string
	Value string
}

// ParseTXT 将 TXT 字符串列表解析为键值对 map。
// 支持：
//   - 标准格式   "path=/"、"model=Xserve"
//   - QTS 逗号格式 "accessType=https,accessPort=86,model=TS-X64,..."（整行按逗号拆分）
//
// value 中额外的 "=" 原样保留（仅切第一个 "="）。
func ParseTXT(lines []string) map[string]string {
	kv := map[string]string{}
	for _, pair := range ParseTXTOrdered(lines) {
		kv[pair.Key] = pair.Value
	}
	return kv
}

// ParseTXTOrdered 按 TXT 原始行顺序返回解析出的键值对。
func ParseTXTOrdered(lines []string) []KV {
	var out []KV
	for _, line := range lines {
		if line == "" {
			continue
		}
		// QTS 逗号格式：至少两段且每段均为 key=value
		if parts := strings.Split(line, ","); len(parts) > 1 {
			valid := true
			var pairs []KV
			for _, p := range parts {
				i := strings.Index(p, "=")
				if i <= 0 {
					valid = false
					break
				}
				pairs = append(pairs, KV{Key: p[:i], Value: p[i+1:]})
			}
			if valid {
				out = append(out, pairs...)
				continue
			}
		}
		// 标准单对格式
		if i := strings.Index(line, "="); i > 0 {
			out = append(out, KV{Key: line[:i], Value: line[i+1:]})
		}
	}
	return out
}
