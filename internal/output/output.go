// Package output 负责探测结果的格式化输出（text / json / yaml）。
package output

import (
	"encoding/json"
	"fmt"
	"io"
	"regexp"
	"strconv"
	"strings"

	"mdnsscanner/internal/banner"
	"mdnsscanner/internal/probe"
)

// Format 输出格式。
type Format string

const (
	FormatText Format = "text"
	FormatJSON Format = "json"
	FormatYAML Format = "yaml"
)

// ParseFormat 校验并解析格式参数。
func ParseFormat(s string) (Format, error) {
	switch f := Format(s); f {
	case FormatText, FormatJSON, FormatYAML:
		return f, nil
	}
	return "", fmt.Errorf("unsupported format %q (want text|json|yaml)", s)
}

// Write 按指定格式输出结果列表。
func Write(w io.Writer, format Format, results []probe.Result) error {
	switch format {
	case FormatJSON:
		return writeJSON(w, results)
	case FormatYAML:
		return writeYAML(w, results)
	default:
		return writeText(w, results)
	}
}

// ---------- text（对齐需求示例格式） ----------

func writeText(w io.Writer, results []probe.Result) error {
	var sb strings.Builder
	for i, r := range results {
		if i > 0 {
			sb.WriteString("\n")
		}
		sb.WriteString("target: " + r.Addr() + "\n")
		if r.Banner == nil {
			if r.Err != nil {
				sb.WriteString("error: " + r.Err.Error() + "\n")
			}
			continue
		}
		b := r.Banner
		if b.Host != "" {
			sb.WriteString("host: " + b.Host + "\n")
		}
		sb.WriteString("services:\n")
		for _, s := range b.Services {
			sb.WriteString("  " + s.Key() + ":\n")
			if s.Name != "" {
				sb.WriteString("    Name=" + s.Name + "\n")
			}
			if s.IPv4 != "" {
				sb.WriteString("    IPv4=" + s.IPv4 + "\n")
			}
			if s.IPv6 != "" {
				sb.WriteString("    IPv6=" + s.IPv6 + "\n")
			}
			if s.Hostname != "" {
				sb.WriteString("    Hostname=" + s.Hostname + "\n")
			}
			if s.TTL > 0 {
				sb.WriteString("    TTL=" + strconv.FormatUint(uint64(s.TTL), 10) + "\n")
			}
			for _, line := range s.TXT {
				if line == "" {
					continue
				}
				sb.WriteString("    " + line + "\n")
			}
		}
		if len(b.PTRAnswers) > 0 {
			sb.WriteString("  answers:\n    PTR:\n")
			for _, p := range b.PTRAnswers {
				sb.WriteString("      - " + p + "\n")
			}
		}
	}
	_, err := io.WriteString(w, sb.String())
	return err
}

// ---------- yaml（手写序列化，保持字段顺序与示例一致） ----------

func writeYAML(w io.Writer, results []probe.Result) error {
	var sb strings.Builder
	for i, r := range results {
		if i > 0 {
			sb.WriteString("\n")
		}
		sb.WriteString("- ip: " + yamlScalar(r.IP) + "\n")
		sb.WriteString("  port: " + strconv.Itoa(r.Port) + "\n")
		if r.Banner == nil {
			if r.Err != nil {
				sb.WriteString("  error: " + yamlScalar(r.Err.Error()) + "\n")
			}
			continue
		}
		b := r.Banner
		if b.Host != "" {
			sb.WriteString("  host: " + yamlScalar(b.Host) + "\n")
		}
		sb.WriteString("  banner:\n")
		sb.WriteString("    services:\n")
		for _, s := range b.Services {
			sb.WriteString("      " + yamlScalar(s.Key()) + ":\n")
			if s.Name != "" {
				sb.WriteString("        Name: " + yamlScalar(s.Name) + "\n")
			}
			if s.IPv4 != "" {
				sb.WriteString("        IPv4: " + yamlScalar(s.IPv4) + "\n")
			}
			if s.IPv6 != "" {
				sb.WriteString("        IPv6: " + yamlScalar(s.IPv6) + "\n")
			}
			if s.Hostname != "" {
				sb.WriteString("        Hostname: " + yamlScalar(s.Hostname) + "\n")
			}
			if s.TTL > 0 {
				sb.WriteString("        TTL: " + strconv.FormatUint(uint64(s.TTL), 10) + "\n")
			}
			for _, kv := range banner.ParseTXTOrdered(s.TXT) {
				sb.WriteString("        " + yamlScalar(kv.Key) + ": " + yamlScalar(kv.Value) + "\n")
			}
		}
		if len(b.PTRAnswers) > 0 {
			sb.WriteString("    answers:\n      PTR:\n")
			for _, p := range b.PTRAnswers {
				sb.WriteString("        - " + yamlScalar(p) + "\n")
			}
		}
	}
	_, err := io.WriteString(w, sb.String())
	return err
}

var yamlQuoteRe = regexp.MustCompile(`^(?:-?\d+|-?\d+\.\d+|true|false|null|~|on|off|yes|no)$`)

// yamlScalar 输出 YAML 标量：纯数字等会被误解析为其他类型的值加引号防类型漂移
// （如 fwBuildNum=20260214），含保留字符的值用单引号包裹。
func yamlScalar(s string) string {
	if s == "" {
		return `""`
	}
	if yamlQuoteRe.MatchString(s) {
		return `"` + s + `"`
	}
	if strings.ContainsAny(s, ":#{}[],&*!|>'\"%@`") ||
		strings.HasPrefix(s, " ") || strings.HasSuffix(s, " ") ||
		strings.HasPrefix(s, "- ") {
		return "'" + strings.ReplaceAll(s, "'", "''") + "'"
	}
	return s
}

// ---------- json ----------

type serviceJSON struct {
	Port     int               `json:"port,omitempty"`
	Proto    string            `json:"proto,omitempty"`
	Service  string            `json:"service"`
	Name     string            `json:"name"`
	Hostname string            `json:"hostname,omitempty"`
	IPv4     string            `json:"ipv4,omitempty"`
	IPv6     string            `json:"ipv6,omitempty"`
	TTL      uint32            `json:"ttl"`
	TXT      []string          `json:"txt,omitempty"`
	TXTKV    map[string]string `json:"txt_kv,omitempty"`
}

type bannerJSON struct {
	Host       string        `json:"host,omitempty"`
	Services   []serviceJSON `json:"services"`
	PTRAnswers []string      `json:"answers_ptr,omitempty"`
}

type resultJSON struct {
	IP     string      `json:"ip"`
	Port   int         `json:"port"`
	Host   string      `json:"host,omitempty"`
	Banner *bannerJSON `json:"banner,omitempty"`
	Error  string      `json:"error,omitempty"`
}

func writeJSON(w io.Writer, results []probe.Result) error {
	out := make([]resultJSON, 0, len(results))
	for _, r := range results {
		item := resultJSON{IP: r.IP, Port: r.Port}
		if r.Err != nil {
			item.Error = r.Err.Error()
		}
		if r.Banner != nil {
			item.Host = r.Banner.Host
			bj := &bannerJSON{
				Host:       r.Banner.Host,
				Services:   make([]serviceJSON, 0, len(r.Banner.Services)),
				PTRAnswers: r.Banner.PTRAnswers,
			}
			for _, s := range r.Banner.Services {
				bj.Services = append(bj.Services, serviceJSON{
					Port:     s.Port,
					Proto:    s.Proto,
					Service:  s.Service,
					Name:     s.Name,
					Hostname: s.Hostname,
					IPv4:     s.IPv4,
					IPv6:     s.IPv6,
					TTL:      s.TTL,
					TXT:      s.TXT,
					TXTKV:    s.TXTKV,
				})
			}
			item.Banner = bj
		}
		out = append(out, item)
	}
	enc := json.NewEncoder(w)
	enc.SetIndent("", "  ")
	enc.SetEscapeHTML(false)
	return enc.Encode(out)
}
