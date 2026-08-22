// Package probe 实现并发探测引擎：UDP 发包 → 超时窗口内循环收包 → 聚合 banner。
package probe

import (
	"context"
	"errors"
	"fmt"
	"math/rand"
	"net"
	"strconv"
	"sync"
	"time"

	"mdnsscanner/internal/banner"
	"mdnsscanner/internal/mdns"
	"mdnsscanner/internal/target"
)

// ErrNoResponse 表示目标在超时窗口内未返回任何 mDNS 记录。
var ErrNoResponse = errors.New("no mdns response")

// Options 探测引擎配置。
type Options struct {
	Concurrency  int           // 并发 worker 数
	Timeout      time.Duration // 单目标总超时
	Split        bool          // 每个服务类型独立发包
	RatePPS      int           // 发包限速（包/秒），0 为不限
	ServiceTypes []string      // 查询的服务类型清单，空则用默认清单
}

// Result 单任务探测结果。
type Result struct {
	IP     string
	Port   int
	Banner *banner.Banner
	Err    error
}

// Addr 返回 "ip:port"。
func (r Result) Addr() string {
	return net.JoinHostPort(r.IP, strconv.Itoa(r.Port))
}

// Run 并发探测全部任务，结果经 channel 返回（channel 关闭表示全部完成）。
// ctx 取消后尽快退出并关闭 channel。
func Run(ctx context.Context, tasks []target.Task, opts Options) <-chan Result {
	if opts.Concurrency <= 0 {
		opts.Concurrency = 100
	}
	if opts.Timeout <= 0 {
		opts.Timeout = 2 * time.Second
	}
	if len(opts.ServiceTypes) == 0 {
		opts.ServiceTypes = mdns.DefaultServiceTypes
	}

	taskCh := make(chan target.Task)
	out := make(chan Result, opts.Concurrency)
	limiter := newLimiter(opts.RatePPS)

	var wg sync.WaitGroup
	wg.Add(opts.Concurrency)
	for i := 0; i < opts.Concurrency; i++ {
		go func() {
			defer wg.Done()
			for t := range taskCh {
				if ctx.Err() != nil {
					continue
				}
				if limiter != nil && !limiter.acquire(ctx) {
					continue
				}
				b, err := ProbeOne(ctx, t.IP.String(), t.Port, opts)
				select {
				case out <- Result{IP: t.IP.String(), Port: t.Port, Banner: b, Err: err}:
				case <-ctx.Done():
				}
			}
		}()
	}

	go func() {
		defer close(taskCh)
		defer limiter.stop()
		for _, t := range tasks {
			select {
			case taskCh <- t:
			case <-ctx.Done():
				return
			}
		}
	}()

	go func() {
		wg.Wait()
		close(out)
	}()

	return out
}

// ProbeOne 探测单个 ip:port：
// 发送 mDNS 查询（可分类型多包），在超时窗口内循环收包（mDNS 应答可能分多个 UDP 包到达），
// 收到首个有效应答后将剩余等待缩短为 300ms 以收取尾包，随后聚合 banner。
func ProbeOne(ctx context.Context, ip string, port int, opts Options) (*banner.Banner, error) {
	if opts.Timeout <= 0 {
		opts.Timeout = 2 * time.Second
	}
	addr := net.JoinHostPort(ip, strconv.Itoa(port))
	d := net.Dialer{Timeout: opts.Timeout}
	conn, err := d.DialContext(ctx, "udp", addr)
	if err != nil {
		return nil, fmt.Errorf("dial: %w", err)
	}
	defer conn.Close()

	id := uint16(rand.Intn(65536)) // 非零随机 ID，用于过滤无关流量
	packets := mdns.BuildQueries(id, opts.ServiceTypes, opts.Split)
	for _, p := range packets {
		if _, err := conn.Write(p); err != nil {
			return nil, fmt.Errorf("write: %w", err)
		}
	}

	_ = conn.SetReadDeadline(time.Now().Add(opts.Timeout))
	var recs []mdns.Record
	buf := make([]byte, 9024) // mDNS 报文上限约 9000 字节
	gotAnswer := false
	for {
		if ctx.Err() != nil {
			break
		}
		n, rerr := conn.Read(buf)
		if rerr != nil {
			break // 超时（或收到有效应答后的短等待到期）
		}
		resp, perr := mdns.ParseResponse(buf[:n])
		if perr != nil {
			continue // 非响应包或解析失败，继续等待
		}
		if resp.ID != id && resp.ID != 0 {
			continue // 与本次查询无关的流量
		}
		if len(resp.Records) == 0 {
			continue
		}
		recs = append(recs, resp.Records...)
		if !gotAnswer {
			gotAnswer = true
			// 首个有效应答后仅再等 300ms 收尾包，加速扫描
			_ = conn.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
		}
	}
	if len(recs) == 0 {
		return nil, ErrNoResponse
	}
	return banner.Aggregate(recs), nil
}

// limiter 简单令牌桶限速器。
type limiter struct {
	tokens chan struct{}
	done   chan struct{}
}

func newLimiter(pps int) *limiter {
	if pps <= 0 {
		return nil
	}
	l := &limiter{
		tokens: make(chan struct{}, 1024),
		done:   make(chan struct{}),
	}
	go func() {
		ticker := time.NewTicker(time.Second / time.Duration(pps))
		defer ticker.Stop()
		for {
			select {
			case <-ticker.C:
				select {
				case l.tokens <- struct{}{}:
				default:
				}
			case <-l.done:
				return
			}
		}
	}()
	return l
}

func (l *limiter) acquire(ctx context.Context) bool {
	if l == nil {
		return true
	}
	select {
	case <-l.tokens:
		return true
	default:
		select {
		case <-l.tokens:
			return true
		case <-ctx.Done():
			return false
		}
	}
}

func (l *limiter) stop() {
	if l == nil {
		return
	}
	select {
	case <-l.done:
	default:
		close(l.done)
	}
}
