// mdnsscanner 是一个 mDNS 协议网站测绘 CLI：
// 输入 IP 网段与端口范围，输出该范围内 mDNS 协议资产的深度识别信息
// （ip / port / host / services banner：实例名、A/AAAA 地址、TXT 属性、TTL、PTR 应答列表）。
package main

import (
	"context"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"syscall"
	"time"

	"mdnsscanner/internal/output"
	"mdnsscanner/internal/probe"
	"mdnsscanner/internal/target"
)

func main() {
	var (
		ipInput   = flag.String("i", "", "IP 网段/单 IP/范围（必填），如 192.168.1.0/24，支持逗号组合与 192.168.1.1-10 简写")
		portInput = flag.String("p", "5353", "端口范围，如 5353 或 5000-6000，支持逗号组合")
		conc      = flag.Int("c", 800, "并发数")
		timeout   = flag.Duration("t", 2*time.Second, "单目标探测超时")
		rate      = flag.Int("rate", 0, "发包限速（包/秒），0 为不限")
		split     = flag.Bool("split", false, "每个服务类型独立发包（兼容只应答首个 Question 的设备）")
		format    = flag.String("f", "text", "输出格式: text | json | yaml")
		outFile   = flag.String("o", "", "输出文件路径（默认 stdout）")
		verbose   = flag.Int("v", 0, "日志级别: 0 静默 / 1 存活明细 / 2 调试")
	)
	flag.Usage = func() {
		fmt.Fprintf(os.Stderr, "mdnsscanner - mDNS 协议网站测绘工具\n\n")
		fmt.Fprintf(os.Stderr, "用法: mdnsscanner -i 192.168.1.0/24 [-p 5353] [-f json|yaml|text]\n\n")
		fmt.Fprintf(os.Stderr, "参数:\n")
		flag.PrintDefaults()
	}
	flag.Parse()

	if *ipInput == "" {
		fmt.Fprintln(os.Stderr, "错误: 必须通过 -i 指定 IP 网段")
		flag.Usage()
		os.Exit(2)
	}

	fmtFlag, err := output.ParseFormat(*format)
	if err != nil {
		fmt.Fprintf(os.Stderr, "错误: %v\n", err)
		os.Exit(2)
	}

	tasks, err := target.Generate(*ipInput, *portInput)
	if err != nil {
		fmt.Fprintf(os.Stderr, "解析目标失败: %v\n", err)
		os.Exit(2)
	}

	// Ctrl+C 优雅退出：取消扫描并输出已采集结果
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	opts := probe.Options{
		Concurrency: *conc,
		Timeout:     *timeout,
		Split:       *split,
		RatePPS:     *rate,
	}

	var results []probe.Result
	miss := 0
	for r := range probe.Run(ctx, tasks, opts) {
		if r.Err != nil {
			miss++
			if *verbose >= 1 {
				fmt.Fprintf(os.Stderr, "[miss] %s: %v\n", r.Addr(), r.Err)
			}
			continue
		}
		if *verbose >= 1 {
			fmt.Fprintf(os.Stderr, "[hit ] %s host=%s services=%d\n", r.Addr(), r.Banner.Host, len(r.Banner.Services))
		}
		results = append(results, r)
	}

	w := os.Stdout
	if *outFile != "" {
		f, err := os.Create(*outFile)
		if err != nil {
			fmt.Fprintf(os.Stderr, "创建输出文件失败: %v\n", err)
			os.Exit(1)
		}
		defer f.Close()
		w = f
	}
	if err := output.Write(w, fmtFlag, results); err != nil {
		fmt.Fprintf(os.Stderr, "输出失败: %v\n", err)
		os.Exit(1)
	}

	if *verbose >= 1 {
		fmt.Fprintf(os.Stderr, "扫描完成: 任务 %d, 存活 %d, 未响应 %d\n", len(tasks), len(results), miss)
	}
}
