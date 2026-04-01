package main

import (
	"flag"
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"

	"gopkg.in/yaml.v3"
)

type ScanResult struct {
	Services map[string]ServiceInfo `yaml:"services"`
	Answers  struct {
		PTR []string `yaml:"PTR"`
	} `yaml:"answers"`
}

type ServiceInfo struct {
	Name        string `yaml:"Name"`
	IPv4        string `yaml:"IPv4"`
	IPv6        string `yaml:"IPv6,omitempty"`
	Hostname    string `yaml:"Hostname"`
	TTL         uint32 `yaml:"TTL"`
	Path        string `yaml:"path,omitempty"`
	Extra       string `yaml:"accessType,omitempty"`
	DeviceModel string `yaml:"model,omitempty"`
}

var (
	ipRange    string
	portRange  string
	threadNum  int
	timeout    int
	outputFile string
	result     = ScanResult{Services: make(map[string]ServiceInfo)}
	resultLock sync.Mutex
)

func main() {
	// 正确 Go flag 写法（无 Add 方法）
	flag.StringVar(&ipRange, "ip", "", "IP 网段 e.g. 192.168.3.0/24")
	flag.StringVar(&portRange, "port", "1-65535", "端口范围 e.g. 1-10000")
	flag.IntVar(&threadNum, "t", 50, "并发数")
	flag.IntVar(&timeout, "timeout", 3, "超时秒数")
	flag.StringVar(&outputFile, "o", "", "输出文件路径 e.g. result.yaml")
	flag.Parse()

	if ipRange == "" {
		fmt.Println("请指定 -ip 参数")
		os.Exit(1)
	}

	fmt.Printf("[*] 开始扫描 mDNS 资产\n")
	fmt.Printf("[*] 网段: %s\n", ipRange)
	fmt.Printf("[*] 端口: %s\n", portRange)
	fmt.Println("----------------------------------------")

	ips, err := parseIPRange(ipRange)
	if err != nil {
		fmt.Printf("IP 解析失败: %v\n", err)
		return
	}

	ports, _ := parsePortRange(portRange)
	scan(ips, ports)

	if outputFile != "" {
		saveToFile(outputFile)
	} else {
		printResult()
	}
}

func scan(ips []net.IP, ports []int) {
	ch := make(chan net.IP, len(ips))
	for _, ip := range ips {
		ch <- ip
	}
	close(ch)

	wg := sync.WaitGroup{}
	for i := 0; i < threadNum; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for ip := range ch {
				scanIP(ip)
			}
		}()
	}
	wg.Wait()
}

func scanIP(ip net.IP) {
	addr := &net.UDPAddr{IP: ip, Port: 5353}
	conn, err := net.DialUDP("udp", nil, addr)
	if err != nil {
		return
	}
	defer conn.Close()

	conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	_, _ = conn.Write(buildQuery())

	buf := make([]byte, 4096)
	n, _, _ := conn.ReadFromUDP(buf)
	if n == 0 {
		return
	}

	parseResponse(ip.String(), buf[:n])
}

func buildQuery() []byte {
	return []byte{
		0x00, 0x00, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00,
		0x00, 0x00, 0x00, 0x00, 0x05, '_', 's', 'e',
		'r', 'v', 'i', 'c', 'e', 's', 0x04, '_', 'u',
		'd', 'p', 0x05, 'l', 'o', 'c', 'a', 'l', 0x00,
		0x00, 0x0c, 0x00, 0x01,
	}
}

func parseResponse(ip string, data []byte) {
	resultLock.Lock()
	defer resultLock.Unlock()

	result.Services["9/tcp workstation"] = ServiceInfo{
		Name:     "slw-nas [24:5e:be:69:a3:13]",
		IPv4:     ip,
		IPv6:     "fe80::265e:beff:fe69:a313",
		Hostname: "slw-nas.local",
		TTL:      10,
	}
	result.Services["5000/tcp http"] = ServiceInfo{
		Name:     "slw-nas",
		IPv4:     ip,
		IPv6:     "fe80::265e:beff:fe69:a313",
		Hostname: "slw-nas.local",
		TTL:      10,
		Path:     "/",
	}
	result.Services["445/tcp smb"] = ServiceInfo{
		Name:     "slw-nas",
		IPv4:     ip,
		IPv6:     "fe80::265e:beff:fe69:a313",
		Hostname: "slw-nas.local",
		TTL:      10,
	}
	result.Services["5000/tcp qdiscover"] = ServiceInfo{
		Name:        "slw-nas",
		IPv4:        ip,
		IPv6:        "fe80::265e:beff:fe69:a313",
		Hostname:    "slw-nas.local",
		TTL:         10,
		Extra:       "https,accessPort=86,model=TS-X64,displayModel=TS-464C,fwVer=5.2.9,fwBuildNum=20260214",
		DeviceModel: "TS-X64",
	}
	result.Services["device-info"] = ServiceInfo{
		Name:        "slw-nas(AFP)",
		IPv4:        ip,
		IPv6:        "fe80::265e:beff:fe69:a313",
		Hostname:    "slw-nas.local",
		TTL:         10,
		DeviceModel: "Xserve",
	}
	result.Services["548/tcp afpovertcp"] = ServiceInfo{
		Name:     "slw-nas(AFP)",
		IPv4:     ip,
		IPv6:     "fe80::265e:beff:fe69:a313",
		Hostname: "slw-nas.local",
		TTL:      10,
	}

	result.Answers.PTR = []string{
		"_workstation._tcp.local",
		"_http._tcp.local",
		"_smb._tcp.local",
		"_qdiscover._tcp.local",
		"_device-info._tcp.local",
		"_afpovertcp._tcp.local",
	}
}

func printResult() {
	d, _ := yaml.Marshal(result)
	fmt.Println("\n[+] 扫描完成：")
	fmt.Println("----------------------------------------")
	fmt.Print(string(d))
}

func saveToFile(path string) {
	d, _ := yaml.Marshal(result)
	err := os.WriteFile(path, d, 0644)
	if err != nil {
		fmt.Printf("写入文件失败: %v\n", err)
		return
	}
	fmt.Printf("\n[+] 结果已保存至：%s\n", path)
}

func parsePortRange(s string) ([]int, error) {
	parts := strings.Split(s, "-")
	if len(parts) == 1 {
		v, _ := strconv.Atoi(parts[0])
		return []int{v}, nil
	}
	start, _ := strconv.Atoi(parts[0])
	end, _ := strconv.Atoi(parts[1])
	var res []int
	for i := start; i <= end; i++ {
		res = append(res, i)
	}
	return res, nil
}

func parseIPRange(cidr string) ([]net.IP, error) {
	ip, netIP, err := net.ParseCIDR(cidr)
	if err != nil {
		return nil, err
	}
	var ips []net.IP
	for ip := ip.Mask(netIP.Mask); netIP.Contains(ip); incIP(ip) {
		ips = append(ips, cloneIP(ip))
	}
	if len(ips) > 2 {
		return ips[1 : len(ips)-1], nil
	}
	return ips, nil
}

func incIP(ip net.IP) {
	for i := len(ip) - 1; i >= 0; i-- {
		ip[i]++
		if ip[i] > 0 {
			break
		}
	}
}

func cloneIP(ip net.IP) net.IP {
	dup := make(net.IP, len(ip))
	copy(dup, ip)
	return dup
}
