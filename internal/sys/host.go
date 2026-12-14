package sys

import (
	"bufio"
	"context"
	"io"
	"math"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"time"
)

// HostInfo describes runtime hardware, OS, kernel, and networking properties.
type HostInfo struct {
	Hostname      string  `json:"hostname"`
	OS            string  `json:"os"`
	Arch          string  `json:"arch"`
	KernelVersion string  `json:"kernel_version"`
	HasBTF        bool    `json:"has_btf"`
	IsContainer   bool    `json:"is_container"`
	CPUCores      int     `json:"cpu_cores"`
	CPUUsagePct   float64 `json:"cpu_usage_pct"`
	LoadAvg1      float64 `json:"load_avg_1"`
	TotalRAMMB    int64   `json:"total_ram_mb"`
	AvailRAMMB    int64   `json:"avail_ram_mb"`
	TotalSwapMB   int64   `json:"total_swap_mb"`
	DiskTotalMB   int64   `json:"disk_total_mb"`
	DiskUsedMB    int64   `json:"disk_used_mb"`
	UptimeSec     int64   `json:"uptime_sec"`
	PublicIPv4    string  `json:"public_ipv4"`
	PublicIPv6    string  `json:"public_ipv6"`
	DefaultIface  string  `json:"default_iface"`
	SSHPort       int     `json:"ssh_port"`
	BootID        string  `json:"boot_id"`
}

// CollectHostInfo probes host capabilities safely without failing on missing optional sysfs files.
func CollectHostInfo(ctx context.Context) HostInfo {
	hostname, _ := os.Hostname()
	totalRAM, availRAM, totalSwap := readMemInfoMB()
	diskTotal, diskUsed := readRootDiskMB()
	ipv4, ipv6 := DetectPublicIPs(ctx)

	return HostInfo{
		Hostname:      hostname,
		OS:            readOSPrettyName(),
		Arch:          runtime.GOARCH,
		KernelVersion: readKernelVersion(),
		HasBTF:        fileExists("/sys/kernel/btf/vmlinux"),
		IsContainer:   detectContainer(),
		CPUCores:      runtime.NumCPU(),
		CPUUsagePct:   readCPUUsagePct(ctx),
		LoadAvg1:      readLoadAvg1(),
		TotalRAMMB:    totalRAM,
		AvailRAMMB:    availRAM,
		TotalSwapMB:   totalSwap,
		DiskTotalMB:   diskTotal,
		DiskUsedMB:    diskUsed,
		UptimeSec:     readUptimeSec(),
		PublicIPv4:    ipv4,
		PublicIPv6:    ipv6,
		DefaultIface:  DetectDefaultInterface(),
		SSHPort:       DetectSSHPort(),
		BootID:        GetBootID(),
	}
}

func readLoadAvg1() float64 {
	data, err := os.ReadFile("/proc/loadavg")
	if err != nil {
		return 0
	}
	fields := strings.Fields(string(data))
	if len(fields) == 0 {
		return 0
	}
	v, err := strconv.ParseFloat(fields[0], 64)
	if err != nil {
		return 0
	}
	return v
}

func readUptimeSec() int64 {
	data, err := os.ReadFile("/proc/uptime")
	if err != nil {
		return 0
	}
	fields := strings.Fields(string(data))
	if len(fields) == 0 {
		return 0
	}
	v, err := strconv.ParseFloat(fields[0], 64)
	if err != nil || v < 0 {
		return 0
	}
	return int64(v)
}

func readCPUUsagePct(ctx context.Context) float64 {
	idle1, total1, ok1 := readProcStatCPU()
	if !ok1 {
		return 0
	}
	timer := time.NewTimer(100 * time.Millisecond)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return 0
	case <-timer.C:
	}
	idle2, total2, ok2 := readProcStatCPU()
	if !ok2 || total2 <= total1 {
		return 0
	}
	deltaTotal := total2 - total1
	var deltaIdle uint64
	if idle2 > idle1 {
		deltaIdle = idle2 - idle1
	}
	if deltaIdle > deltaTotal {
		deltaIdle = deltaTotal
	}
	pct := (float64(deltaTotal-deltaIdle) / float64(deltaTotal)) * 100
	return math.Round(pct*10) / 10
}

func readProcStatCPU() (idle, total uint64, ok bool) {
	f, err := os.Open("/proc/stat")
	if err != nil {
		return 0, 0, false
	}
	defer f.Close()
	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		line := scanner.Text()
		if !strings.HasPrefix(line, "cpu ") {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 5 {
			return 0, 0, false
		}
		var vals []uint64
		for _, fld := range fields[1:] {
			n, pErr := strconv.ParseUint(fld, 10, 64)
			if pErr != nil {
				return 0, 0, false
			}
			total += n
			vals = append(vals, n)
		}
		// idle + iowait (columns 4 and 5 after "cpu" if present)
		idle = vals[3]
		if len(vals) > 4 {
			idle += vals[4]
		}
		return idle, total, true
	}
	return 0, 0, false
}

func readOSPrettyName() string {
	data, err := os.ReadFile("/etc/os-release")
	if err != nil {
		return runtime.GOOS
	}
	for _, line := range strings.Split(string(data), "\n") {
		if strings.HasPrefix(line, "PRETTY_NAME=") {
			val := strings.TrimPrefix(line, "PRETTY_NAME=")
			return strings.Trim(val, `"'`)
		}
	}
	return runtime.GOOS
}

func readKernelVersion() string {
	data, err := os.ReadFile("/proc/sys/kernel/osrelease")
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(data))
}

func fileExists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}

func detectContainer() bool {
	if fileExists("/.dockerenv") || fileExists("/run/.containerenv") {
		return true
	}
	if data, err := os.ReadFile("/proc/1/environ"); err == nil {
		s := string(data)
		if strings.Contains(s, "container=lxc") || strings.Contains(s, "container=docker") {
			return true
		}
	}
	return false
}

func readMemInfoMB() (totalRAM, availRAM, totalSwap int64) {
	f, err := os.Open("/proc/meminfo")
	if err != nil {
		return 0, 0, 0
	}
	defer f.Close()

	scanner := bufio.NewScanner(f)
	for scanner.Scan() {
		fields := strings.Fields(scanner.Text())
		if len(fields) < 2 {
			continue
		}
		kb, pErr := strconv.ParseInt(fields[1], 10, 64)
		if pErr != nil {
			continue
		}
		switch fields[0] {
		case "MemTotal:":
			totalRAM = kb / 1024
		case "MemAvailable:":
			availRAM = kb / 1024
		case "SwapTotal:":
			totalSwap = kb / 1024
		}
	}
	return totalRAM, availRAM, totalSwap
}

// DetectDefaultInterface inspects /proc/net/route for the interface holding the default route.
func DetectDefaultInterface() string {
	f, err := os.Open("/proc/net/route")
	if err != nil {
		return ""
	}
	defer f.Close()

	scanner := bufio.NewScanner(f)
	first := true
	for scanner.Scan() {
		if first {
			first = false
			continue
		}
		fields := strings.Fields(scanner.Text())
		if len(fields) >= 2 && fields[1] == "00000000" {
			return fields[0]
		}
	}
	return ""
}

// NetworkInterface describes a host network interface for traffic monitoring and dae.
type NetworkInterface struct {
	Name      string `json:"name"`
	IPv4      string `json:"ipv4,omitempty"`
	IPv6      string `json:"ipv6,omitempty"`
	IsDefault bool   `json:"is_default"`
}

// ListNetworkInterfaces enumerates active non-loopback, non-virtual-bridge interfaces on the host.
func ListNetworkInterfaces() []NetworkInterface {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil
	}
	def := DetectDefaultInterface()
	return filterNetworkInterfaces(ifaces, def, func(ifi net.Interface) ([]net.Addr, error) {
		return ifi.Addrs()
	})
}

func filterNetworkInterfaces(ifaces []net.Interface, defaultIface string, addrsFn func(net.Interface) ([]net.Addr, error)) []NetworkInterface {
	var out []NetworkInterface
	for _, ifi := range ifaces {
		if ifi.Flags&net.FlagUp == 0 || ifi.Flags&net.FlagLoopback != 0 {
			continue
		}
		if isVirtualNoiseIface(ifi.Name) {
			continue
		}
		item := NetworkInterface{
			Name:      ifi.Name,
			IsDefault: defaultIface != "" && ifi.Name == defaultIface,
		}
		if addrsFn != nil {
			if addrs, err := addrsFn(ifi); err == nil {
				for _, addr := range addrs {
					ipNet, ok := addr.(*net.IPNet)
					if !ok || ipNet.IP == nil {
						continue
					}
					ip := ipNet.IP
					if ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() {
						continue
					}
					if v4 := ip.To4(); v4 != nil && item.IPv4 == "" {
						item.IPv4 = v4.String()
					} else if ip.To4() == nil && item.IPv6 == "" {
						item.IPv6 = ip.String()
					}
				}
			}
		}
		out = append(out, item)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].IsDefault != out[j].IsDefault {
			return out[i].IsDefault
		}
		return out[i].Name < out[j].Name
	})
	return out
}

func isVirtualNoiseIface(name string) bool {
	lower := strings.ToLower(strings.TrimSpace(name))
	if lower == "" || lower == "lo" {
		return true
	}
	for _, prefix := range []string{"docker", "veth", "br-", "virbr"} {
		if strings.HasPrefix(lower, prefix) {
			return true
		}
	}
	return false
}

// DetectSSHPort parses /etc/ssh/sshd_config and drop-ins for the configured SSH port (defaults to 22).
func DetectSSHPort() int {
	candidates := []string{"/etc/ssh/sshd_config"}
	if matches, err := filepath.Glob("/etc/ssh/sshd_config.d/*.conf"); err == nil {
		candidates = append(candidates, matches...)
	}
	port := 22
	for _, path := range candidates {
		data, err := os.ReadFile(path)
		if err != nil {
			continue
		}
		for _, line := range strings.Split(string(data), "\n") {
			trimmed := strings.TrimSpace(line)
			if trimmed == "" || strings.HasPrefix(trimmed, "#") {
				continue
			}
			fields := strings.Fields(trimmed)
			if len(fields) >= 2 && strings.EqualFold(fields[0], "Port") {
				if p, pErr := strconv.Atoi(fields[1]); pErr == nil && p > 0 && p <= 65535 {
					port = p
				}
			}
		}
	}
	return port
}

// GetBootID reads the current kernel boot UUID used to detect reboots for traffic counters.
func GetBootID() string {
	data, err := os.ReadFile("/proc/sys/kernel/random/boot_id")
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(data))
}

// GetIfaceTxBytes reads cumulative transmitted bytes for iface from sysfs.
func GetIfaceTxBytes(iface string) (int64, error) {
	path := filepath.Join("/sys/class/net", filepath.Clean(iface), "statistics", "tx_bytes")
	data, err := os.ReadFile(path)
	if err != nil {
		return 0, err
	}
	return strconv.ParseInt(strings.TrimSpace(string(data)), 10, 64)
}

// DetectPublicIPs resolves public IPv4 and IPv6 addresses via local interfaces and quick HTTP lookup.
func DetectPublicIPs(ctx context.Context) (ipv4, ipv6 string) {
	ifaces, _ := net.Interfaces()
	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, addr := range addrs {
			ipNet, ok := addr.(*net.IPNet)
			if !ok || ipNet.IP == nil {
				continue
			}
			ip := ipNet.IP
			if ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() {
				continue
			}
			if v4 := ip.To4(); v4 != nil && ipv4 == "" {
				ipv4 = v4.String()
			} else if ip.To4() == nil && ipv6 == "" {
				ipv6 = ip.String()
			}
		}
	}

	if ipv4 == "" {
		ipv4 = fetchExternalIP(ctx, "https://api4.ipify.org")
	}
	if ipv6 == "" {
		ipv6 = fetchExternalIP(ctx, "https://api6.ipify.org")
	}
	return ipv4, ipv6
}

func fetchExternalIP(ctx context.Context, url string) string {
	cctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(cctx, http.MethodGet, url, nil)
	if err != nil {
		return ""
	}
	client := &http.Client{Timeout: 2 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return ""
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return ""
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 128))
	if err != nil {
		return ""
	}
	ipStr := strings.TrimSpace(string(body))
	if net.ParseIP(ipStr) == nil {
		return ""
	}
	return ipStr
}
