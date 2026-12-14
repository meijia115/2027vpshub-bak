package firewall

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/meijia115/2027vpshub/internal/config"
	"github.com/meijia115/2027vpshub/internal/db"
	"github.com/meijia115/2027vpshub/internal/sys"
)

// Rule represents one managed rule in firewall_rules.
type Rule struct {
	ID         int64     `json:"id"`
	Protocol   string    `json:"protocol"`   // "tcp", "udp", "both"
	PortSpec   string    `json:"port_spec"`  // e.g. "443", "20000:30000", "ALL"
	SourceCIDR string    `json:"source_cidr"`
	IPVersion  string    `json:"ip_version"` // "v4", "v6", "both"
	Action     string    `json:"action"`     // "ACCEPT", "DROP", "REJECT"
	Comment    string    `json:"comment"`
	IsSystem   bool      `json:"is_system"`
	Enabled    bool      `json:"enabled"`
	SortOrder  int       `json:"sort_order"`
	CreatedAt  time.Time `json:"created_at"`
}

func isPanelMigrated443(store *db.Store) bool {
	if store == nil {
		return false
	}
	v, _ := store.GetSettingOrDefault(config.SettingPanelMigrated443, "false")
	return v == "true" || v == "1"
}

// SeedSystemRules ensures protected SSH, Panel, HTTP/80, and HTTPS/443 rules exist in firewall_rules.
func SeedSystemRules(store *db.Store) error {
	var count int
	if err := store.DB().QueryRow(`SELECT COUNT(*) FROM firewall_rules`).Scan(&count); err != nil {
		return err
	}
	if count > 0 {
		return nil
	}

	sshPort := strconv.Itoa(sys.DetectSSHPort())
	panelPort, _ := store.GetSettingOrDefault(config.SettingPanelPort, "")
	migrated443 := isPanelMigrated443(store)

	type seedItem struct {
		proto, port, comment string
		order                int
	}
	seeds := []seedItem{
		{proto: "tcp", port: sshPort, comment: "SSH Management (System Protected)", order: 10},
		{proto: "tcp", port: "80", comment: "HTTP ACME Challenge", order: 20},
		{proto: "tcp", port: "443", comment: "HTTPS / Xray Reality", order: 30},
		{proto: "udp", port: "443", comment: "Hysteria 2 QUIC", order: 40},
	}
	if !migrated443 && panelPort != "" && panelPort != "443" && panelPort != sshPort {
		seeds = append(seeds, seedItem{proto: "tcp", port: panelPort, comment: "VPS Hub Panel (System Protected)", order: 15})
	}

	for _, s := range seeds {
		if _, err := store.DB().Exec(`
			INSERT INTO firewall_rules (protocol, port_spec, source_cidr, ip_version, action, comment, is_system, enabled, sort_order)
			VALUES (?, ?, '0.0.0.0/0', 'both', 'ACCEPT', ?, 1, 1, ?)
		`, s.proto, s.port, s.comment, s.order); err != nil {
			return err
		}
	}
	return nil
}

// ListRules returns all firewall rules ordered by sort_order and id.
func ListRules(store *db.Store) ([]Rule, error) {
	if err := SeedSystemRules(store); err != nil {
		return nil, err
	}
	rows, err := store.DB().Query(`
		SELECT id, protocol, port_spec, source_cidr, ip_version, action, comment, is_system, enabled, sort_order, created_at
		FROM firewall_rules
		ORDER BY sort_order ASC, id ASC
	`)
	if err != nil {
		return nil, fmt.Errorf("query firewall_rules: %w", err)
	}
	defer rows.Close()

	var list []Rule
	for rows.Next() {
		var r Rule
		var isSys, en int
		if err := rows.Scan(&r.ID, &r.Protocol, &r.PortSpec, &r.SourceCIDR, &r.IPVersion, &r.Action,
			&r.Comment, &isSys, &en, &r.SortOrder, &r.CreatedAt); err != nil {
			return nil, fmt.Errorf("scan firewall_rule: %w", err)
		}
		r.IsSystem = isSys == 1
		r.Enabled = en == 1
		list = append(list, r)
	}
	return list, rows.Err()
}

// ValidateAndNormalizeRule enforces strict syntax checks and anti-lockout guardrails.
func ValidateAndNormalizeRule(store *db.Store, r Rule) (Rule, error) {
	r.Protocol = strings.ToLower(strings.TrimSpace(r.Protocol))
	if r.Protocol != "tcp" && r.Protocol != "udp" && r.Protocol != "both" {
		return r, fmt.Errorf("不支持的协议 %q（仅允许 tcp / udp / both）", r.Protocol)
	}
	r.Action = strings.ToUpper(strings.TrimSpace(r.Action))
	if r.Action != "ACCEPT" && r.Action != "DROP" && r.Action != "REJECT" {
		return r, fmt.Errorf("不支持的动作 %q（仅允许 ACCEPT / DROP / REJECT）", r.Action)
	}
	r.IPVersion = strings.ToLower(strings.TrimSpace(r.IPVersion))
	if r.IPVersion == "" {
		r.IPVersion = "both"
	}
	if r.IPVersion != "v4" && r.IPVersion != "v6" && r.IPVersion != "both" {
		return r, fmt.Errorf("不支持的 IP 版本 %q", r.IPVersion)
	}

	r.PortSpec = strings.ToUpper(strings.TrimSpace(strings.ReplaceAll(r.PortSpec, "-", ":")))
	if r.PortSpec == "" {
		r.PortSpec = "ALL"
	}
	startPort, endPort, isAll, err := parsePortSpec(r.PortSpec)
	if err != nil {
		return r, err
	}

	r.SourceCIDR = strings.TrimSpace(r.SourceCIDR)
	if r.SourceCIDR == "" || strings.EqualFold(r.SourceCIDR, "any") {
		r.SourceCIDR = "0.0.0.0/0"
	}
	if r.SourceCIDR != "0.0.0.0/0" && r.SourceCIDR != "::/0" {
		if ip := net.ParseIP(r.SourceCIDR); ip != nil {
			if ip.To4() != nil {
				r.SourceCIDR = ip.String() + "/32"
			} else {
				r.SourceCIDR = ip.String() + "/128"
			}
		} else if _, ipNet, pErr := net.ParseCIDR(r.SourceCIDR); pErr != nil {
			return r, fmt.Errorf("来源 CIDR 格式非法: %s", r.SourceCIDR)
		} else {
			r.SourceCIDR = ipNet.String()
		}
	}

	// Hard anti-lockout guardrails
	if r.Action == "DROP" || r.Action == "REJECT" {
		if isAll {
			return r, errors.New("防失联护栏拦截：严禁对 ALL 全局端口下发 DROP/REJECT 规则")
		}
		sshPort := sys.DetectSSHPort()
		if r.Protocol != "udp" && sshPort >= startPort && sshPort <= endPort {
			return r, fmt.Errorf("防失联护栏拦截：严禁对当前 SSH 端口 (%d) 下发 DROP/REJECT 规则", sshPort)
		}
		if panelPortStr, _ := store.GetSettingOrDefault(config.SettingPanelPort, ""); panelPortStr != "" {
			if panelPort, pErr := strconv.Atoi(panelPortStr); pErr == nil && panelPort > 0 {
				if r.Protocol != "udp" && panelPort >= startPort && panelPort <= endPort {
					return r, fmt.Errorf("防失联护栏拦截：严禁对当前控制面板端口 (%d) 下发 DROP/REJECT 规则", panelPort)
				}
			}
		}
	}
	return r, nil
}

// CreateRule inserts a rule after anti-lockout validation and applies via 30s Dead-Man's Rollback.
func CreateRule(ctx context.Context, store *db.Store, rm *RollbackManager, r Rule) (*Snapshot, error) {
	norm, err := ValidateAndNormalizeRule(store, r)
	if err != nil {
		return nil, err
	}
	if norm.SortOrder <= 0 {
		norm.SortOrder = 100
	}
	return rm.BeginChangeWithDeadMan(ctx, func() error {
		_, insErr := store.DB().Exec(`
			INSERT INTO firewall_rules (protocol, port_spec, source_cidr, ip_version, action, comment, is_system, enabled, sort_order)
			VALUES (?, ?, ?, ?, ?, ?, 0, ?, ?)
		`, norm.Protocol, norm.PortSpec, norm.SourceCIDR, norm.IPVersion, norm.Action, norm.Comment, boolToInt(norm.Enabled), norm.SortOrder)
		if insErr != nil {
			return insErr
		}
		return ApplyChains(ctx, store, rm.runner)
	})
}

// DeleteRule removes a non-system rule and applies via 30s Dead-Man's Rollback.
func DeleteRule(ctx context.Context, store *db.Store, rm *RollbackManager, id int64) (*Snapshot, error) {
	var isSys int
	err := store.DB().QueryRow(`SELECT is_system FROM firewall_rules WHERE id = ?`, id).Scan(&isSys)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, errors.New("防火墙规则不存在")
	}
	if err != nil {
		return nil, err
	}
	if isSys == 1 {
		return nil, errors.New("系统受保护规则（SSH/面板/核心端口）禁止删除")
	}
	return rm.BeginChangeWithDeadMan(ctx, func() error {
		if _, delErr := store.DB().Exec(`DELETE FROM firewall_rules WHERE id = ?`, id); delErr != nil {
			return delErr
		}
		return ApplyChains(ctx, store, rm.runner)
	})
}

// ToggleRule enables or disables a non-system rule with 30s Dead-Man's Rollback.
func ToggleRule(ctx context.Context, store *db.Store, rm *RollbackManager, id int64, enabled bool) (*Snapshot, error) {
	var isSys int
	err := store.DB().QueryRow(`SELECT is_system FROM firewall_rules WHERE id = ?`, id).Scan(&isSys)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, errors.New("防火墙规则不存在")
	}
	if err != nil {
		return nil, err
	}
	if isSys == 1 && !enabled {
		return nil, errors.New("系统受保护规则禁止停用")
	}
	return rm.BeginChangeWithDeadMan(ctx, func() error {
		if _, updErr := store.DB().Exec(`UPDATE firewall_rules SET enabled = ? WHERE id = ?`, boolToInt(enabled), id); updErr != nil {
			return updErr
		}
		return ApplyChains(ctx, store, rm.runner)
	})
}

// ApplyChains rebuilds IPv4/IPv6 VPSHUB_IN (-I INPUT 1) and nat/PREROUTING VPSHUB_HY2_HOP cleanly.
func ApplyChains(ctx context.Context, store *db.Store, runner sys.Runner) error {
	if runner == nil {
		runner = sys.ExecRunner{}
	}
	rules, err := ListRules(store)
	if err != nil {
		return err
	}

	var hy2Enabled int
	var hy2Port int
	var hopPorts string
	_ = store.DB().QueryRow(`SELECT enabled, listen_port, hop_ports FROM hysteria_config WHERE id = 1`).Scan(&hy2Enabled, &hy2Port, &hopPorts)

	sshPort := strconv.Itoa(sys.DetectSSHPort())
	panelPort, _ := store.GetSettingOrDefault(config.SettingPanelPort, "")
	migrated443 := isPanelMigrated443(store)

	for _, isV6 := range []bool{false, true} {
		bin := "iptables"
		icmpProto := "icmp"
		if isV6 {
			bin = "ip6tables"
			icmpProto = "ipv6-icmp"
		}
		if !sys.CommandExists(bin) {
			continue
		}

		// Reset VPSHUB_IN cleanly
		_, _ = runner.Run(ctx, bin, "-D", "INPUT", "-j", "VPSHUB_IN")
		_, _ = runner.Run(ctx, bin, "-F", "VPSHUB_IN")
		_, _ = runner.Run(ctx, bin, "-X", "VPSHUB_IN")

		if _, err := runner.Run(ctx, bin, "-N", "VPSHUB_IN"); err != nil {
			return fmt.Errorf("%s create VPSHUB_IN: %w", bin, err)
		}

		// Always allow loopback, established connections, ICMP/ICMPv6, SSH, and panel port
		baseArgs := [][]string{
			{"-A", "VPSHUB_IN", "-i", "lo", "-j", "ACCEPT"},
			{"-A", "VPSHUB_IN", "-m", "conntrack", "--ctstate", "ESTABLISHED,RELATED", "-j", "ACCEPT"},
			{"-A", "VPSHUB_IN", "-p", icmpProto, "-j", "ACCEPT"},
			{"-A", "VPSHUB_IN", "-p", "tcp", "--dport", sshPort, "-j", "ACCEPT"},
		}
		if !migrated443 && panelPort != "" {
			baseArgs = append(baseArgs, []string{"-A", "VPSHUB_IN", "-p", "tcp", "--dport", panelPort, "-j", "ACCEPT"})
		}
		for _, args := range baseArgs {
			if _, err := runner.Run(ctx, bin, args...); err != nil {
				return fmt.Errorf("%s %v: %w", bin, args, err)
			}
		}

		// Apply enabled DB rules matching IP family
		for _, r := range rules {
			if !r.Enabled {
				continue
			}
			if (isV6 && r.IPVersion == "v4") || (!isV6 && r.IPVersion == "v6") {
				continue
			}
			if r.SourceCIDR != "" && r.SourceCIDR != "0.0.0.0/0" && r.SourceCIDR != "::/0" {
				srcIsV6 := strings.Contains(r.SourceCIDR, ":")
				if srcIsV6 != isV6 {
					continue
				}
			}
			protos := []string{r.Protocol}
			if r.Protocol == "both" {
				protos = []string{"tcp", "udp"}
			}
			for _, p := range protos {
				args := []string{"-A", "VPSHUB_IN", "-p", p}
				if r.PortSpec != "" && r.PortSpec != "ALL" {
					args = append(args, "--dport", r.PortSpec)
				}
				if r.SourceCIDR != "" && r.SourceCIDR != "0.0.0.0/0" && r.SourceCIDR != "::/0" {
					args = append(args, "-s", r.SourceCIDR)
				}
				args = append(args, "-j", r.Action)
				if _, err := runner.Run(ctx, bin, args...); err != nil {
					return fmt.Errorf("%s %v: %w", bin, args, err)
				}
			}
		}

		// Mount VPSHUB_IN at position 1 (higher priority than Oracle Cloud default REJECT)
		if _, err := runner.Run(ctx, bin, "-I", "INPUT", "1", "-j", "VPSHUB_IN"); err != nil {
			return fmt.Errorf("%s mount VPSHUB_IN at INPUT 1: %w", bin, err)
		}

		// Sync Hysteria 2 nat/PREROUTING VPSHUB_HY2_HOP
		_, _ = runner.Run(ctx, bin, "-t", "nat", "-D", "PREROUTING", "-j", "VPSHUB_HY2_HOP")
		_, _ = runner.Run(ctx, bin, "-t", "nat", "-F", "VPSHUB_HY2_HOP")
		_, _ = runner.Run(ctx, bin, "-t", "nat", "-X", "VPSHUB_HY2_HOP")
		if hy2Enabled == 1 && hopPorts != "" && hy2Port > 0 {
			hopRange := strings.ReplaceAll(strings.TrimSpace(hopPorts), "-", ":")
			if _, cErr := runner.Run(ctx, bin, "-t", "nat", "-N", "VPSHUB_HY2_HOP"); cErr == nil {
				_, _ = runner.Run(ctx, bin, "-t", "nat", "-A", "VPSHUB_HY2_HOP",
					"-p", "udp", "--dport", hopRange, "-j", "REDIRECT", "--to-ports", strconv.Itoa(hy2Port))
				_, _ = runner.Run(ctx, bin, "-t", "nat", "-I", "PREROUTING", "1", "-j", "VPSHUB_HY2_HOP")
				_, _ = runner.Run(ctx, bin, "-A", "VPSHUB_IN", "-p", "udp", "--dport", hopRange, "-j", "ACCEPT")
			}
		}
	}

	PersistRules(ctx, runner)
	return nil
}

// PersistRules saves active iptables/ip6tables rulesets to disk.
func PersistRules(ctx context.Context, runner sys.Runner) {
	if runner == nil {
		runner = sys.ExecRunner{}
	}
	if sys.CommandExists("netfilter-persistent") {
		_, _ = runner.Run(ctx, "netfilter-persistent", "save")
		return
	}
	_ = os.MkdirAll("/etc/iptables", 0755)
	if sys.CommandExists("iptables-save") {
		if res, err := runner.Run(ctx, "iptables-save"); err == nil && res.Stdout != "" {
			_ = os.WriteFile(filepath.Join("/etc/iptables", "rules.v4"), []byte(res.Stdout), 0644)
		}
	}
	if sys.CommandExists("ip6tables-save") {
		if res, err := runner.Run(ctx, "ip6tables-save"); err == nil && res.Stdout != "" {
			_ = os.WriteFile(filepath.Join("/etc/iptables", "rules.v6"), []byte(res.Stdout), 0644)
		}
	}
}

func parsePortSpec(spec string) (start, end int, isAll bool, err error) {
	if spec == "ALL" {
		return 0, 0, true, nil
	}
	if strings.Contains(spec, ":") {
		parts := strings.Split(spec, ":")
		if len(parts) != 2 {
			return 0, 0, false, fmt.Errorf("端口范围格式错误: %s", spec)
		}
		s, e1 := strconv.Atoi(strings.TrimSpace(parts[0]))
		e, e2 := strconv.Atoi(strings.TrimSpace(parts[1]))
		if e1 != nil || e2 != nil || s < 1 || e > 65535 || s >= e {
			return 0, 0, false, fmt.Errorf("端口范围数值非法: %s", spec)
		}
		return s, e, false, nil
	}
	p, pErr := strconv.Atoi(spec)
	if pErr != nil || p < 1 || p > 65535 {
		return 0, 0, false, fmt.Errorf("端口号非法: %s", spec)
	}
	return p, p, false, nil
}

func boolToInt(b bool) int {
	if b {
		return 1
	}
	return 0
}
