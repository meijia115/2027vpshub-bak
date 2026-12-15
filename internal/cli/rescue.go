package cli

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"

	"github.com/meijia115/2027vpshub/internal/backup"
	"github.com/meijia115/2027vpshub/internal/config"
	"github.com/meijia115/2027vpshub/internal/crypto"
	"github.com/meijia115/2027vpshub/internal/db"
	"github.com/meijia115/2027vpshub/internal/firewall"
	"github.com/meijia115/2027vpshub/internal/sys"
	"golang.org/x/term"
)

// InfoPayload is printed in text or JSON by `vps-hub info`.
type InfoPayload struct {
	PanelPort   string              `json:"panel_port"`
	EntryPath   string              `json:"entry_path"`
	PanelDomain string              `json:"panel_domain"`
	Migrated443 bool                `json:"migrated_443"`
	PublicIPv4  string              `json:"public_ipv4"`
	PublicIPv6  string              `json:"public_ipv6"`
	SSHPort     int                 `json:"ssh_port"`
	EntryURL    string              `json:"entry_url"`
	Username    string              `json:"username"`
	TOTPEnabled bool                `json:"totp_enabled"`
	Services    []sys.ServiceStatus `json:"services"`
}

func openExistingStore(paths config.Paths) (*db.Store, error) {
	if !fileExists(paths.MasterKeyPath) {
		return nil, fmt.Errorf("master key not found at %s (run `vps-hub init` first)", paths.MasterKeyPath)
	}
	key, err := crypto.LoadOrCreateMasterKey(paths.MasterKeyPath)
	if err != nil {
		return nil, err
	}
	return db.Open(paths.DBPath, key)
}

// RunInfo displays panel access information and service statuses.
func RunInfo(ctx context.Context, paths config.Paths, jsonOut bool) error {
	store, err := openExistingStore(paths)
	if err != nil {
		return err
	}
	defer store.Close()

	port, _ := store.GetSettingOrDefault(config.SettingPanelPort, "")
	entryPath, _ := store.GetSettingOrDefault(config.SettingPanelEntryPath, "")
	domain, _ := store.GetSettingOrDefault(config.SettingPanelDomain, "")
	migratedStr, _ := store.GetSettingOrDefault(config.SettingPanelMigrated443, "false")
	migrated := migratedStr == "true" || migratedStr == "1"

	ipv4, ipv6 := sys.DetectPublicIPs(ctx)
	if overrideRaw, _ := store.GetSettingOrDefault(config.SettingHostPublicIPv4Override, ""); strings.TrimSpace(overrideRaw) != "" {
		if ip := net.ParseIP(strings.TrimSpace(overrideRaw)); ip != nil && ip.To4() != nil {
			ipv4 = ip.To4().String()
		}
	}
	sshPort := sys.DetectSSHPort()

	host := ipv4
	if host == "" {
		if ipv6 != "" {
			host = "[" + ipv6 + "]"
		} else {
			host = "127.0.0.1"
		}
	}
	entryURL := ""
	if migrated && domain != "" {
		entryURL = fmt.Sprintf("https://%s/%s/", domain, entryPath)
	} else if port != "" && entryPath != "" {
		entryURL = fmt.Sprintf("https://%s:%s/%s/", host, port, entryPath)
	}

	admin, err := store.GetPrimaryAdmin()
	if err != nil {
		return err
	}
	username := ""
	totpEnabled := false
	if admin != nil {
		username = admin.Username
		totpEnabled = admin.TOTPEnabled
	}

	sd := sys.NewSystemdManager(nil)
	units := []string{"vps-hub", "xray", "caddy", "hysteria-server", "dae"}
	statuses := make([]sys.ServiceStatus, 0, len(units))
	for _, u := range units {
		statuses = append(statuses, sd.Status(ctx, u))
	}

	payload := InfoPayload{
		PanelPort:   port,
		EntryPath:   entryPath,
		PanelDomain: domain,
		Migrated443: migrated,
		PublicIPv4:  ipv4,
		PublicIPv6:  ipv6,
		SSHPort:     sshPort,
		EntryURL:    entryURL,
		Username:    username,
		TOTPEnabled: totpEnabled,
		Services:    statuses,
	}

	if jsonOut {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		return enc.Encode(payload)
	}

	fmt.Println("VPS Hub 状态信息")
	fmt.Printf("  入口地址: %s\n", payload.EntryURL)
	fmt.Printf("  面板端口: %s (迁移443: %v)\n", payload.PanelPort, payload.Migrated443)
	fmt.Printf("  管理员:   %s (2FA: %v)\n", payload.Username, payload.TOTPEnabled)
	fmt.Printf("  SSH 端口: %d\n", payload.SSHPort)
	fmt.Println("  服务状态:")
	for _, st := range payload.Services {
		fmt.Printf("    - %-16s active=%s (%s) enabled=%s\n", st.Name, st.ActiveState, st.SubState, st.Enabled)
	}
	return nil
}

// RunResetPassword resets the primary administrator password and clears sessions/lockouts.
func RunResetPassword(paths config.Paths, newPwd string) error {
	store, err := openExistingStore(paths)
	if err != nil {
		return err
	}
	defer store.Close()

	admin, err := store.GetPrimaryAdmin()
	if err != nil {
		return err
	}
	if admin == nil {
		return errors.New("no administrator user found in database")
	}

	if newPwd == "" {
		newPwd, err = crypto.RandomPassword(16)
		if err != nil {
			return err
		}
	}
	hash, err := crypto.HashPassword(newPwd)
	if err != nil {
		return err
	}
	if err := store.UpdateAdminPassword(admin.ID, hash); err != nil {
		return err
	}
	if err := store.DeleteAllUserSessions(admin.ID); err != nil {
		return err
	}
	if err := store.ClearAllLoginAttempts(); err != nil {
		return err
	}
	_ = store.AddAuditLog("cli", "reset_pwd", admin.Username, "password reset via CLI", "127.0.0.1", "ok")

	fmt.Printf("管理员 %s 密码已重置:\n  新密码: %s\n所有历史会话与 IP 锁定已清理。\n", admin.Username, newPwd)
	return nil
}

// RunReset2FA disables TOTP two-factor authentication for the primary administrator.
func RunReset2FA(paths config.Paths) error {
	store, err := openExistingStore(paths)
	if err != nil {
		return err
	}
	defer store.Close()

	admin, err := store.GetPrimaryAdmin()
	if err != nil {
		return err
	}
	if admin == nil {
		return errors.New("no administrator user found in database")
	}
	if err := store.DisableAdminTOTP(admin.ID); err != nil {
		return err
	}
	_ = store.AddAuditLog("cli", "reset_2fa", admin.Username, "2FA disabled via CLI", "127.0.0.1", "ok")

	fmt.Printf("管理员 %s 的 TOTP 2FA 已关闭。\n", admin.Username)
	return nil
}

// RunFirewallReset executes an emergency firewall reset keeping only loopback, established, SSH, and panel port.
func RunFirewallReset(ctx context.Context, paths config.Paths) error {
	sshPort := sys.DetectSSHPort()
	panelPort := ""
	runner := sys.ExecRunner{}
	if store, err := openExistingStore(paths); err == nil {
		panelPort, _ = store.GetSettingOrDefault(config.SettingPanelPort, "")
		_, _ = store.DB().Exec(`DELETE FROM firewall_rules WHERE is_system = 0`)
		_ = firewall.SeedSystemRules(store)
		if applyErr := firewall.ApplyChains(ctx, store, runner); applyErr == nil {
			_ = store.AddAuditLog("cli", "firewall_reset", "iptables", "emergency firewall reset", "127.0.0.1", "ok")
			_ = store.Close()
			fmt.Printf("防火墙紧急重置完成：已清空自定义阻塞规则并放行 SSH(%d)", sshPort)
			if panelPort != "" {
				fmt.Printf(" 与面板端口(%s)", panelPort)
			}
			fmt.Println("。")
			return nil
		}
		_ = store.Close()
	}

	bins := []string{"iptables"}
	if sys.CommandExists("ip6tables") {
		bins = append(bins, "ip6tables")
	}

	sshPortStr := strconv.Itoa(sshPort)
	for _, bin := range bins {
		if !sys.CommandExists(bin) {
			continue
		}
		// Detach/flush custom chains if present (ignore errors if chains do not exist yet)
		_, _ = runner.Run(ctx, bin, "-D", "INPUT", "-j", "VPSHUB_IN")
		_, _ = runner.Run(ctx, bin, "-F", "VPSHUB_IN")
		_, _ = runner.Run(ctx, bin, "-X", "VPSHUB_IN")
		_, _ = runner.Run(ctx, bin, "-t", "nat", "-D", "PREROUTING", "-j", "VPSHUB_HY2_HOP")
		_, _ = runner.Run(ctx, bin, "-t", "nat", "-F", "VPSHUB_HY2_HOP")
		_, _ = runner.Run(ctx, bin, "-t", "nat", "-X", "VPSHUB_HY2_HOP")

		if _, err := runner.Run(ctx, bin, "-N", "VPSHUB_IN"); err != nil {
			return fmt.Errorf("%s create VPSHUB_IN: %w", bin, err)
		}
		rules := [][]string{
			{"-A", "VPSHUB_IN", "-i", "lo", "-j", "ACCEPT"},
			{"-A", "VPSHUB_IN", "-m", "conntrack", "--ctstate", "ESTABLISHED,RELATED", "-j", "ACCEPT"},
			{"-A", "VPSHUB_IN", "-p", "tcp", "--dport", sshPortStr, "-j", "ACCEPT"},
		}
		if panelPort != "" {
			rules = append(rules, []string{"-A", "VPSHUB_IN", "-p", "tcp", "--dport", panelPort, "-j", "ACCEPT"})
		}
		for _, args := range rules {
			if _, err := runner.Run(ctx, bin, args...); err != nil {
				return fmt.Errorf("%s %v: %w", bin, args, err)
			}
		}
		if _, err := runner.Run(ctx, bin, "-I", "INPUT", "1", "-j", "VPSHUB_IN"); err != nil {
			return fmt.Errorf("%s mount VPSHUB_IN: %w", bin, err)
		}
		if _, err := runner.Run(ctx, bin, "-P", "INPUT", "ACCEPT"); err != nil {
			return fmt.Errorf("%s set INPUT policy ACCEPT: %w", bin, err)
		}
	}

	if sys.CommandExists("netfilter-persistent") {
		_, _ = runner.Run(ctx, "netfilter-persistent", "save")
	}

	fmt.Printf("防火墙紧急重置完成：已清空自定义阻塞规则并放行 SSH(%s)", sshPortStr)
	if panelPort != "" {
		fmt.Printf(" 与面板端口(%s)", panelPort)
	}
	fmt.Println("。")
	return nil
}

// RunRestore decrypts a local .enc backup archive, inspects manifest metadata, and performs offline host restore.
func RunRestore(ctx context.Context, paths config.Paths, filePath, passphrase string, restorePG, autoYes bool) error {
	if filePath == "" {
		return errors.New("missing --file <backup.enc> argument")
	}
	info, err := os.Stat(filePath)
	if err != nil {
		return fmt.Errorf("open backup file %s: %w", filePath, err)
	}
	if info.IsDir() {
		return fmt.Errorf("%s is a directory, expected .enc archive file", filePath)
	}
	encBytes, err := os.ReadFile(filePath)
	if err != nil {
		return fmt.Errorf("read backup file %s: %w", filePath, err)
	}

	if passphrase == "" {
		if term.IsTerminal(int(os.Stdin.Fd())) {
			fmt.Print("请输入备份加密口令: ")
			rawPass, err := term.ReadPassword(int(os.Stdin.Fd()))
			fmt.Println()
			if err != nil {
				return fmt.Errorf("read passphrase: %w", err)
			}
			passphrase = string(rawPass)
		} else {
			reader := bufio.NewReader(os.Stdin)
			line, err := reader.ReadString('\n')
			if err != nil && len(line) == 0 {
				return fmt.Errorf("read passphrase from stdin: %w", err)
			}
			passphrase = strings.TrimRight(line, "\r\n")
		}
	}
	if passphrase == "" {
		return errors.New("备份加密口令不能为空")
	}

	inspect, err := backup.InspectArchive(encBytes, passphrase)
	if err != nil {
		return fmt.Errorf("解密预检失败: %w", err)
	}

	fmt.Println("=== 备份归档预检摘要 ===")
	fmt.Printf("Tag:      %s\n", inspect.Manifest.Tag)
	fmt.Printf("创建时间: %s\n", inspect.Manifest.CreatedAt.Format("2006-01-02 15:04:05 UTC"))
	fmt.Printf("源主机:   %s (%s)\n", inspect.Manifest.Hostname, inspect.Manifest.Arch)
	fmt.Printf("当前架构: %s\n", inspect.HostArch)
	fmt.Printf("文件项数: %d\n", len(inspect.Manifest.Items))
	if inspect.CrossArch {
		fmt.Printf("[注意] %s\n", inspect.CrossArchWarning)
	}
	if inspect.HasPGDump {
		if restorePG {
			fmt.Printf("[高危确认] 将同时执行 pg_restore --clean --if-exists 恢复外部 PostgreSQL (%s)\n", inspect.PGVersion)
		} else {
			fmt.Printf("[提示] 备份包含 PostgreSQL (%s) 快照；默认仅恢复连接配置，如需覆写远程库请追加 --restore-pg\n", inspect.PGVersion)
		}
	}

	if !autoYes {
		fmt.Print("确认执行离线还原？本操作会先将当前宿主机关键配置备份至应急目录 [y/N]: ")
		reader := bufio.NewReader(os.Stdin)
		ans, _ := reader.ReadString('\n')
		ans = strings.ToLower(strings.TrimSpace(ans))
		if ans != "y" && ans != "yes" {
			return errors.New("用户取消还原")
		}
	}

	if _, err := backup.ExecuteRestore(ctx, paths, sys.ExecRunner{}, encBytes, passphrase, backup.RestoreOptions{
		RestorePG: restorePG,
	}, func(msg string) {
		fmt.Println("  -> " + msg)
	}); err != nil {
		return fmt.Errorf("执行还原失败: %w", err)
	}

	fmt.Println("离线还原完成。可运行 `vps-hub info` 查看当前面板入口与服务状态。")
	return nil
}
