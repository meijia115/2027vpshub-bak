package cli

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strconv"

	"github.com/meijia115/2027vpshub/internal/config"
	"github.com/meijia115/2027vpshub/internal/crypto"
	"github.com/meijia115/2027vpshub/internal/db"
	"github.com/meijia115/2027vpshub/internal/sys"
)

// InitOptions controls idempotent cold-start initialization.
type InitOptions struct {
	Username       string
	ForceColdStart bool
	ForceCert      bool
}

// RunInit idempotently initializes VPS Hub keys, database, credentials, TLS cert, and cold-start configs.
func RunInit(ctx context.Context, paths config.Paths, opts InitOptions) error {
	dirs := []string{
		paths.BaseDir,
		paths.CertsDir,
		paths.BackupsDir,
		paths.ACMEWebroot,
		paths.CaddySitesDir,
		filepath.Dir(paths.CaddyfilePath),
		filepath.Dir(paths.XrayConfigPath),
	}
	for _, d := range dirs {
		if err := os.MkdirAll(d, 0755); err != nil {
			return fmt.Errorf("create directory %s: %w", d, err)
		}
	}

	masterKey, err := crypto.LoadOrCreateMasterKey(paths.MasterKeyPath)
	if err != nil {
		return fmt.Errorf("init master key: %w", err)
	}

	store, err := db.Open(paths.DBPath, masterKey)
	if err != nil {
		return fmt.Errorf("open database: %w", err)
	}
	defer store.Close()
	_ = os.Chmod(paths.DBPath, 0600)

	portStr, foundPort, err := store.GetSetting(config.SettingPanelPort)
	if err != nil {
		return err
	}
	if !foundPort || portStr == "" {
		portNum, pErr := crypto.RandomIntRange(20000, 59999)
		if pErr != nil {
			return pErr
		}
		portStr = strconv.Itoa(portNum)
		if err := store.SetSetting(config.SettingPanelPort, portStr, false); err != nil {
			return err
		}
	}

	entryPath, foundEntry, err := store.GetSetting(config.SettingPanelEntryPath)
	if err != nil {
		return err
	}
	if !foundEntry || entryPath == "" {
		entryPath, err = crypto.RandomHex(8) // 16 hex chars
		if err != nil {
			return err
		}
		if err := store.SetSetting(config.SettingPanelEntryPath, entryPath, false); err != nil {
			return err
		}
	}

	username := opts.Username
	if username == "" {
		username = "admin"
	}
	adminCount, err := store.CountAdmins()
	if err != nil {
		return err
	}
	var generatedPwd string
	if adminCount == 0 {
		generatedPwd, err = crypto.RandomPassword(16)
		if err != nil {
			return err
		}
		hash, hErr := crypto.HashPassword(generatedPwd)
		if hErr != nil {
			return hErr
		}
		if _, err := store.CreateAdmin(username, hash); err != nil {
			return err
		}
		_ = store.AddAuditLog("cli", "init_admin", username, "created initial administrator", "127.0.0.1", "ok")
	}

	ipv4, ipv6 := sys.DetectPublicIPs(ctx)
	var sanIPs []net.IP
	if p := net.ParseIP(ipv4); p != nil {
		sanIPs = append(sanIPs, p)
	}
	if p := net.ParseIP(ipv6); p != nil {
		sanIPs = append(sanIPs, p)
	}

	if opts.ForceCert || !fileExists(paths.PanelCertPath) || !fileExists(paths.PanelKeyPath) {
		hostname, _ := os.Hostname()
		if err := crypto.GenerateSelfSignedCert(paths.PanelCertPath, paths.PanelKeyPath, sanIPs, []string{hostname}); err != nil {
			return fmt.Errorf("generate panel certificate: %w", err)
		}
	}

	if opts.ForceColdStart || !fileExists(paths.XrayConfigPath) {
		if err := writeColdStartXray(paths.XrayConfigPath); err != nil {
			return fmt.Errorf("write cold-start xray config: %w", err)
		}
	}
	if opts.ForceColdStart || !fileExists(paths.CaddyfilePath) {
		if err := writeColdStartCaddy(paths); err != nil {
			return fmt.Errorf("write cold-start caddy config: %w", err)
		}
	}

	displayIP := ipv4
	if displayIP == "" {
		if ipv6 != "" {
			displayIP = "[" + ipv6 + "]"
		} else {
			displayIP = "<VPS_IP>"
		}
	}
	sshPort := sys.DetectSSHPort()

	fmt.Println("============================================================")
	fmt.Println("  VPS Hub 初始化完成")
	fmt.Println("============================================================")
	fmt.Printf("  面板入口:   https://%s:%s/%s/\n", displayIP, portStr, entryPath)
	if generatedPwd != "" {
		fmt.Printf("  初始账号:   %s\n", username)
		fmt.Printf("  初始密码:   %s  (请登录后尽快修改并开启 2FA)\n", generatedPwd)
	} else {
		fmt.Println("  账号状态:   已存在管理员账户（幂等跳过，如需重置请运行 vps-hub reset-pwd）")
	}
	fmt.Printf("  SSH 隧道:   ssh -L 19827:127.0.0.1:%s -p %d root@%s\n", portStr, sshPort, displayIP)
	fmt.Printf("              隧道打开后访问 https://127.0.0.1:19827/%s/\n", entryPath)
	fmt.Println("------------------------------------------------------------")
	fmt.Printf("  云厂商防火墙放行提醒:\n")
	fmt.Printf("  - Oracle Cloud 安全列表 / GCP 防火墙需放行 TCP: %s, 80, 443\n", portStr)
	fmt.Println("  - 绑定域名并签发 ACME 证书后，可在「网站管理」一键迁移至 :443")
	fmt.Println("============================================================")
	return nil
}

func writeColdStartXray(path string) error {
	cfg := map[string]any{
		"log": map[string]any{
			"loglevel": "warning",
		},
		"inbounds": []map[string]any{
			{
				"tag":      "coldstart-443",
				"listen":   "0.0.0.0",
				"port":     443,
				"protocol": "dokodemo-door",
				"settings": map[string]any{
					"address": "127.0.0.1",
					"port":    8443,
					"network": "tcp",
				},
			},
		},
		"outbounds": []map[string]any{
			{
				"tag":      "direct",
				"protocol": "freedom",
			},
		},
	}
	data, err := json.MarshalIndent(cfg, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	return os.WriteFile(path, data, 0644)
}

func writeColdStartCaddy(paths config.Paths) error {
	content := fmt.Sprintf(`{
	auto_https disable_certs
}

:80 {
	handle /.well-known/acme-challenge/* {
		root * %s
		file_server
	}
	handle {
		redir https://{host}{uri} 301
	}
}

https://127.0.0.1:8443 {
	tls %s %s
	respond "VPS Hub Caddy Ready" 200
}

import %s/*.caddy
`, paths.ACMEWebroot, paths.PanelCertPath, paths.PanelKeyPath, paths.CaddySitesDir)
	return os.WriteFile(paths.CaddyfilePath, []byte(content), 0644)
}

func fileExists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}
