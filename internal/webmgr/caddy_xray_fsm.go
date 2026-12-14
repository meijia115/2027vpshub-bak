package webmgr

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/meijia115/2027vpshub/internal/config"
	"github.com/meijia115/2027vpshub/internal/db"
	"github.com/meijia115/2027vpshub/internal/sys"
)

// FSMState captures the active Caddy <-> Xray listener coupling mode.
type FSMState struct {
	Mode                 string `json:"mode"` // "state_a" or "state_b"
	XrayEnabled          bool   `json:"xray_enabled"`
	RealityTarget        string `json:"reality_target"`
	RealityXver          int    `json:"reality_xver"`
	ProxyProtocol1278443 bool   `json:"proxy_protocol_127_0_0_1_8443"`
}

// CertPair holds resolved fullchain and privkey paths for a domain.
type CertPair struct {
	CertPath string
	KeyPath  string
}

const sensitivePathsSnippet = "\t@sensitive path *.env *.env.* /.env* */.env* /.git* */.git* *.sqlite* *.db *.bak *.sql\n\trespond @sensitive 403\n"

// DetectFSMState inspects xray_config to determine State A (cold-start passthrough) vs
// State B (Xray active + local fallback target 127.0.0.1:8443 with xver: 1).
func DetectFSMState(store *db.Store) (FSMState, error) {
	st := FSMState{Mode: "state_a"}
	var enabled int
	var target string
	var xver int
	err := store.DB().QueryRow(`
		SELECT enabled, reality_target, reality_xver
		FROM xray_config WHERE id = 1
	`).Scan(&enabled, &target, &xver)
	if errors.Is(err, sql.ErrNoRows) {
		return st, nil
	}
	if err != nil {
		return st, fmt.Errorf("query xray_config for FSM state: %w", err)
	}
	st.XrayEnabled = enabled == 1
	st.RealityTarget = strings.TrimSpace(target)
	st.RealityXver = xver

	if st.XrayEnabled && st.RealityTarget == "127.0.0.1:8443" && st.RealityXver == 1 {
		st.Mode = "state_b"
		st.ProxyProtocol1278443 = true
	}
	return st, nil
}

// RenderCaddyfile renders the complete Caddyfile adhering strictly to State A/B rules:
//   - auto_https disable_certs globally
//   - State B scopes proxy_protocol ONLY to servers 127.0.0.1:8443
//   - :80 ALWAYS remains plain HTTP serving /.well-known/acme-challenge/* and 301 redirecting the rest
//   - Every site block binds 127.0.0.1:8443 and blocks sensitive paths (.env/.git/*.sqlite*)
func RenderCaddyfile(paths config.Paths, state FSMState, sites []Site, certs map[string]CertPair) string {
	var b strings.Builder

	b.WriteString("# Managed by VPS Hub - Do not edit manually\n{\n\tauto_https disable_certs\n")
	if state.ProxyProtocol1278443 {
		b.WriteString("\tservers 127.0.0.1:8443 {\n")
		b.WriteString("\t\tlistener_wrappers {\n")
		b.WriteString("\t\t\tproxy_protocol {\n")
		b.WriteString("\t\t\t\tallow 127.0.0.1/32 ::1/128\n")
		b.WriteString("\t\t\t}\n")
		b.WriteString("\t\t\ttls\n")
		b.WriteString("\t\t}\n")
		b.WriteString("\t}\n")
	}
	b.WriteString("}\n\n")

	// Plain HTTP :80 block (strictly never tls or proxy_protocol)
	b.WriteString(fmt.Sprintf(`:80 {
	handle /.well-known/acme-challenge/* {
		root * %s
		file_server
	}
	handle {
		redir https://{host}{uri} 301
	}
}

`, paths.ACMEWebroot))

	// Fallback loopback HTTPS endpoint for 127.0.0.1:8443
	b.WriteString(fmt.Sprintf(`https://127.0.0.1:8443 {
	tls %s %s
	respond "VPS Hub Ready" 200
}

`, paths.PanelCertPath, paths.PanelKeyPath))

	for _, site := range sites {
		if !site.Enabled {
			continue
		}
		certKey := site.CertDomain
		if certKey == "" {
			certKey = site.Domain
		}
		certPath := paths.PanelCertPath
		keyPath := paths.PanelKeyPath
		if pair, ok := certs[certKey]; ok && pair.CertPath != "" && pair.KeyPath != "" {
			certPath = pair.CertPath
			keyPath = pair.KeyPath
		} else if pair, ok := certs[site.Domain]; ok && pair.CertPath != "" && pair.KeyPath != "" {
			certPath = pair.CertPath
			keyPath = pair.KeyPath
		}

		b.WriteString(fmt.Sprintf("https://%s:8443 {\n", site.Domain))
		b.WriteString("\tbind 127.0.0.1\n")
		b.WriteString(fmt.Sprintf("\ttls %s %s\n", certPath, keyPath))
		b.WriteString(sensitivePathsSnippet)

		switch site.SiteType {
		case "static":
			root := site.RootPath
			if root == "" {
				root = filepath.Join("/var/www", site.Domain)
			}
			b.WriteString(fmt.Sprintf("\troot * %s\n", root))
			b.WriteString("\tencode zstd gzip\n")
			b.WriteString("\tfile_server\n")
		case "php":
			root := site.RootPath
			if root == "" {
				root = filepath.Join("/var/www", site.Domain)
			}
			sock := site.PHPFpmSock
			if sock == "" {
				sock = "/run/php/php8.3-fpm.sock"
			}
			b.WriteString(fmt.Sprintf("\troot * %s\n", root))
			b.WriteString("\tencode zstd gzip\n")
			b.WriteString(fmt.Sprintf("\tphp_fastcgi unix/%s\n", sock))
			b.WriteString("\tfile_server\n")
		case "proxy":
			b.WriteString(fmt.Sprintf("\treverse_proxy %s\n", site.UpstreamURL))
		case "panel":
			b.WriteString(fmt.Sprintf("\treverse_proxy %s {\n", site.UpstreamURL))
			b.WriteString("\t\ttransport http {\n")
			b.WriteString("\t\t\ttls_insecure_skip_verify\n")
			b.WriteString("\t\t}\n")
			b.WriteString("\t}\n")
		}

		if strings.TrimSpace(site.ExtraCaddySnippet) != "" {
			for _, line := range strings.Split(site.ExtraCaddySnippet, "\n") {
				trimmed := strings.TrimSpace(line)
				if trimmed != "" {
					b.WriteString("\t" + trimmed + "\n")
				}
			}
		}
		b.WriteString("}\n\n")
	}

	return b.String()
}

// SyncCaddyfile compiles the Caddyfile from DB state and applies it atomically with caddy validate + rollback.
func SyncCaddyfile(ctx context.Context, paths config.Paths, store *db.Store, runner sys.Runner) (FSMState, error) {
	state, err := DetectFSMState(store)
	if err != nil {
		return state, err
	}
	if err := SyncCaddyfileWithState(ctx, paths, store, runner, state); err != nil {
		return state, err
	}
	return state, nil
}

// SyncCaddyfileWithState renders and atomically applies Caddyfile for an explicit FSM state without altering xray_config.
func SyncCaddyfileWithState(ctx context.Context, paths config.Paths, store *db.Store, runner sys.Runner, state FSMState) error {
	sites, err := loadRawSites(store)
	if err != nil {
		return err
	}
	certs, err := loadAvailableCertPairs(store)
	if err != nil {
		return err
	}

	// Remove any legacy sites-enabled drop-in for DB-managed domains to prevent duplicate site definitions.
	for _, s := range sites {
		_ = os.Remove(filepath.Join(paths.CaddySitesDir, s.Domain+".caddy"))
	}

	caddyBin := resolveCaddyBinary()
	rendered := RenderCaddyfile(paths, state, sites, certs)
	return sys.AtomicWriteAndApply(ctx, runner, sys.AtomicWriteSpec{
		TargetPath: paths.CaddyfilePath,
		Content:    []byte(rendered),
		Mode:       0644,
		ValidateCmd: func(tmpPath string) (string, []string) {
			return caddyBin, []string{"validate", "--config", tmpPath, "--adapter", "caddyfile"}
		},
		ReloadService: "caddy",
		ReloadAction:  "reload",
	})
}

func resolveCaddyBinary() string {
	if fileExists("/usr/local/bin/caddy") {
		return "/usr/local/bin/caddy"
	}
	return "caddy"
}

func loadAvailableCertPairs(store *db.Store) (map[string]CertPair, error) {
	rows, err := store.DB().Query(`SELECT domain, cert_path, key_path FROM certificates`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := make(map[string]CertPair)
	for rows.Next() {
		var domain, certPath, keyPath string
		if err := rows.Scan(&domain, &certPath, &keyPath); err != nil {
			return nil, err
		}
		if fileExists(certPath) && fileExists(keyPath) {
			out[domain] = CertPair{CertPath: certPath, KeyPath: keyPath}
		}
	}
	return out, rows.Err()
}

func fileExists(path string) bool {
	if path == "" {
		return false
	}
	_, err := os.Stat(path)
	return err == nil
}
