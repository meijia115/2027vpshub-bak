package nodemgr

import (
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/meijia115/2027vpshub/internal/db"
)

// GeoIPEntry represents one country/group entry inside v2ray's GeoIPList protobuf.
type GeoIPEntry struct {
	CountryCode string
	CIDRs       []string
}

// CDNCIDRRecord represents a row in dae_cdn_cidrs.
type CDNCIDRRecord struct {
	ID        int64     `json:"id"`
	Provider  string    `json:"provider"`
	CIDR      string    `json:"cidr"`
	IPVersion int       `json:"ip_version"`
	Enabled   bool      `json:"enabled"`
	Source    string    `json:"source"`
	UpdatedAt time.Time `json:"updated_at"`
}

var builtinPrivateCIDRs = []string{
	"10.0.0.0/8",
	"100.64.0.0/10",
	"127.0.0.0/8",
	"169.254.0.0/16", // includes GCP metadata 169.254.169.254/32
	"172.16.0.0/12",
	"192.168.0.0/16",
	"::1/128",
	"fc00::/7",
	"fe80::/10",
}

var builtinSeedCDNCIDRs = []struct {
	Provider string
	CIDR     string
}{
	// Cloudflare IPv4
	{"cloudflare", "173.245.48.0/20"},
	{"cloudflare", "103.21.244.0/22"},
	{"cloudflare", "103.22.200.0/22"},
	{"cloudflare", "103.31.4.0/22"},
	{"cloudflare", "141.101.64.0/18"},
	{"cloudflare", "108.162.192.0/18"},
	{"cloudflare", "190.93.240.0/20"},
	{"cloudflare", "188.114.96.0/20"},
	{"cloudflare", "197.234.240.0/22"},
	{"cloudflare", "198.41.128.0/17"},
	{"cloudflare", "162.158.0.0/15"},
	{"cloudflare", "104.16.0.0/13"},
	{"cloudflare", "104.24.0.0/14"},
	{"cloudflare", "172.64.0.0/13"},
	{"cloudflare", "131.0.72.0/22"},
	// Cloudflare IPv6
	{"cloudflare", "2400:cb00::/32"},
	{"cloudflare", "2606:4700::/32"},
	{"cloudflare", "2803:f800::/32"},
	{"cloudflare", "2405:b500::/32"},
	{"cloudflare", "2405:8100::/32"},
	{"cloudflare", "2a06:98c0::/29"},
	{"cloudflare", "2c0f:f248::/32"},
	// Fastly IPv4
	{"fastly", "23.235.32.0/20"},
	{"fastly", "43.249.72.0/22"},
	{"fastly", "103.244.50.0/24"},
	{"fastly", "103.245.222.0/23"},
	{"fastly", "103.245.224.0/24"},
	{"fastly", "104.156.80.0/20"},
	{"fastly", "140.248.64.0/18"},
	{"fastly", "140.248.128.0/17"},
	{"fastly", "146.75.0.0/17"},
	{"fastly", "151.101.0.0/16"},
	{"fastly", "157.52.64.0/18"},
	{"fastly", "167.82.0.0/17"},
	{"fastly", "167.82.128.0/20"},
	{"fastly", "167.82.160.0/20"},
	{"fastly", "167.82.224.0/20"},
	{"fastly", "172.111.64.0/18"},
	{"fastly", "185.31.16.0/22"},
	{"fastly", "199.27.72.0/21"},
	{"fastly", "199.232.0.0/16"},
	// Fastly IPv6
	{"fastly", "2a04:4e40::/32"},
	{"fastly", "2a04:4e42::/32"},
	// Akamai IPv4 + IPv6
	{"akamai", "23.32.0.0/11"},
	{"akamai", "23.192.0.0/11"},
	{"akamai", "104.64.0.0/10"},
	{"akamai", "184.24.0.0/13"},
	{"akamai", "184.50.0.0/15"},
	{"akamai", "184.84.0.0/14"},
	{"akamai", "2.16.0.0/13"},
	{"akamai", "95.100.0.0/15"},
	{"akamai", "2600:1400::/24"},
	{"akamai", "2a02:26f0::/32"},
}

// SeedCDNCIDRs ensures built-in Cloudflare, Fastly, and Akamai CIDRs exist in dae_cdn_cidrs.
func SeedCDNCIDRs(store *db.Store) error {
	var count int
	if err := store.DB().QueryRow(`SELECT COUNT(*) FROM dae_cdn_cidrs`).Scan(&count); err != nil {
		return err
	}
	if count > 0 {
		return nil
	}
	tx, err := store.DB().Begin()
	if err != nil {
		return err
	}
	for _, item := range builtinSeedCDNCIDRs {
		ipVer := detectCIDRVersion(item.CIDR)
		if _, err := tx.Exec(`
			INSERT OR IGNORE INTO dae_cdn_cidrs (provider, cidr, ip_version, enabled, source)
			VALUES (?, ?, ?, 1, 'builtin')
		`, item.Provider, item.CIDR, ipVer); err != nil {
			_ = tx.Rollback()
			return err
		}
	}
	return tx.Commit()
}

// ListCDNCIDRs returns all stored CDN CIDR entries.
func ListCDNCIDRs(store *db.Store) ([]CDNCIDRRecord, error) {
	if err := SeedCDNCIDRs(store); err != nil {
		return nil, err
	}
	rows, err := store.DB().Query(`
		SELECT id, provider, cidr, ip_version, enabled, source, updated_at
		FROM dae_cdn_cidrs
		ORDER BY provider ASC, ip_version ASC, id ASC
	`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var list []CDNCIDRRecord
	for rows.Next() {
		var r CDNCIDRRecord
		var en int
		if err := rows.Scan(&r.ID, &r.Provider, &r.CIDR, &r.IPVersion, &en, &r.Source, &r.UpdatedAt); err != nil {
			return nil, err
		}
		r.Enabled = en == 1
		list = append(list, r)
	}
	return list, rows.Err()
}

// AddCustomCDNCIDR validates and inserts a manual CDN CIDR, then recompiles geoip.dat.
func AddCustomCDNCIDR(store *db.Store, geoipPath, provider, cidr string) error {
	provider = strings.ToLower(strings.TrimSpace(provider))
	if provider == "" {
		provider = "custom"
	}
	cidr = strings.TrimSpace(cidr)
	_, ipNet, err := net.ParseCIDR(cidr)
	if err != nil {
		return fmt.Errorf("无效 CIDR 网段 %q: %w", cidr, err)
	}
	normCIDR := ipNet.String()
	ipVer := 4
	if ipNet.IP.To4() == nil {
		ipVer = 6
	}
	_, err = store.DB().Exec(`
		INSERT INTO dae_cdn_cidrs (provider, cidr, ip_version, enabled, source, updated_at)
		VALUES (?, ?, ?, 1, 'manual', CURRENT_TIMESTAMP)
		ON CONFLICT(provider, cidr) DO UPDATE SET enabled = 1, updated_at = CURRENT_TIMESTAMP
	`, provider, normCIDR, ipVer)
	if err != nil {
		return err
	}
	return CompileGeoIPDat(store, geoipPath)
}

// DeleteCDNCIDR removes a CIDR entry by id and recompiles geoip.dat.
func DeleteCDNCIDR(store *db.Store, geoipPath string, id int64) error {
	if _, err := store.DB().Exec(`DELETE FROM dae_cdn_cidrs WHERE id = ?`, id); err != nil {
		return err
	}
	return CompileGeoIPDat(store, geoipPath)
}

// SyncCDNCIDRsOnline fetches official Cloudflare & Fastly IP lists and recompiles geoip.dat.
func SyncCDNCIDRsOnline(ctx context.Context, store *db.Store, geoipPath string, client *http.Client) (int, error) {
	if client == nil {
		client = &http.Client{Timeout: 20 * time.Second}
	}
	if err := SeedCDNCIDRs(store); err != nil {
		return 0, err
	}

	cfV4, err := fetchLines(ctx, client, "https://www.cloudflare.com/ips-v4")
	if err != nil {
		return 0, fmt.Errorf("同步 Cloudflare IPv4 失败: %w", err)
	}
	cfV6, err := fetchLines(ctx, client, "https://www.cloudflare.com/ips-v6")
	if err != nil {
		return 0, fmt.Errorf("同步 Cloudflare IPv6 失败: %w", err)
	}
	fastlyV4, fastlyV6, err := fetchFastlyCIDRs(ctx, client)
	if err != nil {
		return 0, fmt.Errorf("同步 Fastly 公网列表失败: %w", err)
	}

	type syncItem struct {
		provider string
		cidr     string
	}
	var items []syncItem
	for _, c := range append(cfV4, cfV6...) {
		items = append(items, syncItem{provider: "cloudflare", cidr: c})
	}
	for _, c := range append(fastlyV4, fastlyV6...) {
		items = append(items, syncItem{provider: "fastly", cidr: c})
	}

	tx, err := store.DB().Begin()
	if err != nil {
		return 0, err
	}
	if _, err := tx.Exec(`DELETE FROM dae_cdn_cidrs WHERE provider IN ('cloudflare', 'fastly') AND source IN ('builtin', 'synced')`); err != nil {
		_ = tx.Rollback()
		return 0, err
	}
	inserted := 0
	for _, it := range items {
		_, ipNet, pErr := net.ParseCIDR(strings.TrimSpace(it.cidr))
		if pErr != nil {
			continue
		}
		ver := 4
		if ipNet.IP.To4() == nil {
			ver = 6
		}
		if _, err := tx.Exec(`
			INSERT OR IGNORE INTO dae_cdn_cidrs (provider, cidr, ip_version, enabled, source, updated_at)
			VALUES (?, ?, ?, 1, 'synced', CURRENT_TIMESTAMP)
		`, it.provider, ipNet.String(), ver); err != nil {
			_ = tx.Rollback()
			return 0, err
		}
		inserted++
	}
	_, _ = tx.Exec(`
		INSERT INTO dae_config (id, geoip_last_synced_at) VALUES (1, CURRENT_TIMESTAMP)
		ON CONFLICT(id) DO UPDATE SET geoip_last_synced_at = CURRENT_TIMESTAMP
	`)
	if err := tx.Commit(); err != nil {
		return 0, err
	}

	if err := CompileGeoIPDat(store, geoipPath); err != nil {
		return inserted, err
	}
	return inserted, nil
}

// CompileGeoIPDat compiles PRIVATE and CDNIP groups into a standard v2ray GeoIPList protobuf file.
func CompileGeoIPDat(store *db.Store, geoipPath string) error {
	if err := SeedCDNCIDRs(store); err != nil {
		return err
	}
	rows, err := store.DB().Query(`SELECT cidr FROM dae_cdn_cidrs WHERE enabled = 1 ORDER BY id ASC`)
	if err != nil {
		return err
	}
	defer rows.Close()

	var cdnCIDRs []string
	for rows.Next() {
		var c string
		if err := rows.Scan(&c); err != nil {
			return err
		}
		cdnCIDRs = append(cdnCIDRs, c)
	}
	if err := rows.Err(); err != nil {
		return err
	}

	entries := []GeoIPEntry{
		{CountryCode: "PRIVATE", CIDRs: builtinPrivateCIDRs},
		{CountryCode: "CDNIP", CIDRs: cdnCIDRs},
	}
	payload, err := EncodeGeoIPList(entries)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(geoipPath), 0755); err != nil {
		return err
	}
	tmp := geoipPath + ".tmp"
	if err := os.WriteFile(tmp, payload, 0644); err != nil {
		return err
	}
	return os.Rename(tmp, geoipPath)
}

// EncodeGeoIPList encodes GeoIPEntry slices into v2ray GeoIPList protobuf wire bytes without external deps.
//
// Wire schema:
//   - CIDR:      bytes ip = 1; uint32 prefix = 2;
//   - GeoIP:     string country_code = 1; repeated CIDR cidr = 2;
//   - GeoIPList: repeated GeoIP entry = 1;
func EncodeGeoIPList(entries []GeoIPEntry) ([]byte, error) {
	var listBuf []byte
	for _, entry := range entries {
		code := strings.ToUpper(strings.TrimSpace(entry.CountryCode))
		if code == "" {
			return nil, errors.New("GeoIP country_code cannot be empty")
		}
		var geoBuf []byte
		// field 1: country_code (wire type 2 -> 0x0a)
		geoBuf = appendBytesField(geoBuf, 0x0a, []byte(code))

		for _, cidrStr := range entry.CIDRs {
			_, ipNet, err := net.ParseCIDR(strings.TrimSpace(cidrStr))
			if err != nil {
				return nil, fmt.Errorf("invalid CIDR %q in %s: %w", cidrStr, code, err)
			}
			ipBytes := ipNet.IP.To4()
			if ipBytes == nil {
				ipBytes = ipNet.IP.To16()
			}
			ones, _ := ipNet.Mask.Size()

			var cidrBuf []byte
			cidrBuf = appendBytesField(cidrBuf, 0x0a, ipBytes) // field 1: bytes ip
			cidrBuf = append(cidrBuf, 0x10)                  // field 2: uint32 prefix (wire type 0)
			cidrBuf = binary.AppendUvarint(cidrBuf, uint64(ones))

			geoBuf = appendBytesField(geoBuf, 0x12, cidrBuf) // field 2: repeated CIDR cidr
		}
		listBuf = appendBytesField(listBuf, 0x0a, geoBuf) // field 1: repeated GeoIP entry
	}
	return listBuf, nil
}

// DecodeGeoIPList decodes v2ray GeoIPList protobuf wire bytes (used for inspection and round-trip tests).
func DecodeGeoIPList(data []byte) ([]GeoIPEntry, error) {
	var entries []GeoIPEntry
	pos := 0
	for pos < len(data) {
		tag, n := binary.Uvarint(data[pos:])
		if n <= 0 {
			return nil, errors.New("corrupt GeoIPList varint tag")
		}
		pos += n
		val, n2, err := readLengthDelimited(data[pos:])
		if err != nil {
			return nil, err
		}
		pos += n2
		if tag == 0x0a {
			entry, err := decodeGeoIP(val)
			if err != nil {
				return nil, err
			}
			entries = append(entries, entry)
		}
	}
	return entries, nil
}

func decodeGeoIP(data []byte) (GeoIPEntry, error) {
	var entry GeoIPEntry
	pos := 0
	for pos < len(data) {
		tag, n := binary.Uvarint(data[pos:])
		if n <= 0 {
			return entry, errors.New("corrupt GeoIP tag")
		}
		pos += n
		switch tag {
		case 0x0a: // country_code
			val, n2, err := readLengthDelimited(data[pos:])
			if err != nil {
				return entry, err
			}
			pos += n2
			entry.CountryCode = string(val)
		case 0x12: // cidr
			val, n2, err := readLengthDelimited(data[pos:])
			if err != nil {
				return entry, err
			}
			pos += n2
			cidrStr, err := decodeCIDR(val)
			if err != nil {
				return entry, err
			}
			entry.CIDRs = append(entry.CIDRs, cidrStr)
		default:
			return entry, fmt.Errorf("unexpected GeoIP wire tag 0x%x", tag)
		}
	}
	return entry, nil
}

func decodeCIDR(data []byte) (string, error) {
	var ipBytes []byte
	var prefix uint64
	pos := 0
	for pos < len(data) {
		tag, n := binary.Uvarint(data[pos:])
		if n <= 0 {
			return "", errors.New("corrupt CIDR tag")
		}
		pos += n
		switch tag {
		case 0x0a:
			val, n2, err := readLengthDelimited(data[pos:])
			if err != nil {
				return "", err
			}
			pos += n2
			ipBytes = val
		case 0x10:
			v, n2 := binary.Uvarint(data[pos:])
			if n2 <= 0 {
				return "", errors.New("corrupt CIDR prefix")
			}
			pos += n2
			prefix = v
		default:
			return "", fmt.Errorf("unexpected CIDR wire tag 0x%x", tag)
		}
	}
	ip := net.IP(ipBytes)
	if len(ipBytes) != 4 && len(ipBytes) != 16 {
		return "", fmt.Errorf("invalid IP byte length %d", len(ipBytes))
	}
	return fmt.Sprintf("%s/%d", ip.String(), prefix), nil
}

func appendBytesField(dst []byte, key byte, payload []byte) []byte {
	dst = append(dst, key)
	dst = binary.AppendUvarint(dst, uint64(len(payload)))
	return append(dst, payload...)
}

func readLengthDelimited(buf []byte) ([]byte, int, error) {
	l, n := binary.Uvarint(buf)
	if n <= 0 || int(l) > len(buf[n:]) {
		return nil, 0, errors.New("corrupt protobuf length-delimited field")
	}
	start := n
	end := n + int(l)
	return buf[start:end], end, nil
}

func detectCIDRVersion(cidr string) int {
	if strings.Contains(cidr, ":") {
		return 6
	}
	return 4
}

func fetchLines(ctx context.Context, client *http.Client, url string) ([]string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "VPS-Hub/1.0")
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
	if err != nil {
		return nil, err
	}
	var out []string
	for _, line := range strings.Split(string(body), "\n") {
		t := strings.TrimSpace(line)
		if t != "" {
			out = append(out, t)
		}
	}
	return out, nil
}

func fetchFastlyCIDRs(ctx context.Context, client *http.Client) (v4, v6 []string, err error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://api.fastly.com/public-ip-list", nil)
	if err != nil {
		return nil, nil, err
	}
	req.Header.Set("User-Agent", "VPS-Hub/1.0")
	resp, err := client.Do(req)
	if err != nil {
		return nil, nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, nil, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	var parsed struct {
		Addresses     []string `json:"addresses"`
		IPv6Addresses []string `json:"ipv6_addresses"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 2<<20)).Decode(&parsed); err != nil {
		return nil, nil, err
	}
	return parsed.Addresses, parsed.IPv6Addresses, nil
}
