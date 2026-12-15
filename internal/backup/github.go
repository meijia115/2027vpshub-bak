package backup

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/meijia115/2027vpshub/internal/config"
	"github.com/meijia115/2027vpshub/internal/db"
	"github.com/meijia115/2027vpshub/internal/notify"
	"github.com/meijia115/2027vpshub/internal/sys"
)

// DefaultGitHubAPIBase is the production GitHub REST API base URL.
const DefaultGitHubAPIBase = "https://api.github.com"

// LogPublisher emits real-time backup/restore logs over SSE.
type LogPublisher func(eventType, topic, message string)

// BackupConfig holds backup strategy and encrypted credentials.
type BackupConfig struct {
	Enabled       bool   `json:"enabled"`
	Repo          string `json:"repo"`
	PAT           string `json:"pat,omitempty"`
	HasPAT        bool   `json:"has_pat"`
	Passphrase    string `json:"passphrase,omitempty"`
	HasPassphrase bool   `json:"has_passphrase"`
	CronExpr      string `json:"cron_expr"`
	KeepCount     int    `json:"keep_count"`
}

// BackupRecord represents one row in backup_records.
type BackupRecord struct {
	ID           int64     `json:"id"`
	Tag          string    `json:"tag"`
	TriggerType  string    `json:"trigger_type"`
	Status       string    `json:"status"`
	FailedStage  string    `json:"failed_stage"`
	SizeBytes    int64     `json:"size_bytes"`
	SHA256       string    `json:"sha256"`
	Arch         string    `json:"arch"`
	ManifestJSON string    `json:"manifest_json"`
	DurationMs   int64     `json:"duration_ms"`
	ErrorLog     string    `json:"error_log"`
	CreatedAt    time.Time `json:"created_at"`
}

// GitHubReleaseEntry describes one backup release asset in the private backup repository.
type GitHubReleaseEntry struct {
	ID          int64     `json:"id"`
	TagName     string    `json:"tag_name"`
	Name        string    `json:"name"`
	Body        string    `json:"body"`
	PublishedAt time.Time `json:"published_at"`
	AssetID     int64     `json:"asset_id"`
	AssetName   string    `json:"asset_name"`
	SizeBytes   int64     `json:"size_bytes"`
	DownloadURL string    `json:"download_url"`
}

// GetBackupConfig loads backup settings without exposing encrypted PAT or passphrase.
func GetBackupConfig(store *db.Store) BackupConfig {
	en, _ := store.GetSettingOrDefault(config.SettingBackupEnabled, "false")
	repo, _ := store.GetSettingOrDefault(config.SettingBackupRepo, "")
	pat, _ := store.GetSettingOrDefault(config.SettingBackupPAT, "")
	pass, _ := store.GetSettingOrDefault(config.SettingBackupPass, "")
	cronExpr, _ := store.GetSettingOrDefault(config.SettingBackupCron, "0 3 * * *")
	keepStr, _ := store.GetSettingOrDefault(config.SettingBackupKeepCount, "7")
	keep, err := strconv.Atoi(keepStr)
	if err != nil || keep <= 0 {
		keep = 7
	}
	return BackupConfig{
		Enabled:       en == "true" || en == "1",
		Repo:          repo,
		HasPAT:        pat != "",
		HasPassphrase: pass != "",
		CronExpr:      cronExpr,
		KeepCount:     keep,
	}
}

// SaveBackupConfig validates and saves backup configuration, encrypting PAT & passphrase.
func SaveBackupConfig(store *db.Store, cfg BackupConfig) error {
	repo := strings.TrimSpace(cfg.Repo)
	if repo != "" && !strings.Contains(repo, "/") {
		return errors.New("私有仓库格式应为 owner/repo")
	}
	cronExpr := strings.TrimSpace(cfg.CronExpr)
	if cronExpr == "" {
		cronExpr = "0 3 * * *"
	}
	if len(strings.Fields(cronExpr)) != 5 {
		return errors.New("Cron 表达式必须为标准 5 段格式（例如 0 3 * * *）")
	}
	keep := cfg.KeepCount
	if keep <= 0 {
		keep = 7
	}

	if err := store.SetSetting(config.SettingBackupEnabled, strconv.FormatBool(cfg.Enabled), false); err != nil {
		return err
	}
	if err := store.SetSetting(config.SettingBackupRepo, repo, false); err != nil {
		return err
	}
	if err := store.SetSetting(config.SettingBackupCron, cronExpr, false); err != nil {
		return err
	}
	if err := store.SetSetting(config.SettingBackupKeepCount, strconv.Itoa(keep), false); err != nil {
		return err
	}
	if strings.TrimSpace(cfg.PAT) != "" {
		if err := store.SetSetting(config.SettingBackupPAT, strings.TrimSpace(cfg.PAT), true); err != nil {
			return err
		}
	}
	if cfg.Passphrase != "" {
		if err := store.SetSetting(config.SettingBackupPass, cfg.Passphrase, true); err != nil {
			return err
		}
	}
	return nil
}

// ListBackupRecords returns recent backup history rows from SQLite.
func ListBackupRecords(store *db.Store, limit int) ([]BackupRecord, error) {
	if limit <= 0 || limit > 200 {
		limit = 30
	}
	rows, err := store.DB().Query(`
		SELECT id, tag, trigger_type, status, failed_stage, size_bytes, sha256,
		       arch, manifest_json, duration_ms, error_log, created_at
		FROM backup_records ORDER BY id DESC LIMIT ?
	`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var list []BackupRecord
	for rows.Next() {
		var r BackupRecord
		if err := rows.Scan(&r.ID, &r.Tag, &r.TriggerType, &r.Status, &r.FailedStage,
			&r.SizeBytes, &r.SHA256, &r.Arch, &r.ManifestJSON, &r.DurationMs, &r.ErrorLog, &r.CreatedAt); err != nil {
			return nil, err
		}
		list = append(list, r)
	}
	return list, rows.Err()
}

// RunBackup executes a full encrypted backup, uploads to GitHub Release, prunes old releases,
// updates BACKUPS.md, persists backup_records, and sends commercial HTML SMTP mail.
func RunBackup(ctx context.Context, paths config.Paths, store *db.Store, runner sys.Runner, publish LogPublisher, apiBase, triggerType, appVersion string) (*BackupRecord, error) {
	return RunBackupWithOptions(ctx, paths, store, runner, publish, apiBase, triggerType, appVersion, nil)
}

// RunBackupWithOptions executes an encrypted backup for the specified modules (empty = all 6 modules).
func RunBackupWithOptions(ctx context.Context, paths config.Paths, store *db.Store, runner sys.Runner, publish LogPublisher, apiBase, triggerType, appVersion string, modules []string) (*BackupRecord, error) {
	if publish == nil {
		publish = func(_, _, _ string) {}
	}
	if apiBase == "" {
		apiBase = DefaultGitHubAPIBase
	}
	apiBase = strings.TrimRight(apiBase, "/")
	if triggerType == "" {
		triggerType = "manual"
	}

	start := time.Now()
	tag := "backup-" + start.UTC().Format("20060102-150405")
	logMsg := func(msg string) {
		publish("backup_log", tag, msg)
	}

	cfg := GetBackupConfig(store)
	pat, _ := store.GetSettingOrDefault(config.SettingBackupPAT, "")
	passphrase, _ := store.GetSettingOrDefault(config.SettingBackupPass, "")

	res, err := store.DB().Exec(`
		INSERT INTO backup_records (tag, trigger_type, status)
		VALUES (?, ?, 'running')
	`, tag, triggerType)
	if err != nil {
		return nil, err
	}
	recID, _ := res.LastInsertId()

	failAndNotify := func(stage string, fErr error) (*BackupRecord, error) {
		durMs := time.Since(start).Milliseconds()
		cleanErr := SanitizeSecrets(fErr.Error(), pat, passphrase)
		logMsg(fmt.Sprintf("备份失败 [%s]: %s", stage, cleanErr))
		_, _ = store.DB().Exec(`
			UPDATE backup_records
			SET status = 'failed', failed_stage = ?, duration_ms = ?, error_log = ?
			WHERE id = ?
		`, stage, durMs, cleanErr, recID)

		sendBackupFailureMail(ctx, store, tag, stage, cleanErr)
		rec, _ := getBackupRecordByID(store, recID)
		return rec, errors.New(cleanErr)
	}

	if cfg.Repo == "" || pat == "" || passphrase == "" {
		return failAndNotify("config_check", errors.New("请先完整配置私有备份仓库、GitHub PAT 与独立备份加密口令"))
	}

	packRes, packErr := BuildEncryptedBackupWithOptions(ctx, paths, store, runner, BackupOptions{
		Tag:        tag,
		AppVersion: appVersion,
		Passphrase: passphrase,
		Modules:    modules,
	}, logMsg)
	if packErr != nil {
		stage := "tar_pack"
		if packRes != nil && packRes.FailedStage != "" {
			stage = packRes.FailedStage
		}
		return failAndNotify(stage, packErr)
	}

	manifestBytes, _ := json.Marshal(packRes.Manifest)
	client := &http.Client{Timeout: 5 * time.Minute}

	logMsg(fmt.Sprintf("正在向私有仓库 %s 创建 Release (%s)...", cfg.Repo, tag))
	relBody := buildSanitizedReleaseBody(packRes.Manifest, packRes.SizeBytes, packRes.ArchiveSHA256)
	relID, uploadURL, err := createGitHubRelease(ctx, client, apiBase, cfg.Repo, pat, tag, relBody)
	if err != nil {
		return failAndNotify("github_release", err)
	}

	logMsg(fmt.Sprintf("正在上传加密归档 (%s, %s)...", tag+".enc", formatHumanBytes(packRes.SizeBytes)))
	if err := uploadReleaseAsset(ctx, client, uploadURL, pat, tag+".enc", packRes.EncryptedBytes); err != nil {
		// Cleanup orphan release on failed upload
		_ = deleteGitHubRelease(ctx, client, apiBase, cfg.Repo, pat, relID, tag)
		return failAndNotify("github_upload", err)
	}

	logMsg(fmt.Sprintf("正在执行保留策略清理（保留最新 %d 份）...", cfg.KeepCount))
	remainingEntries, pruneErr := pruneOldGitHubBackups(ctx, client, apiBase, cfg.Repo, pat, cfg.KeepCount)
	if pruneErr != nil {
		logMsg("清理旧 Release 告警（非致命）: " + SanitizeSecrets(pruneErr.Error(), pat))
	}

	logMsg("正在更新脱敏 BACKUPS.md 台账...")
	if mdErr := updateSanitizedBackupsMD(ctx, client, apiBase, cfg.Repo, pat, remainingEntries); mdErr != nil {
		logMsg("更新 BACKUPS.md 告警（非致命，备份文件已上传成功）: " + SanitizeSecrets(mdErr.Error(), pat))
	}

	durMs := time.Since(start).Milliseconds()
	_, _ = store.DB().Exec(`
		UPDATE backup_records
		SET status = 'success', failed_stage = '', size_bytes = ?, sha256 = ?,
		    arch = ?, manifest_json = ?, duration_ms = ?, error_log = ''
		WHERE id = ?
	`, packRes.SizeBytes, packRes.ArchiveSHA256, packRes.Manifest.Arch, string(manifestBytes), durMs, recID)

	keepActive := len(remainingEntries)
	if keepActive == 0 {
		keepActive = 1
	}
	sendBackupSuccessMail(ctx, store, packRes, time.Since(start).Round(time.Millisecond).String(), keepActive)
	logMsg("加密备份、台账更新与邮件报告全部完成！")

	return getBackupRecordByID(store, recID)
}

// GitHubTestResult summarizes GitHub backup repository connectivity and permission checks.
type GitHubTestResult struct {
	FullName      string `json:"full_name"`
	Private       bool   `json:"private"`
	CanPush       bool   `json:"can_push"`
	DefaultBranch string `json:"default_branch"`
}

// TestGitHubConnection verifies GitHub repository reachability and PAT permissions.
func TestGitHubConnection(ctx context.Context, store *db.Store, apiBase, repoOverride, patOverride string) (*GitHubTestResult, error) {
	if apiBase == "" {
		apiBase = DefaultGitHubAPIBase
	}
	apiBase = strings.TrimRight(apiBase, "/")

	cfg := GetBackupConfig(store)
	repo := strings.TrimSpace(repoOverride)
	if repo == "" {
		repo = strings.TrimSpace(cfg.Repo)
	}
	if repo == "" || !strings.Contains(repo, "/") {
		return nil, errors.New("请先填写合法的私有仓库名称（格式 owner/repo）")
	}

	pat := strings.TrimSpace(patOverride)
	if pat == "" {
		pat, _ = store.GetSettingOrDefault(config.SettingBackupPAT, "")
		pat = strings.TrimSpace(pat)
	}
	if pat == "" {
		return nil, errors.New("请先填写或保存 GitHub Personal Access Token (PAT)")
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, fmt.Sprintf("%s/repos/%s", apiBase, repo), nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+pat)
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("User-Agent", "VPS-Hub/1.0")

	client := &http.Client{Timeout: 20 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("连接 GitHub API 失败: %w", err)
	}
	defer resp.Body.Close()

	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode >= 300 {
		return nil, formatGitHubAPIError("测试 GitHub 仓库连通性", resp.StatusCode, raw)
	}

	var repoInfo struct {
		FullName      string `json:"full_name"`
		Private       bool   `json:"private"`
		DefaultBranch string `json:"default_branch"`
		Permissions   struct {
			Admin    bool `json:"admin"`
			Maintain bool `json:"maintain"`
			Push     bool `json:"push"`
		} `json:"permissions"`
	}
	if err := json.Unmarshal(raw, &repoInfo); err != nil {
		return nil, fmt.Errorf("解析 GitHub 仓库响应失败: %w", err)
	}

	return &GitHubTestResult{
		FullName:      repoInfo.FullName,
		Private:       repoInfo.Private,
		CanPush:       repoInfo.Permissions.Push || repoInfo.Permissions.Admin || repoInfo.Permissions.Maintain,
		DefaultBranch: repoInfo.DefaultBranch,
	}, nil
}

// ListGitHubBackups lists backup-* releases from the configured private GitHub repository.
func ListGitHubBackups(ctx context.Context, store *db.Store, apiBase string) ([]GitHubReleaseEntry, error) {
	if apiBase == "" {
		apiBase = DefaultGitHubAPIBase
	}
	apiBase = strings.TrimRight(apiBase, "/")
	cfg := GetBackupConfig(store)
	pat, _ := store.GetSettingOrDefault(config.SettingBackupPAT, "")
	if cfg.Repo == "" || pat == "" {
		return nil, errors.New("请先配置私有 GitHub 备份仓库与 PAT")
	}

	client := &http.Client{Timeout: 25 * time.Second}
	return listGitHubBackupReleases(ctx, client, apiBase, cfg.Repo, pat)
}

// DownloadGitHubBackupAsset downloads an encrypted .enc asset from the private backup repo.
func DownloadGitHubBackupAsset(ctx context.Context, store *db.Store, apiBase string, assetID int64) ([]byte, error) {
	if apiBase == "" {
		apiBase = DefaultGitHubAPIBase
	}
	apiBase = strings.TrimRight(apiBase, "/")
	cfg := GetBackupConfig(store)
	pat, _ := store.GetSettingOrDefault(config.SettingBackupPAT, "")
	if cfg.Repo == "" || pat == "" {
		return nil, errors.New("请先配置私有 GitHub 备份仓库与 PAT")
	}

	url := fmt.Sprintf("%s/repos/%s/releases/assets/%d", apiBase, cfg.Repo, assetID)
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+pat)
	req.Header.Set("Accept", "application/octet-stream")
	req.Header.Set("User-Agent", "VPS-Hub/1.0")

	client := &http.Client{Timeout: 5 * time.Minute}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		return nil, formatGitHubAPIError("下载备份资产", resp.StatusCode, raw)
	}
	return io.ReadAll(io.LimitReader(resp.Body, 512<<20))
}

// StartBackupScheduler runs a 1-minute ticker evaluating CronExpr and launching scheduled backups.
func StartBackupScheduler(ctx context.Context, paths config.Paths, store *db.Store, runner sys.Runner, publish LogPublisher, appVersion string) {
	go func() {
		ticker := time.NewTicker(1 * time.Minute)
		defer ticker.Stop()
		lastMinute := ""
		for {
			select {
			case <-ctx.Done():
				return
			case now := <-ticker.C:
				u := now.UTC()
				minKey := u.Format("2006-01-02T15:04")
				if minKey == lastMinute {
					continue
				}
				cfg := GetBackupConfig(store)
				if !cfg.Enabled || cfg.Repo == "" || !cfg.HasPAT || !cfg.HasPassphrase {
					continue
				}
				if MatchesCron(cfg.CronExpr, u) {
					lastMinute = minKey
					bCtx, cancel := context.WithTimeout(ctx, 15*time.Minute)
					_, _ = RunBackup(bCtx, paths, store, runner, publish, DefaultGitHubAPIBase, "cron", appVersion)
					cancel()
				}
			}
		}
	}()
}

// MatchesCron evaluates standard 5-field cron expressions (min hour dom month dow) in UTC.
func MatchesCron(expr string, t time.Time) bool {
	fields := strings.Fields(strings.TrimSpace(expr))
	if len(fields) != 5 {
		return false
	}
	return matchCronField(fields[0], t.Minute(), 0, 59) &&
		matchCronField(fields[1], t.Hour(), 0, 23) &&
		matchCronField(fields[2], t.Day(), 1, 31) &&
		matchCronField(fields[3], int(t.Month()), 1, 12) &&
		matchCronField(fields[4], int(t.Weekday()), 0, 6)
}

func matchCronField(field string, val, minVal, maxVal int) bool {
	if field == "*" {
		return true
	}
	for _, part := range strings.Split(field, ",") {
		part = strings.TrimSpace(part)
		if part == "*" {
			return true
		}
		if strings.HasPrefix(part, "*/") {
			step, err := strconv.Atoi(strings.TrimPrefix(part, "*/"))
			if err == nil && step > 0 && (val-minVal)%step == 0 && val >= minVal && val <= maxVal {
				return true
			}
			continue
		}
		if n, err := strconv.Atoi(part); err == nil && n == val {
			return true
		}
	}
	return false
}

func createGitHubRelease(ctx context.Context, client *http.Client, apiBase, repo, pat, tag, body string) (int64, string, error) {
	return createGitHubReleaseWithRetry(ctx, client, apiBase, repo, pat, tag, body, true)
}

func createGitHubReleaseWithRetry(ctx context.Context, client *http.Client, apiBase, repo, pat, tag, body string, allowEmptyInit bool) (int64, string, error) {
	payload, _ := json.Marshal(map[string]any{
		"tag_name":   tag,
		"name":       "VPS Hub Backup " + tag,
		"body":       body,
		"draft":      false,
		"prerelease": false,
	})
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, fmt.Sprintf("%s/repos/%s/releases", apiBase, repo), bytes.NewReader(payload))
	if err != nil {
		return 0, "", err
	}
	req.Header.Set("Authorization", "Bearer "+pat)
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "VPS-Hub/1.0")

	resp, err := client.Do(req)
	if err != nil {
		return 0, "", err
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 2<<20))
	if resp.StatusCode == http.StatusUnprocessableEntity && allowEmptyInit && isGitHubEmptyRepoError(raw) {
		if initErr := initEmptyBackupRepo(ctx, client, apiBase, repo, pat); initErr != nil {
			return 0, "", fmt.Errorf("检测到空仓库且自动初始化 BACKUPS.md 失败: %w", initErr)
		}
		return createGitHubReleaseWithRetry(ctx, client, apiBase, repo, pat, tag, body, false)
	}
	if resp.StatusCode >= 300 {
		return 0, "", formatGitHubAPIError("创建 GitHub Release", resp.StatusCode, raw)
	}
	var out struct {
		ID        int64  `json:"id"`
		UploadURL string `json:"upload_url"`
	}
	if err := json.Unmarshal(raw, &out); err != nil {
		return 0, "", err
	}
	uploadBase := strings.SplitN(out.UploadURL, "{", 2)[0]
	return out.ID, uploadBase, nil
}

func isGitHubEmptyRepoError(raw []byte) bool {
	lower := strings.ToLower(string(raw))
	return strings.Contains(lower, "empty") ||
		strings.Contains(lower, "no commits") ||
		strings.Contains(lower, "reference does not exist") ||
		strings.Contains(lower, "published releases must have a valid tag")
}

func initEmptyBackupRepo(ctx context.Context, client *http.Client, apiBase, repo, pat string) error {
	contentsURL := fmt.Sprintf("%s/repos/%s/contents/BACKUPS.md", apiBase, repo)
	initContent := "# VPS Hub Encrypted Backups Ledger\n\n> Initialized automatically by VPS Hub for encrypted backups.\n"
	putBody, _ := json.Marshal(map[string]any{
		"message": "chore(backup): initialize repository with BACKUPS.md",
		"content": base64.StdEncoding.EncodeToString([]byte(initContent)),
	})
	req, err := http.NewRequestWithContext(ctx, http.MethodPut, contentsURL, bytes.NewReader(putBody))
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+pat)
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "VPS-Hub/1.0")

	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		return formatGitHubAPIError("初始化空仓库 BACKUPS.md", resp.StatusCode, b)
	}
	return nil
}

func formatGitHubAPIError(action string, status int, rawBody []byte) error {
	bodyStr := strings.TrimSpace(string(rawBody))
	switch status {
	case http.StatusUnauthorized:
		return fmt.Errorf("%s失败 (HTTP 401): GitHub PAT 无效、格式错误或已过期。原始信息: %s", action, bodyStr)
	case http.StatusForbidden:
		if strings.Contains(bodyStr, "Resource not accessible by personal access token") {
			return fmt.Errorf("%s失败 (HTTP 403): Fine-grained PAT 权限不足。请前往 GitHub PAT 设置确认：①「Repository access」已选中目标备份仓库；②「Repository permissions -> Contents」已设为「Read and write」。原始信息: %s", action, bodyStr)
		}
	case http.StatusNotFound:
		return fmt.Errorf("%s失败 (HTTP 404): 未找到目标仓库或 PAT 未获授权访问该私有仓库（请核对 owner/repo 拼写及 PAT Repository access）。原始信息: %s", action, bodyStr)
	}
	return fmt.Errorf("%s失败 (HTTP %d): %s", action, status, bodyStr)
}

func uploadReleaseAsset(ctx context.Context, client *http.Client, uploadBase, pat, filename string, data []byte) error {
	target := uploadBase + "?name=" + filename
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, target, bytes.NewReader(data))
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+pat)
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("Content-Type", "application/octet-stream")
	req.Header.Set("User-Agent", "VPS-Hub/1.0")

	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 {
		raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		return formatGitHubAPIError("上传 Release 资产", resp.StatusCode, raw)
	}
	return nil
}

func listGitHubBackupReleases(ctx context.Context, client *http.Client, apiBase, repo, pat string) ([]GitHubReleaseEntry, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, fmt.Sprintf("%s/repos/%s/releases?per_page=50", apiBase, repo), nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+pat)
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("User-Agent", "VPS-Hub/1.0")

	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if resp.StatusCode >= 300 {
		return nil, formatGitHubAPIError("读取 GitHub Releases", resp.StatusCode, raw)
	}

	var rels []struct {
		ID          int64     `json:"id"`
		TagName     string    `json:"tag_name"`
		Name        string    `json:"name"`
		Body        string    `json:"body"`
		PublishedAt time.Time `json:"published_at"`
		Assets      []struct {
			ID                 int64  `json:"id"`
			Name               string `json:"name"`
			Size               int64  `json:"size"`
			BrowserDownloadURL string `json:"browser_download_url"`
		} `json:"assets"`
	}
	if err := json.Unmarshal(raw, &rels); err != nil {
		return nil, err
	}

	var entries []GitHubReleaseEntry
	for _, r := range rels {
		if !strings.HasPrefix(r.TagName, "backup-") {
			continue
		}
		ent := GitHubReleaseEntry{
			ID:          r.ID,
			TagName:     r.TagName,
			Name:        r.Name,
			Body:        r.Body,
			PublishedAt: r.PublishedAt,
		}
		for _, a := range r.Assets {
			if strings.HasSuffix(a.Name, ".enc") {
				ent.AssetID = a.ID
				ent.AssetName = a.Name
				ent.SizeBytes = a.Size
				ent.DownloadURL = a.BrowserDownloadURL
				break
			}
		}
		entries = append(entries, ent)
	}
	sort.Slice(entries, func(i, j int) bool {
		return entries[i].PublishedAt.After(entries[j].PublishedAt)
	})
	return entries, nil
}

func pruneOldGitHubBackups(ctx context.Context, client *http.Client, apiBase, repo, pat string, keepCount int) ([]GitHubReleaseEntry, error) {
	entries, err := listGitHubBackupReleases(ctx, client, apiBase, repo, pat)
	if err != nil {
		return nil, err
	}
	if len(entries) <= keepCount {
		return entries, nil
	}
	for _, old := range entries[keepCount:] {
		if err := deleteGitHubRelease(ctx, client, apiBase, repo, pat, old.ID, old.TagName); err != nil {
			return entries[:keepCount], err
		}
	}
	return entries[:keepCount], nil
}

func deleteGitHubRelease(ctx context.Context, client *http.Client, apiBase, repo, pat string, releaseID int64, tag string) error {
	req, err := http.NewRequestWithContext(ctx, http.MethodDelete, fmt.Sprintf("%s/repos/%s/releases/%d", apiBase, repo, releaseID), nil)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+pat)
	req.Header.Set("User-Agent", "VPS-Hub/1.0")
	resp, err := client.Do(req)
	if err == nil {
		_ = resp.Body.Close()
	}

	tagReq, tErr := http.NewRequestWithContext(ctx, http.MethodDelete, fmt.Sprintf("%s/repos/%s/git/refs/tags/%s", apiBase, repo, tag), nil)
	if tErr == nil {
		tagReq.Header.Set("Authorization", "Bearer "+pat)
		tagReq.Header.Set("User-Agent", "VPS-Hub/1.0")
		tResp, dErr := client.Do(tagReq)
		if dErr == nil {
			_ = tResp.Body.Close()
		}
	}
	return err
}

func updateSanitizedBackupsMD(ctx context.Context, client *http.Client, apiBase, repo, pat string, entries []GitHubReleaseEntry) error {
	contentsURL := fmt.Sprintf("%s/repos/%s/contents/BACKUPS.md", apiBase, repo)

	existingSHA := ""
	getReq, err := http.NewRequestWithContext(ctx, http.MethodGet, contentsURL, nil)
	if err == nil {
		getReq.Header.Set("Authorization", "Bearer "+pat)
		getReq.Header.Set("Accept", "application/vnd.github+json")
		getReq.Header.Set("User-Agent", "VPS-Hub/1.0")
		if getResp, gErr := client.Do(getReq); gErr == nil {
			if getResp.StatusCode == http.StatusOK {
				var cur struct {
					SHA string `json:"sha"`
				}
				_ = json.NewDecoder(getResp.Body).Decode(&cur)
				existingSHA = cur.SHA
			}
			_ = getResp.Body.Close()
		}
	}

	var md strings.Builder
	md.WriteString("# VPS Hub Encrypted Backups Ledger\n\n")
	md.WriteString("> 本台账由 VPS Hub 自动维护，所有归档均使用 Argon2id + AES-256-GCM 端到端加密。本文件不含任何密码、PAT、DSN 或加密口令。\n\n")
	md.WriteString("| Tag | 时间 (UTC) | 大小 | 说明 |\n")
	md.WriteString("| :--- | :--- | :--- | :--- |\n")
	for _, e := range entries {
		summary := strings.ReplaceAll(strings.TrimSpace(e.Body), "\n", " · ")
		if summary == "" {
			summary = "Encrypted Snapshot"
		}
		md.WriteString(fmt.Sprintf("| `%s` | %s | %s | %s |\n",
			e.TagName, e.PublishedAt.UTC().Format("2006-01-02 15:04:05"), formatHumanBytes(e.SizeBytes), summary))
	}
	md.WriteString("\n## 裸机离线恢复指引\n\n```bash\n# 下载对应 Release 的 <tag>.enc 后执行：\nvps-hub restore --file <tag>.enc\n```\n")

	putBody := map[string]any{
		"message": "chore(backup): update BACKUPS.md ledger",
		"content": base64.StdEncoding.EncodeToString([]byte(md.String())),
	}
	if existingSHA != "" {
		putBody["sha"] = existingSHA
	}
	rawPut, _ := json.Marshal(putBody)

	putReq, err := http.NewRequestWithContext(ctx, http.MethodPut, contentsURL, bytes.NewReader(rawPut))
	if err != nil {
		return err
	}
	putReq.Header.Set("Authorization", "Bearer "+pat)
	putReq.Header.Set("Accept", "application/vnd.github+json")
	putReq.Header.Set("Content-Type", "application/json")
	putReq.Header.Set("User-Agent", "VPS-Hub/1.0")

	putResp, err := client.Do(putReq)
	if err != nil {
		return err
	}
	defer putResp.Body.Close()
	if putResp.StatusCode >= 300 {
		b, _ := io.ReadAll(io.LimitReader(putResp.Body, 1<<20))
		return formatGitHubAPIError("更新 BACKUPS.md", putResp.StatusCode, b)
	}
	return nil
}

func buildSanitizedReleaseBody(m Manifest, sizeBytes int64, sha256Hex string) string {
	return fmt.Sprintf("Host=%s | Arch=%s | Modules=%s | Size=%s | Teldrive=%v | PGDump=%v | SHA256=%s",
		m.Hostname, m.Arch, FormatModulesSummaryCN(m.Modules), formatHumanBytes(sizeBytes), m.HasTeldrive, m.HasPGDump, sha256Hex)
}

func sendBackupSuccessMail(ctx context.Context, store *db.Store, packRes *PackResult, duration string, keepCount int) {
	smtpCfg, err := notify.LoadSMTPConfig(store)
	if err != nil || !smtpCfg.Enabled {
		return
	}
	var items []notify.BackupSizeItem
	for _, it := range packRes.Manifest.Items {
		items = append(items, notify.BackupSizeItem{
			Name: it.Name,
			Size: formatHumanBytes(it.SizeBytes),
		})
	}
	html := notify.RenderBackupSuccessEmail(packRes.Manifest.Tag, items, duration, packRes.ArchiveSHA256, keepCount)
	_ = notify.Send(ctx, smtpCfg, notify.Message{
		Subject:  fmt.Sprintf("[VPS Hub] 加密备份成功: %s", packRes.Manifest.Tag),
		HTMLBody: html,
	})
}

func sendBackupFailureMail(ctx context.Context, store *db.Store, tag, stage, cleanErr string) {
	smtpCfg, err := notify.LoadSMTPConfig(store)
	if err != nil || !smtpCfg.Enabled {
		return
	}
	tips := troubleshootingTipsForStage(stage)
	html := notify.RenderBackupFailureEmail(tag, stage, cleanErr, tips)
	_ = notify.Send(ctx, smtpCfg, notify.Message{
		Subject:  fmt.Sprintf("[VPS Hub] 加密备份失败 (%s): %s", stage, tag),
		HTMLBody: html,
	})
}

func troubleshootingTipsForStage(stage string) []string {
	switch stage {
	case "pg_dump":
		return []string{
			"检查外部 PostgreSQL 服务器白名单与网络连通性",
			"确认系统已安装匹配 PostgreSQL 主版本的 postgresql-client (pg_dump)",
			"在「软件商店 -> Teldrive 向导」重新测试 PostgreSQL DSN 连通性",
		}
	case "github_release", "github_upload", "backups_md":
		return []string{
			"检查 Fine-grained PAT 是否具备目标私有仓库 Contents: Read & Write 权限",
			"确认仓库 owner/repo 名称拼写正确且 PAT 未过期",
			"检查 VPS 到 api.github.com / uploads.github.com 的出站网络连接",
		}
	case "sqlite_vacuum":
		return []string{
			"检查 /tmp 或磁盘剩余空间是否充足",
			"确认 /etc/vps-hub/vps-hub.db 文件权限与完整性",
		}
	default:
		return []string{
			"检查备份配置中的仓库名、PAT 与加密口令是否完整",
			"查看控制面板审计日志或系统 journalctl -u vps-hub 获取上下文",
		}
	}
}

func getBackupRecordByID(store *db.Store, id int64) (*BackupRecord, error) {
	var r BackupRecord
	err := store.DB().QueryRow(`
		SELECT id, tag, trigger_type, status, failed_stage, size_bytes, sha256,
		       arch, manifest_json, duration_ms, error_log, created_at
		FROM backup_records WHERE id = ?
	`, id).Scan(&r.ID, &r.Tag, &r.TriggerType, &r.Status, &r.FailedStage,
		&r.SizeBytes, &r.SHA256, &r.Arch, &r.ManifestJSON, &r.DurationMs, &r.ErrorLog, &r.CreatedAt)
	if err != nil {
		return nil, err
	}
	return &r, nil
}

func formatHumanBytes(n int64) string {
	if n < 1024 {
		return fmt.Sprintf("%d B", n)
	}
	kb := float64(n) / 1024
	if kb < 1024 {
		return fmt.Sprintf("%.1f KB", kb)
	}
	mb := kb / 1024
	if mb < 1024 {
		return fmt.Sprintf("%.2f MB", mb)
	}
	return fmt.Sprintf("%.2f GB", mb/1024)
}
