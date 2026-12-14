package appstore

import (
	"archive/tar"
	"archive/zip"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strings"
	"time"

	"github.com/meijia115/2027vpshub/internal/config"
)

// GitHubAsset models a release asset from GitHub Releases API.
type GitHubAsset struct {
	Name               string `json:"name"`
	BrowserDownloadURL string `json:"browser_download_url"`
	Digest             string `json:"digest"`
	Size               int64  `json:"size"`
}

// GitHubRelease models the relevant fields of a GitHub Release API response.
type GitHubRelease struct {
	TagName    string        `json:"tag_name"`
	TarballURL string        `json:"tarball_url"`
	Prerelease bool          `json:"prerelease"`
	Assets     []GitHubAsset `json:"assets"`
}

// ResolvedDownload describes a verified download target for the host architecture.
type ResolvedDownload struct {
	Version        string
	Filename       string
	URL            string
	ExpectedSHA256 string
	ExpectedSHA512 string
	Source         string // "snapshot", "upstream", "custom"
}

var (
	excludeAssetRe = regexp.MustCompile(`(?i)(android|musl|freebsd|darwin|windows|openbsd|netbsd|mips|riscv|s390x|ppc64|386|armv5|armv6|armv7|\.pem$|\.sig$|\.sbom|\.json$|\.jsonl$|\.asc$|\.txt$|\.sha256$|\.sha256sum$|\.sha512$|\.md5$|\.dgst$|\.deb$|\.rpm$|\.apk$|\.pkg\.tar\.zst$|\.minisig$|avx|v3|lite|desktop)`)
	amd64AssetRe   = regexp.MustCompile(`(?i)linux[-_.]?(amd64|x86_64|64)(\.|$)`)
	arm64AssetRe   = regexp.MustCompile(`(?i)linux[-_.]?(arm64|aarch64)([-_.]v8a)?(\.|$)`)
	caddyAMD64Re   = regexp.MustCompile(`(?i)_linux_amd64\.tar\.gz$`)
	caddyARM64Re   = regexp.MustCompile(`(?i)_linux_arm64\.tar\.gz$`)
)

// ApplyGitHubMirror prefixes github.com download URLs with mirrorPrefix when configured.
func ApplyGitHubMirror(rawURL, mirrorPrefix string) string {
	mirror := strings.TrimRight(strings.TrimSpace(mirrorPrefix), "/")
	if mirror == "" {
		return rawURL
	}
	if strings.HasPrefix(rawURL, "https://github.com/") {
		return mirror + "/" + rawURL
	}
	return rawURL
}

// FetchSnapshotManifest downloads and parses deps-manifest.json from the snapshot Release.
func FetchSnapshotManifest(ctx context.Context, client *http.Client, mirrorPrefix string) (*DepsManifest, error) {
	if client == nil {
		client = &http.Client{Timeout: 20 * time.Second}
	}
	rawURL := fmt.Sprintf("https://github.com/%s/releases/download/%s/deps-manifest.json",
		config.DefaultSnapshotRepo, config.DefaultSnapshotTag)
	dlURL := ApplyGitHubMirror(rawURL, mirrorPrefix)

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, dlURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "VPS-Hub/1.0")
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("fetch snapshot manifest: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("snapshot manifest HTTP %d", resp.StatusCode)
	}
	var manifest DepsManifest
	if err := json.NewDecoder(io.LimitReader(resp.Body, 2<<20)).Decode(&manifest); err != nil {
		return nil, fmt.Errorf("decode deps-manifest.json: %w", err)
	}
	return &manifest, nil
}

// ResolveFromSnapshot looks up slug inside manifest for hostArch ("amd64" or "arm64").
func ResolveFromSnapshot(manifest *DepsManifest, slug, hostArch, mirrorPrefix string) (*ResolvedDownload, error) {
	if manifest == nil {
		return nil, errors.New("snapshot manifest is nil")
	}
	for _, pkg := range manifest.Packages {
		if pkg.Slug != slug {
			continue
		}
		var asset *ManifestAsset
		if pkg.Assets.NoArch != nil {
			asset = pkg.Assets.NoArch
		} else if hostArch == "arm64" {
			asset = pkg.Assets.ARM64
		} else {
			asset = pkg.Assets.AMD64
		}
		if asset == nil || asset.Filename == "" {
			return nil, fmt.Errorf("no %s asset for %s in snapshot %s", hostArch, slug, manifest.SnapshotTag)
		}
		rawURL := fmt.Sprintf("https://github.com/%s/releases/download/%s/%s",
			config.DefaultSnapshotRepo, manifest.SnapshotTag, asset.Filename)
		return &ResolvedDownload{
			Version:        pkg.Version,
			Filename:       asset.Filename,
			URL:            ApplyGitHubMirror(rawURL, mirrorPrefix),
			ExpectedSHA256: strings.ToLower(strings.TrimSpace(asset.SHA256)),
			Source:         "snapshot",
		}, nil
	}
	return nil, fmt.Errorf("package %q not found in snapshot manifest", slug)
}

// FetchUpstreamRelease queries GitHub Releases API for repo/tag (empty tag fetches latest).
func FetchUpstreamRelease(ctx context.Context, client *http.Client, repo, tag string) (*GitHubRelease, error) {
	if client == nil {
		client = &http.Client{Timeout: 25 * time.Second}
	}
	var apiURL string
	if tag == "" || tag == "latest" {
		apiURL = fmt.Sprintf("https://api.github.com/repos/%s/releases/latest", repo)
	} else {
		apiURL = fmt.Sprintf("https://api.github.com/repos/%s/releases/tags/%s", repo, tag)
	}

	rel, err := fetchReleaseJSON(ctx, client, apiURL)
	if err != nil && tag != "" && tag != "latest" {
		altTag := "v" + tag
		if strings.HasPrefix(tag, "v") {
			altTag = strings.TrimPrefix(tag, "v")
		}
		altURL := fmt.Sprintf("https://api.github.com/repos/%s/releases/tags/%s", repo, altTag)
		if altRel, altErr := fetchReleaseJSON(ctx, client, altURL); altErr == nil {
			return altRel, nil
		}
	}
	if err != nil {
		return nil, err
	}

	// HyNetworks/hysteria uses app/ prefixed tags for server/client binaries.
	if repo == "HyNetworks/hysteria" && (tag == "" || tag == "latest") && !strings.HasPrefix(rel.TagName, "app/") {
		listURL := fmt.Sprintf("https://api.github.com/repos/%s/releases?per_page=20", repo)
		rels, lErr := fetchReleaseListJSON(ctx, client, listURL)
		if lErr == nil {
			for i := range rels {
				if !rels[i].Prerelease && strings.HasPrefix(rels[i].TagName, "app/") {
					return &rels[i], nil
				}
			}
		}
	}
	return rel, nil
}

// MatchArchAsset selects the best linux/amd64 or linux/arm64 asset matching sync-deps.yml rules.
func MatchArchAsset(assets []GitHubAsset, arch string) (*GitHubAsset, error) {
	return MatchArchAssetForSlug("", assets, arch)
}

// MatchArchAssetForSlug selects the best linux/amd64 or linux/arm64 asset with per-slug enforcement.
func MatchArchAssetForSlug(slug string, assets []GitHubAsset, arch string) (*GitHubAsset, error) {
	var re *regexp.Regexp
	if slug == "caddy" {
		if arch == "arm64" {
			re = caddyARM64Re
		} else {
			re = caddyAMD64Re
		}
	} else if arch == "arm64" {
		re = arm64AssetRe
	} else {
		re = amd64AssetRe
	}

	var matches []GitHubAsset
	for _, a := range assets {
		if excludeAssetRe.MatchString(a.Name) {
			continue
		}
		if re.MatchString(a.Name) {
			matches = append(matches, a)
		}
	}
	if len(matches) == 0 {
		return nil, fmt.Errorf("no matching linux/%s asset found", arch)
	}
	sort.Slice(matches, func(i, j int) bool {
		return len(matches[i].Name) < len(matches[j].Name)
	})
	chosen := matches[0]
	return &chosen, nil
}

// ResolveFromUpstream resolves the download URL and expected SHA-256/SHA-512 from an upstream release.
func ResolveFromUpstream(ctx context.Context, client *http.Client, repo, slug, tag, hostArch, mirrorPrefix string) (*ResolvedDownload, error) {
	if client == nil {
		client = &http.Client{Timeout: 25 * time.Second}
	}
	rel, err := FetchUpstreamRelease(ctx, client, repo, tag)
	if err != nil {
		return nil, err
	}
	if slug == "acme" {
		fn := fmt.Sprintf("acme.sh-%s.tar.gz", rel.TagName)
		rawURL := fmt.Sprintf("https://github.com/%s/archive/refs/tags/%s.tar.gz", repo, rel.TagName)
		dlURL := ApplyGitHubMirror(rawURL, mirrorPrefix)
		if strings.TrimSpace(mirrorPrefix) == "" && rel.TarballURL != "" {
			dlURL = rel.TarballURL
		}
		return &ResolvedDownload{
			Version:  rel.TagName,
			Filename: fn,
			URL:      dlURL,
			Source:   "upstream",
		}, nil
	}

	asset, err := MatchArchAssetForSlug(slug, rel.Assets, hostArch)
	if err != nil {
		return nil, fmt.Errorf("%s (%s): %w", repo, rel.TagName, err)
	}

	exp256, exp512 := resolveUpstreamDigests(ctx, client, rel, *asset, mirrorPrefix)
	return &ResolvedDownload{
		Version:        rel.TagName,
		Filename:       asset.Name,
		URL:            ApplyGitHubMirror(asset.BrowserDownloadURL, mirrorPrefix),
		ExpectedSHA256: exp256,
		ExpectedSHA512: exp512,
		Source:         "upstream",
	}, nil
}

func resolveUpstreamDigests(ctx context.Context, client *http.Client, rel *GitHubRelease, asset GitHubAsset, mirrorPrefix string) (sha256Hex, sha512Hex string) {
	// 1. Prefer GitHub API asset.digest (sha256:<hex>)
	if strings.HasPrefix(asset.Digest, "sha256:") {
		return strings.ToLower(strings.TrimPrefix(asset.Digest, "sha256:")), ""
	}

	// 2. Fallback: <asset>.dgst
	dgstName := asset.Name + ".dgst"
	for _, a := range rel.Assets {
		if a.Name == dgstName {
			if body, err := fetchText(ctx, client, ApplyGitHubMirror(a.BrowserDownloadURL, mirrorPrefix)); err == nil {
				for _, line := range strings.Split(body, "\n") {
					if strings.Contains(line, "SHA2-256") || strings.Contains(line, "SHA256") {
						fields := strings.Fields(line)
						if len(fields) > 0 {
							cand := strings.ToLower(strings.TrimSpace(fields[len(fields)-1]))
							if len(cand) == 64 {
								return cand, ""
							}
						}
					}
				}
			}
		}
	}

	// 3. Fallback: checksums / SHA256SUMS / <asset>.sha256
	for _, a := range rel.Assets {
		lower := strings.ToLower(a.Name)
		if a.Name == asset.Name+".sha256" || strings.Contains(lower, "checksum") || strings.Contains(lower, "sha256") {
			if body, err := fetchText(ctx, client, ApplyGitHubMirror(a.BrowserDownloadURL, mirrorPrefix)); err == nil {
				for _, line := range strings.Split(body, "\n") {
					if strings.Contains(line, asset.Name) {
						fields := strings.Fields(line)
						if len(fields) > 0 {
							cand := strings.ToLower(strings.TrimSpace(fields[0]))
							if len(cand) == 64 {
								return cand, ""
							}
							if len(cand) == 128 {
								return "", cand
							}
						}
					}
				}
			}
		}
	}
	return "", ""
}

// DownloadAndVerifyFile downloads url to destPath while verifying SHA-256 or SHA-512.
func DownloadAndVerifyFile(ctx context.Context, client *http.Client, url, destPath, expectedSHA256, expectedSHA512 string) (string, error) {
	if client == nil {
		client = &http.Client{Timeout: 5 * time.Minute}
	}
	if err := os.MkdirAll(filepath.Dir(destPath), 0755); err != nil {
		return "", err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("User-Agent", "VPS-Hub/1.0")
	resp, err := client.Do(req)
	if err != nil {
		return "", fmt.Errorf("download %s: %w", url, err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("download %s: HTTP %d", url, resp.StatusCode)
	}

	tmpPath := destPath + ".part"
	f, err := os.OpenFile(tmpPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0644)
	if err != nil {
		return "", err
	}
	cleanup := true
	defer func() {
		_ = f.Close()
		if cleanup {
			_ = os.Remove(tmpPath)
		}
	}()

	h256 := sha256.New()
	h512 := sha512.New()
	mw := io.MultiWriter(f, h256, h512)
	if _, err := io.Copy(mw, resp.Body); err != nil {
		return "", fmt.Errorf("stream download %s: %w", url, err)
	}
	if err := f.Close(); err != nil {
		return "", err
	}

	got256 := hex.EncodeToString(h256.Sum(nil))
	got512 := hex.EncodeToString(h512.Sum(nil))

	if expectedSHA256 != "" && !strings.EqualFold(got256, strings.TrimSpace(expectedSHA256)) {
		return "", fmt.Errorf("SHA-256 mismatch: expected %s, got %s", expectedSHA256, got256)
	}
	if expectedSHA512 != "" && !strings.EqualFold(got512, strings.TrimSpace(expectedSHA512)) {
		return "", fmt.Errorf("SHA-512 mismatch: expected %s, got %s", expectedSHA512, got512)
	}

	if err := os.Rename(tmpPath, destPath); err != nil {
		return "", err
	}
	cleanup = false
	return got256, nil
}

// ExtractZipFiles extracts matched base filenames (map[baseName]destPath) safely from a zip archive.
func ExtractZipFiles(zipPath string, targets map[string]string) error {
	zr, err := zip.OpenReader(zipPath)
	if err != nil {
		return fmt.Errorf("open zip %s: %w", zipPath, err)
	}
	defer zr.Close()

	extracted := make(map[string]bool)
	for _, f := range zr.File {
		if f.FileInfo().IsDir() {
			continue
		}
		base := filepath.Base(f.Name)
		dest, ok := targets[base]
		if !ok {
			continue
		}
		if err := os.MkdirAll(filepath.Dir(dest), 0755); err != nil {
			return err
		}
		rc, err := f.Open()
		if err != nil {
			return err
		}
		mode := f.Mode()
		if mode == 0 {
			mode = 0755
		}
		out, err := os.OpenFile(dest, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, mode)
		if err != nil {
			_ = rc.Close()
			return err
		}
		_, copyErr := io.Copy(out, io.LimitReader(rc, 512<<20))
		closeErr := out.Close()
		_ = rc.Close()
		if copyErr != nil {
			return copyErr
		}
		if closeErr != nil {
			return closeErr
		}
		extracted[base] = true
	}
	if len(extracted) == 0 {
		return fmt.Errorf("no expected files found in %s", zipPath)
	}
	return nil
}

// ExtractTarGzBinary extracts a matching binary (or first executable matching binaryName) from a .tar.gz archive.
func ExtractTarGzBinary(tgzPath, binaryName, destPath string) error {
	f, err := os.Open(tgzPath)
	if err != nil {
		return err
	}
	defer f.Close()

	gzr, err := gzip.NewReader(f)
	if err != nil {
		return fmt.Errorf("open gzip %s: %w", tgzPath, err)
	}
	defer gzr.Close()

	tr := tar.NewReader(gzr)
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return fmt.Errorf("read tar %s: %w", tgzPath, err)
		}
		if hdr.Typeflag != tar.TypeReg {
			continue
		}
		if filepath.Base(hdr.Name) != binaryName {
			continue
		}
		if err := os.MkdirAll(filepath.Dir(destPath), 0755); err != nil {
			return err
		}
		out, err := os.OpenFile(destPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0755)
		if err != nil {
			return err
		}
		_, copyErr := io.Copy(out, io.LimitReader(tr, 512<<20))
		closeErr := out.Close()
		if copyErr != nil {
			return copyErr
		}
		return closeErr
	}
	return fmt.Errorf("binary %q not found inside %s", binaryName, tgzPath)
}

// ExtractTarGzToDir unpacks a .tar.gz archive into destDir safely (preventing path traversal).
func ExtractTarGzToDir(tgzPath, destDir string) error {
	f, err := os.Open(tgzPath)
	if err != nil {
		return err
	}
	defer f.Close()

	gzr, err := gzip.NewReader(f)
	if err != nil {
		return err
	}
	defer gzr.Close()

	cleanRoot := filepath.Clean(destDir)
	if err := os.MkdirAll(cleanRoot, 0755); err != nil {
		return err
	}

	tr := tar.NewReader(gzr)
	for {
		hdr, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return err
		}
		target := filepath.Join(cleanRoot, filepath.Clean("/"+hdr.Name))
		if !strings.HasPrefix(target, cleanRoot+string(os.PathSeparator)) && target != cleanRoot {
			return fmt.Errorf("illegal tar path: %s", hdr.Name)
		}
		switch hdr.Typeflag {
		case tar.TypeDir:
			if err := os.MkdirAll(target, 0755); err != nil {
				return err
			}
		case tar.TypeReg:
			if err := os.MkdirAll(filepath.Dir(target), 0755); err != nil {
				return err
			}
			mode := os.FileMode(hdr.Mode) & 0777
			if mode == 0 {
				mode = 0644
			}
			out, err := os.OpenFile(target, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, mode)
			if err != nil {
				return err
			}
			_, copyErr := io.Copy(out, io.LimitReader(tr, 256<<20))
			_ = out.Close()
			if copyErr != nil {
				return copyErr
			}
		}
	}
	return nil
}

func fetchReleaseJSON(ctx context.Context, client *http.Client, apiURL string) (*GitHubRelease, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, apiURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("User-Agent", "VPS-Hub/1.0")
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("github api %s returned HTTP %d", apiURL, resp.StatusCode)
	}
	var rel GitHubRelease
	if err := json.NewDecoder(io.LimitReader(resp.Body, 4<<20)).Decode(&rel); err != nil {
		return nil, err
	}
	return &rel, nil
}

func fetchReleaseListJSON(ctx context.Context, client *http.Client, apiURL string) ([]GitHubRelease, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, apiURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("User-Agent", "VPS-Hub/1.0")
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("github api %s returned HTTP %d", apiURL, resp.StatusCode)
	}
	var rels []GitHubRelease
	if err := json.NewDecoder(io.LimitReader(resp.Body, 8<<20)).Decode(&rels); err != nil {
		return nil, err
	}
	return rels, nil
}

func fetchText(ctx context.Context, client *http.Client, url string) (string, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("User-Agent", "VPS-Hub/1.0")
	resp, err := client.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	return string(b), err
}

func hostGOARCH() string {
	if runtime.GOARCH == "arm64" {
		return "arm64"
	}
	return "amd64"
}
