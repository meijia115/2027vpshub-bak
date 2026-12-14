package webmgr

import (
	"archive/tar"
	"archive/zip"
	"compress/gzip"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"mime/multipart"
	"os"
	"os/user"
	"path"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/meijia115/2027vpshub/internal/db"
)

const (
	// MaxSiteUploadBytes caps a single multipart upload request at 128 MiB.
	MaxSiteUploadBytes int64 = 128 << 20
	// MaxSiteExtractBytes caps total uncompressed size per archive extraction at 512 MiB.
	MaxSiteExtractBytes int64 = 512 << 20
	// MaxSiteExtractFiles caps total file/directory entries per archive extraction.
	MaxSiteExtractFiles = 10000
)

// SiteFileEntry represents a file or subdirectory inside a managed site's root_path.
type SiteFileEntry struct {
	Name    string    `json:"name"`
	Path    string    `json:"path"`
	IsDir   bool      `json:"is_dir"`
	Size    int64     `json:"size"`
	ModTime time.Time `json:"mod_time"`
}

// SiteUploadOptions configures archive extraction behavior.
type SiteUploadOptions struct {
	StripTopDir        bool
	CleanBeforeExtract bool
}

// SiteUploadResult summarizes uploaded/extracted files.
type SiteUploadResult struct {
	RootPath   string `json:"root_path"`
	FileCount  int    `json:"file_count"`
	TotalBytes int64  `json:"total_bytes"`
}

func resolveSiteRoot(store *db.Store, siteID int64) (*Site, string, error) {
	site, err := getSiteByID(store, siteID)
	if err != nil {
		return nil, "", err
	}
	if site == nil {
		return nil, "", errors.New("站点不存在")
	}
	if site.SiteType != "static" && site.SiteType != "php" {
		return nil, "", errors.New("仅静态站点或 PHP 站点支持文件管理与程序上传")
	}
	root := strings.TrimSpace(site.RootPath)
	if root == "" {
		root = filepath.Join("/var/www", site.Domain)
	}
	cleanRoot := filepath.Clean(root)
	if err := os.MkdirAll(cleanRoot, 0755); err != nil {
		return nil, "", fmt.Errorf("创建站点根目录失败: %w", err)
	}
	return site, cleanRoot, nil
}

func safeJoinWithinRoot(root, relPath string) (string, string, error) {
	cleanRoot := filepath.Clean(root)
	trimmed := strings.TrimSpace(strings.ReplaceAll(relPath, "\\", "/"))
	if trimmed == "" || trimmed == "." || trimmed == "/" {
		return cleanRoot, "", nil
	}
	if strings.HasPrefix(trimmed, "/") {
		return "", "", fmt.Errorf("禁止使用绝对路径: %s", relPath)
	}
	for _, seg := range strings.Split(trimmed, "/") {
		if seg == ".." {
			return "", "", fmt.Errorf("禁止路径穿越: %s", relPath)
		}
	}
	cleaned := path.Clean(trimmed)
	if cleaned == "." {
		return cleanRoot, "", nil
	}
	if cleaned == ".." || strings.HasPrefix(cleaned, "../") || strings.HasPrefix(cleaned, "/") {
		return "", "", fmt.Errorf("非法相对路径: %s", relPath)
	}
	target := filepath.Join(cleanRoot, filepath.FromSlash(cleaned))
	if target != cleanRoot && !strings.HasPrefix(target, cleanRoot+string(os.PathSeparator)) {
		return "", "", fmt.Errorf("路径越界: %s", relPath)
	}
	return target, cleaned, nil
}

// ListSiteFiles returns entries inside subdir relative to the site's root_path.
func ListSiteFiles(store *db.Store, siteID int64, subdir string) (string, string, []SiteFileEntry, error) {
	_, root, err := resolveSiteRoot(store, siteID)
	if err != nil {
		return "", "", nil, err
	}
	targetDir, cleanSub, err := safeJoinWithinRoot(root, subdir)
	if err != nil {
		return "", "", nil, err
	}
	dirEntries, err := os.ReadDir(targetDir)
	if err != nil {
		return "", "", nil, fmt.Errorf("读取目录失败: %w", err)
	}

	entries := make([]SiteFileEntry, 0, len(dirEntries))
	for _, de := range dirEntries {
		info, iErr := de.Info()
		if iErr != nil {
			continue
		}
		rel := de.Name()
		if cleanSub != "" {
			rel = cleanSub + "/" + de.Name()
		}
		entries = append(entries, SiteFileEntry{
			Name:    de.Name(),
			Path:    rel,
			IsDir:   de.IsDir(),
			Size:    info.Size(),
			ModTime: info.ModTime().UTC(),
		})
	}
	sort.Slice(entries, func(i, j int) bool {
		if entries[i].IsDir != entries[j].IsDir {
			return entries[i].IsDir
		}
		return strings.ToLower(entries[i].Name) < strings.ToLower(entries[j].Name)
	})
	return root, cleanSub, entries, nil
}

// DeleteSiteFile deletes a file or subdirectory inside the site's root_path, refusing to delete root itself.
func DeleteSiteFile(store *db.Store, siteID int64, relPath string) error {
	_, root, err := resolveSiteRoot(store, siteID)
	if err != nil {
		return err
	}
	target, cleanRel, err := safeJoinWithinRoot(root, relPath)
	if err != nil {
		return err
	}
	if cleanRel == "" || target == root {
		return errors.New("禁止删除站点根目录本身")
	}
	if _, err := os.Lstat(target); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return errors.New("目标文件或目录不存在")
		}
		return err
	}
	return os.RemoveAll(target)
}

// HandleSiteUpload processes uploaded archives (.zip / .tar.gz / .tgz) or regular files into site root_path.
func HandleSiteUpload(store *db.Store, siteID int64, files []*multipart.FileHeader, opts SiteUploadOptions) (*SiteUploadResult, error) {
	if len(files) == 0 {
		return nil, errors.New("请选择要上传的文件或压缩包")
	}
	_, root, err := resolveSiteRoot(store, siteID)
	if err != nil {
		return nil, err
	}

	destRoot := root
	var stagingDir string
	if opts.CleanBeforeExtract {
		// Extract and validate all uploaded files in a staging directory BEFORE deleting existing site files.
		stagingDir, err = os.MkdirTemp(filepath.Dir(root), ".vpshub-stage-*")
		if err != nil {
			stagingDir, err = os.MkdirTemp("", "vpshub-stage-*")
			if err != nil {
				return nil, fmt.Errorf("创建临时暂存目录失败: %w", err)
			}
		}
		defer os.RemoveAll(stagingDir)
		destRoot = stagingDir
	}

	res := &SiteUploadResult{RootPath: root}
	for _, fh := range files {
		if fh == nil {
			continue
		}
		name := filepath.Base(strings.ReplaceAll(fh.Filename, "\\", "/"))
		lower := strings.ToLower(name)
		f, err := fh.Open()
		if err != nil {
			return nil, fmt.Errorf("打开上传文件 %s 失败: %w", name, err)
		}

		var procErr error
		switch {
		case strings.HasSuffix(lower, ".zip"):
			procErr = extractUploadedZip(f, fh.Size, destRoot, opts.StripTopDir, res)
		case strings.HasSuffix(lower, ".tar.gz") || strings.HasSuffix(lower, ".tgz"):
			procErr = extractUploadedTarGz(f, destRoot, opts.StripTopDir, res)
		default:
			procErr = saveUploadedRegularFile(f, name, destRoot, res)
		}
		_ = f.Close()
		if procErr != nil {
			return nil, procErr
		}
	}

	if opts.CleanBeforeExtract {
		if err := cleanDirectoryContents(root); err != nil {
			return nil, fmt.Errorf("清空站点旧文件失败: %w", err)
		}
		if err := moveOrCopyDirContents(stagingDir, root); err != nil {
			return nil, fmt.Errorf("部署新站点文件失败: %w", err)
		}
	}
	_, _, _ = FixSiteDirOwnership(root)
	return res, nil
}

func lookupSiteWebOwner() (owner string, uid int, gid int, hasIDs bool) {
	if u, errU := user.Lookup("www-data"); errU == nil {
		if g, errG := user.LookupGroup("www-data"); errG == nil {
			uidVal, err1 := strconv.Atoi(u.Uid)
			gidVal, err2 := strconv.Atoi(g.Gid)
			if err1 == nil && err2 == nil {
				return "www-data:www-data", uidVal, gidVal, true
			}
		}
	}

	u, errU := user.Lookup("nobody")
	if g, errG := user.LookupGroup("nogroup"); errG == nil {
		if errU == nil {
			uidVal, err1 := strconv.Atoi(u.Uid)
			gidVal, err2 := strconv.Atoi(g.Gid)
			if err1 == nil && err2 == nil {
				return "nobody:nogroup", uidVal, gidVal, true
			}
		}
		return "nobody:nogroup", 0, 0, false
	}
	if g, errG := user.LookupGroup("nobody"); errG == nil {
		if errU == nil {
			uidVal, err1 := strconv.Atoi(u.Uid)
			gidVal, err2 := strconv.Atoi(g.Gid)
			if err1 == nil && err2 == nil {
				return "nobody:nobody", uidVal, gidVal, true
			}
		}
	}
	return "nobody:nobody", 0, 0, false
}

// FixSiteDirOwnership sets directory mode 0755, regular file mode 0644, and chowns entries
// to the PHP-FPM runtime user (www-data:www-data or fallback nobody) when running as root.
func FixSiteDirOwnership(rootPath string) (owner string, count int, err error) {
	cleanRoot := filepath.Clean(strings.TrimSpace(rootPath))
	if cleanRoot == "" || cleanRoot == "." || cleanRoot == "/" {
		return "", 0, errors.New("站点目录路径无效")
	}
	owner, uid, gid, hasIDs := lookupSiteWebOwner()
	isRoot := os.Geteuid() == 0

	walkErr := filepath.WalkDir(cleanRoot, func(p string, d fs.DirEntry, wErr error) error {
		if wErr != nil {
			return wErr
		}
		// Skip symlinks to avoid touching files outside the site root.
		if d.Type()&fs.ModeSymlink != 0 {
			return nil
		}
		if d.IsDir() {
			if err := os.Chmod(p, 0755); err != nil {
				return err
			}
			if isRoot && hasIDs {
				if err := os.Chown(p, uid, gid); err != nil {
					return err
				}
			}
			count++
			return nil
		}
		if d.Type().IsRegular() {
			if err := os.Chmod(p, 0644); err != nil {
				return err
			}
			if isRoot && hasIDs {
				if err := os.Chown(p, uid, gid); err != nil {
					return err
				}
			}
			count++
		}
		return nil
	})
	if walkErr != nil {
		return owner, count, fmt.Errorf("修复站点目录权限失败: %w", walkErr)
	}
	return owner, count, nil
}

// FixSitePermissions resolves the site's root directory and repairs its permissions/ownership.
func FixSitePermissions(store *db.Store, siteID int64) (rootPath, owner string, count int, err error) {
	_, root, err := resolveSiteRoot(store, siteID)
	if err != nil {
		return "", "", 0, err
	}
	owner, count, err = FixSiteDirOwnership(root)
	return root, owner, count, err
}

func moveOrCopyDirContents(srcDir, dstDir string) error {
	entries, err := os.ReadDir(srcDir)
	if err != nil {
		return err
	}
	for _, e := range entries {
		src := filepath.Join(srcDir, e.Name())
		dst := filepath.Join(dstDir, e.Name())
		if err := os.Rename(src, dst); err == nil {
			continue
		}
		if err := copyEntryRecursive(src, dst); err != nil {
			return err
		}
	}
	return nil
}

func copyEntryRecursive(src, dst string) error {
	info, err := os.Lstat(src)
	if err != nil {
		return err
	}
	if info.IsDir() {
		if err := os.MkdirAll(dst, info.Mode().Perm()|0755); err != nil {
			return err
		}
		entries, err := os.ReadDir(src)
		if err != nil {
			return err
		}
		for _, e := range entries {
			if err := copyEntryRecursive(filepath.Join(src, e.Name()), filepath.Join(dst, e.Name())); err != nil {
				return err
			}
		}
		return os.Chmod(dst, info.Mode().Perm()|0755)
	}
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()

	mode := info.Mode().Perm() | 0644
	out, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, mode)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		_ = out.Close()
		return err
	}
	if err := out.Close(); err != nil {
		return err
	}
	return os.Chmod(dst, mode)
}

func cleanDirectoryContents(dir string) error {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return err
	}
	for _, e := range entries {
		if err := os.RemoveAll(filepath.Join(dir, e.Name())); err != nil {
			return err
		}
	}
	return nil
}

func normalizeArchiveRelPath(raw string) (string, error) {
	if strings.Contains(raw, "\x00") {
		return "", fmt.Errorf("非法空字节路径: %q", raw)
	}
	s := strings.ReplaceAll(strings.TrimSpace(raw), "\\", "/")
	if strings.HasPrefix(s, "/") {
		return "", fmt.Errorf("压缩包禁止包含绝对路径: %s", raw)
	}
	if len(s) >= 2 && s[1] == ':' {
		return "", fmt.Errorf("压缩包禁止包含盘符路径: %s", raw)
	}
	for _, seg := range strings.Split(s, "/") {
		if seg == ".." {
			return "", fmt.Errorf("压缩包检测到路径穿越 (..): %s", raw)
		}
	}
	cleaned := path.Clean(s)
	if cleaned == "." || cleaned == "" {
		return "", nil
	}
	if cleaned == ".." || strings.HasPrefix(cleaned, "../") || strings.HasPrefix(cleaned, "/") {
		return "", fmt.Errorf("压缩包路径越界: %s", raw)
	}
	return cleaned, nil
}

func detectSingleTopDir(paths []string) string {
	var top string
	hasNested := false
	for _, p := range paths {
		if p == "" || strings.HasPrefix(p, "__MACOSX/") || p == "__MACOSX" {
			continue
		}
		parts := strings.SplitN(p, "/", 2)
		if len(parts) == 1 {
			// A top-level file (without '/') cannot be safely stripped unless we knew it was a dir;
			// wait: tar/zip dir entry without trailing slash after path.Clean has len==1,
			// so check if all entries start with parts[0]+"/" or equal parts[0].
			if top == "" {
				top = parts[0]
			} else if parts[0] != top {
				return ""
			}
		} else {
			hasNested = true
			if top == "" {
				top = parts[0]
			} else if parts[0] != top {
				return ""
			}
		}
	}
	if top != "" && hasNested {
		return top
	}
	return ""
}

func stripTopPrefix(rel, topDir string) string {
	if topDir == "" || rel == "" {
		return rel
	}
	if rel == topDir {
		return ""
	}
	prefix := topDir + "/"
	if strings.HasPrefix(rel, prefix) {
		return strings.TrimPrefix(rel, prefix)
	}
	return rel
}

func extractUploadedZip(ra io.ReaderAt, size int64, destRoot string, stripTopDir bool, res *SiteUploadResult) error {
	zr, err := zip.NewReader(ra, size)
	if err != nil {
		return fmt.Errorf("解析 ZIP 压缩包失败: %w", err)
	}
	if len(zr.File) > MaxSiteExtractFiles {
		return fmt.Errorf("压缩包条目数超过上限 (%d)", MaxSiteExtractFiles)
	}

	normPaths := make([]string, len(zr.File))
	var totalSize uint64
	for i, f := range zr.File {
		if f.Mode()&os.ModeSymlink != 0 {
			return fmt.Errorf("安全拦截：ZIP 压缩包禁止包含符号链接 (%s)", f.Name)
		}
		rel, err := normalizeArchiveRelPath(f.Name)
		if err != nil {
			return err
		}
		normPaths[i] = rel
		if !f.FileInfo().IsDir() {
			totalSize += f.UncompressedSize64
			if totalSize > uint64(MaxSiteExtractBytes) {
				return fmt.Errorf("压缩包解压总大小超过上限 (%d MiB)", MaxSiteExtractBytes>>20)
			}
		}
	}

	topDir := ""
	if stripTopDir {
		topDir = detectSingleTopDir(normPaths)
	}

	var writtenBytes int64
	for i, f := range zr.File {
		rel := normPaths[i]
		if rel == "" || strings.HasPrefix(rel, "__MACOSX/") || rel == "__MACOSX" {
			continue
		}
		rel = stripTopPrefix(rel, topDir)
		if rel == "" {
			continue
		}
		target, _, err := safeJoinWithinRoot(destRoot, rel)
		if err != nil {
			return err
		}
		if f.FileInfo().IsDir() {
			if err := os.MkdirAll(target, 0755); err != nil {
				return err
			}
			_ = os.Chmod(target, 0755)
			continue
		}
		if err := os.MkdirAll(filepath.Dir(target), 0755); err != nil {
			return err
		}
		rc, err := f.Open()
		if err != nil {
			return err
		}
		mode := f.Mode().Perm() | 0644
		out, err := os.OpenFile(target, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, mode)
		if err != nil {
			_ = rc.Close()
			return err
		}
		remain := MaxSiteExtractBytes - writtenBytes
		n, copyErr := io.Copy(out, io.LimitReader(rc, remain+1))
		closeErr := out.Close()
		_ = rc.Close()
		if copyErr != nil {
			return copyErr
		}
		if closeErr != nil {
			return closeErr
		}
		writtenBytes += n
		if writtenBytes > MaxSiteExtractBytes {
			return fmt.Errorf("压缩包实际解压大小超过上限 (%d MiB)", MaxSiteExtractBytes>>20)
		}
		_ = os.Chmod(target, mode)
		res.FileCount++
		res.TotalBytes += n
	}
	return nil
}

func extractUploadedTarGz(r io.Reader, destRoot string, stripTopDir bool, res *SiteUploadResult) error {
	// Spool compressed stream to a temp file so we can validate all entries (including symlinks & Zip-Slip)
	// and compute strip_top_dir BEFORE writing any file into destRoot.
	tmpFile, err := os.CreateTemp("", "vpshub-site-upload-*.tar.gz")
	if err != nil {
		return err
	}
	tmpPath := tmpFile.Name()
	defer os.Remove(tmpPath)

	if _, err := io.Copy(tmpFile, io.LimitReader(r, MaxSiteUploadBytes+1)); err != nil {
		_ = tmpFile.Close()
		return fmt.Errorf("读取 tar.gz 上传流失败: %w", err)
	}
	if _, err := tmpFile.Seek(0, io.SeekStart); err != nil {
		_ = tmpFile.Close()
		return err
	}

	gzr1, err := gzip.NewReader(tmpFile)
	if err != nil {
		_ = tmpFile.Close()
		return fmt.Errorf("解析 gzip 失败: %w", err)
	}
	tr1 := tar.NewReader(gzr1)
	var normPaths []string
	var totalSize int64
	entryCount := 0
	for {
		hdr, err := tr1.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			_ = gzr1.Close()
			_ = tmpFile.Close()
			return fmt.Errorf("读取 tar 头部失败: %w", err)
		}
		if isTarMetaHeader(hdr.Typeflag) {
			continue
		}
		if hdr.Typeflag == tar.TypeSymlink || hdr.Typeflag == tar.TypeLink {
			_ = gzr1.Close()
			_ = tmpFile.Close()
			return fmt.Errorf("安全拦截：tar.gz 压缩包禁止包含符号链接或硬链接 (%s)", hdr.Name)
		}
		if hdr.Typeflag != tar.TypeDir && hdr.Typeflag != tar.TypeReg {
			_ = gzr1.Close()
			_ = tmpFile.Close()
			return fmt.Errorf("安全拦截：tar.gz 包含不支持的特殊文件类型 (%s)", hdr.Name)
		}
		entryCount++
		if entryCount > MaxSiteExtractFiles {
			_ = gzr1.Close()
			_ = tmpFile.Close()
			return fmt.Errorf("压缩包条目数超过上限 (%d)", MaxSiteExtractFiles)
		}
		rel, err := normalizeArchiveRelPath(hdr.Name)
		if err != nil {
			_ = gzr1.Close()
			_ = tmpFile.Close()
			return err
		}
		normPaths = append(normPaths, rel)
		if hdr.Typeflag == tar.TypeReg {
			if hdr.Size < 0 || totalSize+hdr.Size > MaxSiteExtractBytes {
				_ = gzr1.Close()
				_ = tmpFile.Close()
				return fmt.Errorf("压缩包解压总大小超过上限 (%d MiB)", MaxSiteExtractBytes>>20)
			}
			totalSize += hdr.Size
		}
	}
	_ = gzr1.Close()

	topDir := ""
	if stripTopDir {
		topDir = detectSingleTopDir(normPaths)
	}

	if _, err := tmpFile.Seek(0, io.SeekStart); err != nil {
		_ = tmpFile.Close()
		return err
	}
	gzr2, err := gzip.NewReader(tmpFile)
	if err != nil {
		_ = tmpFile.Close()
		return err
	}
	defer gzr2.Close()
	defer tmpFile.Close()

	tr2 := tar.NewReader(gzr2)
	var writtenBytes int64
	for {
		hdr, err := tr2.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return err
		}
		if isTarMetaHeader(hdr.Typeflag) {
			continue
		}
		rel, err := normalizeArchiveRelPath(hdr.Name)
		if err != nil {
			return err
		}
		if rel == "" || strings.HasPrefix(rel, "__MACOSX/") || rel == "__MACOSX" {
			continue
		}
		rel = stripTopPrefix(rel, topDir)
		if rel == "" {
			continue
		}
		target, _, err := safeJoinWithinRoot(destRoot, rel)
		if err != nil {
			return err
		}
		if hdr.Typeflag == tar.TypeDir {
			if err := os.MkdirAll(target, 0755); err != nil {
				return err
			}
			_ = os.Chmod(target, 0755)
			continue
		}
		if err := os.MkdirAll(filepath.Dir(target), 0755); err != nil {
			return err
		}
		mode := os.FileMode(hdr.Mode).Perm() | 0644
		out, err := os.OpenFile(target, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, mode)
		if err != nil {
			return err
		}
		remain := MaxSiteExtractBytes - writtenBytes
		n, copyErr := io.Copy(out, io.LimitReader(tr2, remain+1))
		closeErr := out.Close()
		if copyErr != nil {
			return copyErr
		}
		if closeErr != nil {
			return closeErr
		}
		writtenBytes += n
		if writtenBytes > MaxSiteExtractBytes {
			return fmt.Errorf("压缩包实际解压大小超过上限 (%d MiB)", MaxSiteExtractBytes>>20)
		}
		_ = os.Chmod(target, mode)
		res.FileCount++
		res.TotalBytes += n
	}
	return nil
}

func isTarMetaHeader(flag byte) bool {
	return flag == tar.TypeXHeader || flag == tar.TypeXGlobalHeader ||
		flag == tar.TypeGNULongName || flag == tar.TypeGNULongLink
}

func saveUploadedRegularFile(r io.Reader, filename, destRoot string, res *SiteUploadResult) error {
	cleanName, err := normalizeArchiveRelPath(filename)
	if err != nil {
		return err
	}
	if cleanName == "" {
		return errors.New("无效的文件名")
	}
	target, _, err := safeJoinWithinRoot(destRoot, filepath.Base(cleanName))
	if err != nil {
		return err
	}
	out, err := os.OpenFile(target, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0644)
	if err != nil {
		return fmt.Errorf("写入文件 %s 失败: %w", cleanName, err)
	}
	n, copyErr := io.Copy(out, io.LimitReader(r, MaxSiteUploadBytes+1))
	closeErr := out.Close()
	if copyErr != nil {
		return copyErr
	}
	if closeErr != nil {
		return closeErr
	}
	if n > MaxSiteUploadBytes {
		_ = os.Remove(target)
		return fmt.Errorf("单文件大小超过上限 (%d MiB)", MaxSiteUploadBytes>>20)
	}
	_ = os.Chmod(target, 0644)
	res.FileCount++
	res.TotalBytes += n
	return nil
}
