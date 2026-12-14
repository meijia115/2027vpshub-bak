package webmgr

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func buildMultipartFileHeader(t *testing.T, fieldName, fileName string, body []byte) *multipart.FileHeader {
	t.Helper()
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	fw, err := mw.CreateFormFile(fieldName, fileName)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := fw.Write(body); err != nil {
		t.Fatal(err)
	}
	if err := mw.Close(); err != nil {
		t.Fatal(err)
	}

	req := httptest.NewRequest(http.MethodPost, "/upload", &buf)
	req.Header.Set("Content-Type", mw.FormDataContentType())
	if err := req.ParseMultipartForm(16 << 20); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = req.MultipartForm.RemoveAll() })
	headers := req.MultipartForm.File[fieldName]
	if len(headers) != 1 {
		t.Fatalf("expected 1 multipart file header, got %d", len(headers))
	}
	return headers[0]
}

func makeTestZip(t *testing.T, entries []struct {
	name string
	body string
	mode os.FileMode
}) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for _, e := range entries {
		hdr := &zip.FileHeader{Name: e.name, Method: zip.Deflate}
		if e.mode != 0 {
			hdr.SetMode(e.mode)
		}
		w, err := zw.CreateHeader(hdr)
		if err != nil {
			t.Fatal(err)
		}
		if e.body != "" {
			if _, err := w.Write([]byte(e.body)); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func makeTestTarGz(t *testing.T, entries []struct {
	name     string
	body     string
	typeflag byte
	linkname string
}) []byte {
	t.Helper()
	var buf bytes.Buffer
	gw := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gw)
	for _, e := range entries {
		tf := e.typeflag
		if tf == 0 {
			tf = tar.TypeReg
		}
		hdr := &tar.Header{
			Name:     e.name,
			Mode:     0644,
			Size:     int64(len(e.body)),
			Typeflag: tf,
			Linkname: e.linkname,
		}
		if tf == tar.TypeDir {
			hdr.Mode = 0755
			hdr.Size = 0
		}
		if err := tw.WriteHeader(hdr); err != nil {
			t.Fatal(err)
		}
		if tf == tar.TypeReg && len(e.body) > 0 {
			if _, err := tw.Write([]byte(e.body)); err != nil {
				t.Fatal(err)
			}
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := gw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func TestHandleSiteUploadZipStripTopDirListAndDelete(t *testing.T) {
	store, _ := newTestStore(t)
	root := filepath.Join(t.TempDir(), "blog.example.com")
	res, err := store.DB().Exec(`INSERT INTO sites (domain, site_type, root_path, enabled) VALUES ('blog.example.com', 'static', ?, 1)`, root)
	if err != nil {
		t.Fatal(err)
	}
	siteID, err := res.LastInsertId()
	if err != nil {
		t.Fatal(err)
	}

	zipBytes := makeTestZip(t, []struct {
		name string
		body string
		mode os.FileMode
	}{
		{name: "dist/index.html", body: "<h1>hello</h1>"},
		{name: "dist/assets/app.css", body: "body{margin:0}"},
	})
	fh := buildMultipartFileHeader(t, "files", "site-bundle.zip", zipBytes)

	out, err := HandleSiteUpload(store, siteID, []*multipart.FileHeader{fh}, SiteUploadOptions{
		StripTopDir: true,
	})
	if err != nil {
		t.Fatalf("HandleSiteUpload zip failed: %v", err)
	}
	if out.FileCount != 2 {
		t.Fatalf("expected 2 extracted files, got %d", out.FileCount)
	}

	indexGot, err := os.ReadFile(filepath.Join(root, "index.html"))
	if err != nil || string(indexGot) != "<h1>hello</h1>" {
		t.Fatalf("expected stripped top dir index.html, got %q (err=%v)", string(indexGot), err)
	}
	cssGot, err := os.ReadFile(filepath.Join(root, "assets", "app.css"))
	if err != nil || string(cssGot) != "body{margin:0}" {
		t.Fatalf("expected stripped top dir assets/app.css, got %q (err=%v)", string(cssGot), err)
	}

	// List root entries
	gotRoot, sub, entries, err := ListSiteFiles(store, siteID, "")
	if err != nil {
		t.Fatalf("ListSiteFiles failed: %v", err)
	}
	if gotRoot != root || sub != "" || len(entries) != 2 {
		t.Fatalf("unexpected ListSiteFiles result: root=%q sub=%q entries=%+v", gotRoot, sub, entries)
	}

	// Refuse deleting root itself or traversal path
	if err := DeleteSiteFile(store, siteID, ""); err == nil || !strings.Contains(err.Error(), "根目录") {
		t.Fatalf("expected error deleting root dir, got: %v", err)
	}
	if err := DeleteSiteFile(store, siteID, "../escape"); err == nil {
		t.Fatal("expected error on traversal delete")
	}

	// Delete file & verify removed
	if err := DeleteSiteFile(store, siteID, "assets/app.css"); err != nil {
		t.Fatalf("DeleteSiteFile failed: %v", err)
	}
	if _, err := os.Stat(filepath.Join(root, "assets", "app.css")); !os.IsNotExist(err) {
		t.Fatalf("expected assets/app.css to be deleted")
	}
}

func TestHandleSiteUploadTarGzCleanBeforeExtract(t *testing.T) {
	store, _ := newTestStore(t)
	root := filepath.Join(t.TempDir(), "shop.example.com")
	if err := os.MkdirAll(root, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "stale.txt"), []byte("old"), 0644); err != nil {
		t.Fatal(err)
	}

	res, err := store.DB().Exec(`INSERT INTO sites (domain, site_type, root_path, enabled) VALUES ('shop.example.com', 'php', ?, 1)`, root)
	if err != nil {
		t.Fatal(err)
	}
	siteID, _ := res.LastInsertId()

	tgzBytes := makeTestTarGz(t, []struct {
		name     string
		body     string
		typeflag byte
		linkname string
	}{
		{name: "release-v2/index.php", body: "<?php echo 'ok';", typeflag: tar.TypeReg},
	})
	fh := buildMultipartFileHeader(t, "files", "release.tar.gz", tgzBytes)

	out, err := HandleSiteUpload(store, siteID, []*multipart.FileHeader{fh}, SiteUploadOptions{
		StripTopDir:        true,
		CleanBeforeExtract: true,
	})
	if err != nil {
		t.Fatalf("HandleSiteUpload tar.gz failed: %v", err)
	}
	if out.FileCount != 1 {
		t.Fatalf("expected 1 extracted file, got %d", out.FileCount)
	}
	if _, err := os.Stat(filepath.Join(root, "stale.txt")); !os.IsNotExist(err) {
		t.Fatalf("expected stale.txt removed when CleanBeforeExtract=true")
	}
	got, err := os.ReadFile(filepath.Join(root, "index.php"))
	if err != nil || string(got) != "<?php echo 'ok';" {
		t.Fatalf("expected index.php extracted, got %q (err=%v)", string(got), err)
	}
}

func TestHandleSiteUploadRejectsZipSlipTarSlipAndSymlink(t *testing.T) {
	store, _ := newTestStore(t)
	root := filepath.Join(t.TempDir(), "sec.example.com")
	res, err := store.DB().Exec(`INSERT INTO sites (domain, site_type, root_path, enabled) VALUES ('sec.example.com', 'static', ?, 1)`, root)
	if err != nil {
		t.Fatal(err)
	}
	siteID, _ := res.LastInsertId()

	// 1. Zip-Slip
	badZip := makeTestZip(t, []struct {
		name string
		body string
		mode os.FileMode
	}{
		{name: "../../evil.txt", body: "pwn"},
	})
	fhZip := buildMultipartFileHeader(t, "files", "evil.zip", badZip)
	if _, err := HandleSiteUpload(store, siteID, []*multipart.FileHeader{fhZip}, SiteUploadOptions{}); err == nil {
		t.Fatal("expected Zip-Slip archive to be rejected")
	}

	// 2. Zip symlink
	symlinkZip := makeTestZip(t, []struct {
		name string
		body string
		mode os.FileMode
	}{
		{name: "link", body: "/etc/passwd", mode: os.ModeSymlink | 0777},
	})
	fhSymZip := buildMultipartFileHeader(t, "files", "sym.zip", symlinkZip)
	if _, err := HandleSiteUpload(store, siteID, []*multipart.FileHeader{fhSymZip}, SiteUploadOptions{}); err == nil {
		t.Fatal("expected symlink inside zip to be rejected")
	}

	// 3. Tar-Slip
	badTar := makeTestTarGz(t, []struct {
		name     string
		body     string
		typeflag byte
		linkname string
	}{
		{name: "../outside.txt", body: "pwn", typeflag: tar.TypeReg},
	})
	fhBadTar := buildMultipartFileHeader(t, "files", "bad.tgz", badTar)
	if _, err := HandleSiteUpload(store, siteID, []*multipart.FileHeader{fhBadTar}, SiteUploadOptions{}); err == nil {
		t.Fatal("expected Tar-Slip archive to be rejected")
	}

	// 4. Tar symlink
	symTar := makeTestTarGz(t, []struct {
		name     string
		body     string
		typeflag byte
		linkname string
	}{
		{name: "etc-link", typeflag: tar.TypeSymlink, linkname: "/etc/passwd"},
	})
	fhSymTar := buildMultipartFileHeader(t, "files", "sym.tar.gz", symTar)
	if _, err := HandleSiteUpload(store, siteID, []*multipart.FileHeader{fhSymTar}, SiteUploadOptions{}); err == nil {
		t.Fatal("expected symlink inside tar.gz to be rejected")
	}
}
