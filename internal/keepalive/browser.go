package keepalive

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/go-rod/rod"
	"github.com/go-rod/rod/lib/launcher"
	"github.com/go-rod/stealth"
)

// SOCKS5Bridge exposes a temporary 127.0.0.1 HTTP/CONNECT proxy that forwards traffic
// over an authenticated SOCKS5 upstream so Chromium handles SOCKS5 auth seamlessly.
type SOCKS5Bridge struct {
	listener   net.Listener
	upstream   string
	username   string
	password   string
	httpServer *http.Server
	wg         sync.WaitGroup
}

// StartSOCKS5Bridge starts a local 127.0.0.1 HTTP->SOCKS5 proxy bridge for socks5URL.
func StartSOCKS5Bridge(socks5URL string) (*SOCKS5Bridge, string, error) {
	u, err := url.Parse(strings.TrimSpace(socks5URL))
	if err != nil {
		return nil, "", fmt.Errorf("invalid proxy URL: %w", err)
	}
	if u.Host == "" {
		return nil, "", errors.New("proxy host is empty")
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, "", fmt.Errorf("listen local proxy bridge: %w", err)
	}

	b := &SOCKS5Bridge{
		listener: ln,
		upstream: u.Host,
	}
	if u.User != nil {
		b.username = u.User.Username()
		b.password, _ = u.User.Password()
	}

	b.httpServer = &http.Server{
		Handler:           http.HandlerFunc(b.serveHTTP),
		ReadHeaderTimeout: 15 * time.Second,
	}
	b.wg.Add(1)
	go func() {
		defer b.wg.Done()
		_ = b.httpServer.Serve(ln)
	}()

	return b, "http://" + ln.Addr().String(), nil
}

// Close shuts down the local HTTP->SOCKS5 bridge cleanly.
func (b *SOCKS5Bridge) Close() error {
	if b == nil {
		return nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	_ = b.httpServer.Shutdown(ctx)
	_ = b.listener.Close()
	b.wg.Wait()
	return nil
}

func (b *SOCKS5Bridge) serveHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodConnect {
		b.handleConnect(w, r)
		return
	}
	transport := &http.Transport{
		DialContext: func(ctx context.Context, _, addr string) (net.Conn, error) {
			return b.dialSOCKS5(ctx, addr)
		},
	}
	outReq := r.Clone(r.Context())
	outReq.RequestURI = ""
	resp, err := transport.RoundTrip(outReq)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()
	for k, vals := range resp.Header {
		for _, v := range vals {
			w.Header().Add(k, v)
		}
	}
	w.WriteHeader(resp.StatusCode)
	_, _ = io.Copy(w, resp.Body)
}

func (b *SOCKS5Bridge) handleConnect(w http.ResponseWriter, r *http.Request) {
	upConn, err := b.dialSOCKS5(r.Context(), r.Host)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadGateway)
		return
	}
	hj, ok := w.(http.Hijacker)
	if !ok {
		_ = upConn.Close()
		http.Error(w, "hijacking unsupported", http.StatusInternalServerError)
		return
	}
	clientConn, bufRW, err := hj.Hijack()
	if err != nil {
		_ = upConn.Close()
		return
	}
	_, _ = clientConn.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n"))

	go func() {
		defer upConn.Close()
		defer clientConn.Close()
		if bufRW != nil && bufRW.Reader.Buffered() > 0 {
			_, _ = io.CopyN(upConn, bufRW.Reader, int64(bufRW.Reader.Buffered()))
		}
		_, _ = io.Copy(upConn, clientConn)
	}()
	go func() {
		defer upConn.Close()
		defer clientConn.Close()
		_, _ = io.Copy(clientConn, upConn)
	}()
}

// dialSOCKS5 performs an RFC 1928 + RFC 1929 SOCKS5 handshake to reach targetAddr.
func (b *SOCKS5Bridge) dialSOCKS5(ctx context.Context, targetAddr string) (net.Conn, error) {
	host, portStr, err := net.SplitHostPort(targetAddr)
	if err != nil {
		return nil, fmt.Errorf("split target %q: %w", targetAddr, err)
	}
	portNum, err := strconv.Atoi(portStr)
	if err != nil || portNum <= 0 || portNum > 65535 {
		return nil, fmt.Errorf("invalid target port: %s", portStr)
	}

	d := net.Dialer{Timeout: 15 * time.Second}
	conn, err := d.DialContext(ctx, "tcp", b.upstream)
	if err != nil {
		return nil, fmt.Errorf("dial socks5 upstream %s: %w", b.upstream, err)
	}
	closeOnErr := true
	defer func() {
		if closeOnErr {
			_ = conn.Close()
		}
	}()

	// 1. Greeting: offer no-auth (0x00) and optionally user/pass (0x02)
	methods := []byte{0x05, 0x01, 0x00}
	if b.username != "" || b.password != "" {
		methods = []byte{0x05, 0x02, 0x00, 0x02}
	}
	if _, err := conn.Write(methods); err != nil {
		return nil, err
	}
	var greetResp [2]byte
	if _, err := io.ReadFull(conn, greetResp[:]); err != nil {
		return nil, err
	}
	if greetResp[0] != 0x05 {
		return nil, errors.New("invalid SOCKS5 version response")
	}

	// 2. Username/password subnegotiation (RFC 1929)
	switch greetResp[1] {
	case 0x00:
	case 0x02:
		uBytes := []byte(b.username)
		pBytes := []byte(b.password)
		if len(uBytes) > 255 || len(pBytes) > 255 {
			return nil, errors.New("SOCKS5 credentials too long")
		}
		authReq := make([]byte, 0, 3+len(uBytes)+len(pBytes))
		authReq = append(authReq, 0x01, byte(len(uBytes)))
		authReq = append(authReq, uBytes...)
		authReq = append(authReq, byte(len(pBytes)))
		authReq = append(authReq, pBytes...)
		if _, err := conn.Write(authReq); err != nil {
			return nil, err
		}
		var authResp [2]byte
		if _, err := io.ReadFull(conn, authResp[:]); err != nil {
			return nil, err
		}
		if authResp[1] != 0x00 {
			return nil, errors.New("SOCKS5 authentication failed")
		}
	default:
		return nil, fmt.Errorf("SOCKS5 server rejected auth methods (0x%02x)", greetResp[1])
	}

	// 3. CONNECT request
	req := make([]byte, 0, 7+len(host))
	req = append(req, 0x05, 0x01, 0x00)
	if ip := net.ParseIP(host); ip != nil {
		if v4 := ip.To4(); v4 != nil {
			req = append(req, 0x01)
			req = append(req, v4...)
		} else {
			req = append(req, 0x04)
			req = append(req, ip.To16()...)
		}
	} else {
		if len(host) > 255 {
			return nil, errors.New("SOCKS5 domain name too long")
		}
		req = append(req, 0x03, byte(len(host)))
		req = append(req, []byte(host)...)
	}
	var portBuf [2]byte
	binary.BigEndian.PutUint16(portBuf[:], uint16(portNum))
	req = append(req, portBuf[:]...)
	if _, err := conn.Write(req); err != nil {
		return nil, err
	}

	// 4. Read CONNECT reply
	br := bufio.NewReader(conn)
	var hdr [4]byte
	if _, err := io.ReadFull(br, hdr[:]); err != nil {
		return nil, err
	}
	if hdr[1] != 0x00 {
		return nil, fmt.Errorf("SOCKS5 connect failed (rep=0x%02x)", hdr[1])
	}
	switch hdr[3] {
	case 0x01:
		var skip [6]byte
		_, err = io.ReadFull(br, skip[:])
	case 0x03:
		var l [1]byte
		if _, err = io.ReadFull(br, l[:]); err == nil {
			skip := make([]byte, int(l[0])+2)
			_, err = io.ReadFull(br, skip)
		}
	case 0x04:
		var skip [18]byte
		_, err = io.ReadFull(br, skip[:])
	default:
		return nil, fmt.Errorf("unknown SOCKS5 atyp 0x%02x", hdr[3])
	}
	if err != nil {
		return nil, err
	}

	closeOnErr = false
	return conn, nil
}

// BrowserSession encapsulates a headless Rod browser, optional SOCKS5 bridge, and PGID cleanup.
type BrowserSession struct {
	Browser    *rod.Browser
	Page       *rod.Page
	bridge     *SOCKS5Bridge
	cmd        *exec.Cmd
	pgid       int
	profileDir string
}

// LaunchIsolatedBrowser launches Chromium without Leakless, isolates it in its own Linux process
// group (OOMScoreAdjust=500), wraps optional SOCKS5 auth via local bridge, and binds page to ctx.
func LaunchIsolatedBrowser(ctx context.Context, proxyURL string) (*BrowserSession, error) {
	binPath := findChromiumBinary()
	if binPath == "" {
		return nil, errors.New("未找到宿主机 Chromium，请先前往「软件商店」安装网站保活引擎")
	}

	profileDir, err := os.MkdirTemp("", "vpshub-rod-profile-*")
	if err != nil {
		return nil, fmt.Errorf("create browser profile dir: %w", err)
	}

	var bridge *SOCKS5Bridge
	effectiveProxy := strings.TrimSpace(proxyURL)
	if strings.HasPrefix(strings.ToLower(effectiveProxy), "socks5") {
		bridge, effectiveProxy, err = StartSOCKS5Bridge(effectiveProxy)
		if err != nil {
			_ = os.RemoveAll(profileDir)
			return nil, err
		}
	}

	l := launcher.New().
		Bin(binPath).
		UserDataDir(profileDir).
		Headless(true).
		Leakless(false).
		NoSandbox(true).
		Set("disable-dev-shm-usage").
		Set("disable-gpu").
		Set("disable-background-networking").
		Set("window-size", "1366,900")

	if effectiveProxy != "" {
		l = l.Proxy(effectiveProxy)
	}

	args := l.FormatArgs()
	cmd := exec.CommandContext(ctx, binPath, args...)
	// Put Chromium into its own Linux process group so cleanup kills the entire tree reliably.
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	parser := launcher.NewURLParser()
	cmd.Stderr = parser

	if err := cmd.Start(); err != nil {
		if bridge != nil {
			_ = bridge.Close()
		}
		_ = os.RemoveAll(profileDir)
		return nil, fmt.Errorf("launch chromium: %w", err)
	}

	pid := cmd.Process.Pid
	if pid > 0 {
		// Lower OOM priority for keepalive Chromium so core proxy/panel services stay protected.
		_ = os.WriteFile(fmt.Sprintf("/proc/%d/oom_score_adj", pid), []byte("500"), 0644)
	}

	var rawDebugURL string
	select {
	case rawDebugURL = <-parser.URL:
	case <-time.After(25 * time.Second):
		killProcessGroup(pid)
		_ = cmd.Wait()
		if bridge != nil {
			_ = bridge.Close()
		}
		_ = os.RemoveAll(profileDir)
		return nil, errors.New("timed out waiting for Chromium DevTools URL")
	case <-ctx.Done():
		killProcessGroup(pid)
		_ = cmd.Wait()
		if bridge != nil {
			_ = bridge.Close()
		}
		_ = os.RemoveAll(profileDir)
		return nil, ctx.Err()
	}

	controlURL, err := launcher.ResolveURL(rawDebugURL)
	if err != nil {
		killProcessGroup(pid)
		_ = cmd.Wait()
		if bridge != nil {
			_ = bridge.Close()
		}
		_ = os.RemoveAll(profileDir)
		return nil, fmt.Errorf("resolve chromium DevTools URL: %w", err)
	}

	browser := rod.New().ControlURL(controlURL).Context(ctx)
	if err := browser.Connect(); err != nil {
		killProcessGroup(pid)
		_ = cmd.Wait()
		if bridge != nil {
			_ = bridge.Close()
		}
		_ = os.RemoveAll(profileDir)
		return nil, fmt.Errorf("connect rod browser: %w", err)
	}

	page, err := stealth.Page(browser)
	if err != nil {
		_ = browser.Close()
		killProcessGroup(pid)
		_ = cmd.Wait()
		if bridge != nil {
			_ = bridge.Close()
		}
		_ = os.RemoveAll(profileDir)
		return nil, fmt.Errorf("create stealth page: %w", err)
	}

	// Fix #5: Bind page lifecycle strictly to runCtx
	page = page.Context(ctx)
	_, _ = page.EvalOnNewDocument(CaptchaHookJS)

	return &BrowserSession{
		Browser:    browser,
		Page:       page,
		bridge:     bridge,
		cmd:        cmd,
		pgid:       pid,
		profileDir: profileDir,
	}, nil
}

// Close shuts down the browser, kills the Linux process group, and closes any proxy bridge.
func (bs *BrowserSession) Close() {
	if bs == nil {
		return
	}
	if bs.Page != nil {
		_ = bs.Page.Close()
	}
	if bs.Browser != nil {
		_ = bs.Browser.Close()
	}
	killProcessGroup(bs.pgid)
	if bs.cmd != nil {
		_ = bs.cmd.Wait()
	}
	if bs.profileDir != "" {
		_ = os.RemoveAll(bs.profileDir)
	}
	if bs.bridge != nil {
		_ = bs.bridge.Close()
	}
}

func killProcessGroup(pid int) {
	if pid <= 0 {
		return
	}
	_ = syscall.Kill(-pid, syscall.SIGKILL)
}

func findChromiumBinary() string {
	for _, c := range []string{"/usr/bin/chromium", "/usr/bin/chromium-browser", "/usr/bin/google-chrome", "chromium", "chromium-browser"} {
		if p, err := exec.LookPath(c); err == nil {
			return p
		}
	}
	return ""
}
