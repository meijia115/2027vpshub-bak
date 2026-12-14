package notify

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"mime"
	"net"
	"net/smtp"
	"strconv"
	"strings"
	"time"

	"github.com/meijia115/2027vpshub/internal/config"
	"github.com/meijia115/2027vpshub/internal/db"
)

// SMTPConfig holds decrypted SMTP delivery settings.
type SMTPConfig struct {
	Enabled  bool   `json:"enabled"`
	Host     string `json:"host"`
	Port     int    `json:"port"`
	Username string `json:"username"`
	Password string `json:"password,omitempty"`
	From     string `json:"from"`
	To       string `json:"to"`
	TLSMode  string `json:"tls_mode"` // "tls", "starttls", "none"
}

// InlineImage defines a CID-embedded image attachment for HTML emails.
type InlineImage struct {
	CID         string
	Filename    string
	ContentType string
	Data        []byte
}

// Message represents an outbound HTML email with optional inline CID images.
type Message struct {
	To           string
	Subject      string
	HTMLBody     string
	InlineImages []InlineImage
}

// LoadSMTPConfig loads SMTP configuration from SQLite settings.
func LoadSMTPConfig(store *db.Store) (SMTPConfig, error) {
	var cfg SMTPConfig
	enabledStr, err := store.GetSettingOrDefault(config.SettingSMTPEnabled, "false")
	if err != nil {
		return cfg, err
	}
	cfg.Enabled = enabledStr == "true" || enabledStr == "1"
	cfg.Host, err = store.GetSettingOrDefault(config.SettingSMTPHost, "")
	if err != nil {
		return cfg, err
	}
	portStr, err := store.GetSettingOrDefault(config.SettingSMTPPort, "587")
	if err != nil {
		return cfg, err
	}
	port, pErr := strconv.Atoi(portStr)
	if pErr != nil || port <= 0 {
		port = 587
	}
	cfg.Port = port
	cfg.Username, err = store.GetSettingOrDefault(config.SettingSMTPUser, "")
	if err != nil {
		return cfg, err
	}
	cfg.Password, err = store.GetSettingOrDefault(config.SettingSMTPPass, "")
	if err != nil {
		return cfg, err
	}
	cfg.From, err = store.GetSettingOrDefault(config.SettingSMTPFrom, "")
	if err != nil {
		return cfg, err
	}
	cfg.To, err = store.GetSettingOrDefault(config.SettingSMTPTo, "")
	if err != nil {
		return cfg, err
	}
	cfg.TLSMode, err = store.GetSettingOrDefault(config.SettingSMTPTLSMode, "starttls")
	if err != nil {
		return cfg, err
	}
	return cfg, nil
}

// Send delivers an HTML email using the provided SMTP configuration.
func Send(ctx context.Context, cfg SMTPConfig, msg Message) error {
	if cfg.Host == "" {
		return errors.New("SMTP host is not configured")
	}
	if cfg.Port <= 0 || cfg.Port > 65535 {
		return errors.New("invalid SMTP port")
	}
	recipient := strings.TrimSpace(msg.To)
	if recipient == "" {
		recipient = strings.TrimSpace(cfg.To)
	}
	if recipient == "" {
		return errors.New("recipient email address is empty")
	}
	fromAddr := strings.TrimSpace(cfg.From)
	if fromAddr == "" {
		fromAddr = strings.TrimSpace(cfg.Username)
	}
	if fromAddr == "" {
		return errors.New("sender From address is empty")
	}

	addr := net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port))
	dialer := &net.Dialer{Timeout: 15 * time.Second}
	tlsConfig := &tls.Config{
		ServerName: cfg.Host,
		MinVersion: tls.VersionTLS12,
	}

	var conn net.Conn
	var err error
	mode := strings.ToLower(strings.TrimSpace(cfg.TLSMode))
	if mode == "" {
		mode = "starttls"
	}
	if mode == "tls" {
		tlsDialer := &tls.Dialer{NetDialer: dialer, Config: tlsConfig}
		conn, err = tlsDialer.DialContext(ctx, "tcp", addr)
	} else {
		conn, err = dialer.DialContext(ctx, "tcp", addr)
	}
	if err != nil {
		return fmt.Errorf("connect SMTP %s: %w", addr, err)
	}

	client, err := smtp.NewClient(conn, cfg.Host)
	if err != nil {
		_ = conn.Close()
		return fmt.Errorf("init SMTP client: %w", err)
	}
	defer func() {
		_ = client.Close()
	}()

	if mode == "starttls" {
		if ok, _ := client.Extension("STARTTLS"); !ok {
			return errors.New("SMTP server does not advertise STARTTLS")
		}
		if err := client.StartTLS(tlsConfig); err != nil {
			return fmt.Errorf("SMTP STARTTLS: %w", err)
		}
	}

	if cfg.Username != "" {
		auth := smtp.PlainAuth("", cfg.Username, cfg.Password, cfg.Host)
		if err := client.Auth(auth); err != nil {
			return fmt.Errorf("SMTP auth: %w", err)
		}
	}

	if err := client.Mail(extractBareAddress(fromAddr)); err != nil {
		return fmt.Errorf("SMTP MAIL FROM: %w", err)
	}
	recipients := splitRecipients(recipient)
	for _, rcpt := range recipients {
		if err := client.Rcpt(extractBareAddress(rcpt)); err != nil {
			return fmt.Errorf("SMTP RCPT TO %s: %w", rcpt, err)
		}
	}

	wc, err := client.Data()
	if err != nil {
		return fmt.Errorf("SMTP DATA: %w", err)
	}

	payload, err := buildMIMEMessage(fromAddr, strings.Join(recipients, ", "), msg)
	if err != nil {
		_ = wc.Close()
		return err
	}
	if _, err := wc.Write(payload); err != nil {
		_ = wc.Close()
		return fmt.Errorf("write SMTP message body: %w", err)
	}
	if err := wc.Close(); err != nil {
		return fmt.Errorf("finalize SMTP message: %w", err)
	}
	return client.Quit()
}

func buildMIMEMessage(from, to string, msg Message) ([]byte, error) {
	var buf bytes.Buffer
	buf.WriteString("From: " + sanitizeHeader(from) + "\r\n")
	buf.WriteString("To: " + sanitizeHeader(to) + "\r\n")
	buf.WriteString("Subject: " + mime.QEncoding.Encode("UTF-8", sanitizeHeader(msg.Subject)) + "\r\n")
	buf.WriteString("Date: " + time.Now().UTC().Format(time.RFC1123Z) + "\r\n")
	buf.WriteString("MIME-Version: 1.0\r\n")

	if len(msg.InlineImages) == 0 {
		buf.WriteString("Content-Type: text/html; charset=UTF-8\r\n")
		buf.WriteString("Content-Transfer-Encoding: base64\r\n\r\n")
		writeBase64Lines(&buf, []byte(msg.HTMLBody))
		return buf.Bytes(), nil
	}

	randBytes := make([]byte, 12)
	if _, err := rand.Read(randBytes); err != nil {
		return nil, fmt.Errorf("generate MIME boundary: %w", err)
	}
	boundary := "vpshub_" + hex.EncodeToString(randBytes)

	buf.WriteString(fmt.Sprintf("Content-Type: multipart/related; boundary=%q; type=\"text/html\"\r\n\r\n", boundary))
	buf.WriteString("--" + boundary + "\r\n")
	buf.WriteString("Content-Type: text/html; charset=UTF-8\r\n")
	buf.WriteString("Content-Transfer-Encoding: base64\r\n\r\n")
	writeBase64Lines(&buf, []byte(msg.HTMLBody))

	for _, img := range msg.InlineImages {
		ct := img.ContentType
		if ct == "" {
			ct = "image/png"
		}
		fn := sanitizeHeader(img.Filename)
		if fn == "" {
			fn = "screenshot.png"
		}
		cid := strings.Trim(sanitizeHeader(img.CID), "<>")
		buf.WriteString("--" + boundary + "\r\n")
		buf.WriteString(fmt.Sprintf("Content-Type: %s; name=%q\r\n", ct, fn))
		buf.WriteString("Content-Transfer-Encoding: base64\r\n")
		buf.WriteString(fmt.Sprintf("Content-ID: <%s>\r\n", cid))
		buf.WriteString(fmt.Sprintf("Content-Disposition: inline; filename=%q\r\n\r\n", fn))
		writeBase64Lines(&buf, img.Data)
	}
	buf.WriteString("--" + boundary + "--\r\n")
	return buf.Bytes(), nil
}

func writeBase64Lines(buf *bytes.Buffer, data []byte) {
	encoded := base64.StdEncoding.EncodeToString(data)
	for i := 0; i < len(encoded); i += 76 {
		end := i + 76
		if end > len(encoded) {
			end = len(encoded)
		}
		buf.WriteString(encoded[i:end])
		buf.WriteString("\r\n")
	}
}

func sanitizeHeader(s string) string {
	s = strings.ReplaceAll(s, "\r", "")
	s = strings.ReplaceAll(s, "\n", "")
	return strings.TrimSpace(s)
}

func extractBareAddress(addr string) string {
	start := strings.LastIndexByte(addr, '<')
	end := strings.LastIndexByte(addr, '>')
	if start >= 0 && end > start {
		return strings.TrimSpace(addr[start+1 : end])
	}
	return strings.TrimSpace(addr)
}

func splitRecipients(raw string) []string {
	parts := strings.Split(raw, ",")
	var out []string
	for _, p := range parts {
		t := strings.TrimSpace(p)
		if t != "" {
			out = append(out, t)
		}
	}
	return out
}
