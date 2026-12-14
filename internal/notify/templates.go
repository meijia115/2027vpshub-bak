package notify

import (
	"fmt"
	"html"
	"strings"
	"time"
)

// BackupSizeItem describes one item inside a backup size breakdown table.
type BackupSizeItem struct {
	Name string
	Size string
}

// RenderTestEmail produces a commercial HTML test notification email.
func RenderTestEmail(hostname, entryURL, version string) string {
	body := fmt.Sprintf(`
		<p style="margin:0 0 14px 0;color:#334155;font-size:14px;line-height:1.6;">
			您的 <strong>VPS Hub</strong> 商业级邮件通知通道已配置完成并验证通过。后续备份状态、保活故障截图、证书过期、节点探活及月度流量预警将统一经此引擎发送。
		</p>
		<table role="presentation" width="100%%" cellpadding="0" cellspacing="0" style="border-collapse:collapse;border:1px solid #E2E8F0;border-radius:8px;overflow:hidden;margin:16px 0;">
			<tr style="background:#F8FAFC;">
				<td style="padding:10px 14px;font-size:13px;color:#64748B;width:140px;border-bottom:1px solid #E2E8F0;">节点主机名</td>
				<td style="padding:10px 14px;font-size:13px;color:#0F172A;font-weight:600;border-bottom:1px solid #E2E8F0;">%s</td>
			</tr>
			<tr>
				<td style="padding:10px 14px;font-size:13px;color:#64748B;border-bottom:1px solid #E2E8F0;">控制台入口</td>
				<td style="padding:10px 14px;font-size:13px;color:#0A7CFF;word-break:break-all;border-bottom:1px solid #E2E8F0;">%s</td>
			</tr>
			<tr style="background:#F8FAFC;">
				<td style="padding:10px 14px;font-size:13px;color:#64748B;">运行版本</td>
				<td style="padding:10px 14px;font-size:13px;color:#0F172A;">%s</td>
			</tr>
		</table>`,
		html.EscapeString(hostname),
		html.EscapeString(entryURL),
		html.EscapeString(version),
	)
	return wrapCommercialEmail("SMTP 邮件通道测试成功", "SYSTEM READY", "#10B981", body)
}

// RenderBackupSuccessEmail builds a green status commercial report for completed backups.
func RenderBackupSuccessEmail(tag string, items []BackupSizeItem, duration, sha256 string, keepCount int) string {
	var rows strings.Builder
	for i, item := range items {
		bg := "#FFFFFF"
		if i%2 == 0 {
			bg = "#F8FAFC"
		}
		rows.WriteString(fmt.Sprintf(
			`<tr style="background:%s;"><td style="padding:9px 12px;font-size:13px;color:#0F172A;border-bottom:1px solid #E2E8F0;">%s</td><td style="padding:9px 12px;font-size:13px;color:#334155;text-align:right;font-family:monospace;border-bottom:1px solid #E2E8F0;">%s</td></tr>`,
			bg, html.EscapeString(item.Name), html.EscapeString(item.Size),
		))
	}
	body := fmt.Sprintf(`
		<p style="margin:0 0 14px 0;color:#334155;font-size:14px;line-height:1.6;">
			本次加密全量备份已成功归档并上传至私有 GitHub Release。
		</p>
		<table role="presentation" width="100%%" cellpadding="0" cellspacing="0" style="border-collapse:collapse;border:1px solid #E2E8F0;margin:14px 0;">
			<tr style="background:#F8FAFC;">
				<td style="padding:9px 12px;font-size:13px;color:#64748B;width:130px;border-bottom:1px solid #E2E8F0;">Release Tag</td>
				<td style="padding:9px 12px;font-size:13px;color:#0F172A;font-weight:600;border-bottom:1px solid #E2E8F0;">%s</td>
			</tr>
			<tr>
				<td style="padding:9px 12px;font-size:13px;color:#64748B;border-bottom:1px solid #E2E8F0;">耗时 / 保留份数</td>
				<td style="padding:9px 12px;font-size:13px;color:#0F172A;border-bottom:1px solid #E2E8F0;">%s · 当前保留 %d 份</td>
			</tr>
			<tr style="background:#F8FAFC;">
				<td style="padding:9px 12px;font-size:13px;color:#64748B;">SHA-256</td>
				<td style="padding:9px 12px;font-size:12px;color:#0F172A;font-family:monospace;word-break:break-all;">%s</td>
			</tr>
		</table>
		<div style="font-size:13px;font-weight:600;color:#0F172A;margin:16px 0 8px 0;">分项大小明细</div>
		<table role="presentation" width="100%%" cellpadding="0" cellspacing="0" style="border-collapse:collapse;border:1px solid #E2E8F0;">
			%s
		</table>`,
		html.EscapeString(tag),
		html.EscapeString(duration),
		keepCount,
		html.EscapeString(sha256),
		rows.String(),
	)
	return wrapCommercialEmail("加密备份成功归档", "BACKUP SUCCESS", "#10B981", body)
}

// RenderBackupFailureEmail builds a red status commercial alert for failed backups.
func RenderBackupFailureEmail(tag, stage, rawError string, tips []string) string {
	var tipsHTML strings.Builder
	for _, tip := range tips {
		tipsHTML.WriteString(fmt.Sprintf(`<li style="margin:4px 0;">%s</li>`, html.EscapeString(tip)))
	}
	body := fmt.Sprintf(`
		<p style="margin:0 0 14px 0;color:#334155;font-size:14px;line-height:1.6;">
			备份任务 <strong>%s</strong> 在阶段 <strong style="color:#DC2626;">%s</strong> 执行失败，请尽快排查。
		</p>
		<div style="font-size:12px;font-weight:600;color:#64748B;margin-bottom:6px;">原始错误日志摘要</div>
		<pre style="margin:0 0 16px 0;padding:12px;background:#0F172A;color:#F8FAFC;border-radius:6px;font-size:12px;line-height:1.5;white-space:pre-wrap;word-break:break-all;">%s</pre>
		<div style="font-size:13px;font-weight:600;color:#0F172A;margin-bottom:6px;">建议排查清单</div>
		<ul style="margin:0;padding-left:18px;color:#334155;font-size:13px;line-height:1.6;">%s</ul>`,
		html.EscapeString(tag),
		html.EscapeString(stage),
		html.EscapeString(rawError),
		tipsHTML.String(),
	)
	return wrapCommercialEmail("加密备份任务失败", "BACKUP FAILED", "#EF4444", body)
}

// RenderKeepaliveFailureEmail builds an alert email embedding a CID screenshot.
func RenderKeepaliveFailureEmail(siteName, loginURL, step, reason, cid string) string {
	imgBlock := ""
	if cid != "" {
		imgBlock = fmt.Sprintf(`<div style="margin-top:16px;"><div style="font-size:12px;font-weight:600;color:#64748B;margin-bottom:6px;">故障现场全页截图</div><img src="cid:%s" alt="Failure Screenshot" style="width:100%%;max-width:552px;border:1px solid #E2E8F0;border-radius:6px;display:block;"/></div>`,
			html.EscapeString(cid))
	}
	body := fmt.Sprintf(`
		<p style="margin:0 0 14px 0;color:#334155;font-size:14px;line-height:1.6;">
			站点保活任务 <strong>%s</strong> 执行异常，已触发告警。
		</p>
		<table role="presentation" width="100%%" cellpadding="0" cellspacing="0" style="border-collapse:collapse;border:1px solid #E2E8F0;">
			<tr style="background:#F8FAFC;">
				<td style="padding:9px 12px;font-size:13px;color:#64748B;width:110px;border-bottom:1px solid #E2E8F0;">目标网址</td>
				<td style="padding:9px 12px;font-size:13px;color:#0A7CFF;word-break:break-all;border-bottom:1px solid #E2E8F0;">%s</td>
			</tr>
			<tr>
				<td style="padding:9px 12px;font-size:13px;color:#64748B;border-bottom:1px solid #E2E8F0;">中断阶段</td>
				<td style="padding:9px 12px;font-size:13px;color:#0F172A;border-bottom:1px solid #E2E8F0;">%s</td>
			</tr>
			<tr style="background:#F8FAFC;">
				<td style="padding:9px 12px;font-size:13px;color:#64748B;">错误原因</td>
				<td style="padding:9px 12px;font-size:13px;color:#DC2626;word-break:break-word;">%s</td>
			</tr>
		</table>
		%s`,
		html.EscapeString(siteName),
		html.EscapeString(loginURL),
		html.EscapeString(step),
		html.EscapeString(reason),
		imgBlock,
	)
	return wrapCommercialEmail("网站保活执行告警", "KEEPALIVE ALERT", "#EF4444", body)
}

// RenderAlertEmail renders a general-purpose warning/critical alert (certs, dae probe, traffic breaker).
func RenderAlertEmail(title, badge, colorHex, summary, detail string) string {
	body := fmt.Sprintf(`
		<p style="margin:0 0 14px 0;color:#334155;font-size:14px;line-height:1.6;">%s</p>
		<pre style="margin:0;padding:12px;background:#F8FAFC;border:1px solid #E2E8F0;color:#0F172A;border-radius:6px;font-size:12px;line-height:1.5;white-space:pre-wrap;word-break:break-word;">%s</pre>`,
		html.EscapeString(summary),
		html.EscapeString(detail),
	)
	return wrapCommercialEmail(title, badge, colorHex, body)
}

func wrapCommercialEmail(title, badgeText, bannerColor, bodyHTML string) string {
	timestamp := time.Now().UTC().Format("2006-01-02 15:04:05 UTC")
	return fmt.Sprintf(`<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width,initial-scale=1.0">
<title>%s</title>
</head>
<body style="margin:0;padding:24px 12px;background-color:#F4F7FB;font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Roboto,'PingFang SC','Microsoft YaHei',sans-serif;">
  <table role="presentation" width="100%%" cellpadding="0" cellspacing="0">
    <tr>
      <td align="center">
        <table role="presentation" width="600" cellpadding="0" cellspacing="0" style="width:100%%;max-width:600px;background:#FFFFFF;border:1px solid #E2E8F0;border-radius:10px;overflow:hidden;">
          <tr>
            <td style="padding:18px 24px;background:#0F172A;color:#FFFFFF;">
              <table role="presentation" width="100%%" cellpadding="0" cellspacing="0">
                <tr>
                  <td style="font-size:16px;font-weight:700;letter-spacing:0.3px;">VPS Hub <span style="color:#38BDF8;font-weight:500;">Control Plane</span></td>
                  <td align="right"><span style="display:inline-block;padding:4px 10px;border-radius:999px;background:%s;color:#FFFFFF;font-size:11px;font-weight:700;">%s</span></td>
                </tr>
              </table>
            </td>
          </tr>
          <tr>
            <td style="padding:24px;">
              <h2 style="margin:0 0 14px 0;font-size:18px;color:#0F172A;">%s</h2>
              %s
            </td>
          </tr>
          <tr>
            <td style="padding:14px 24px;background:#F8FAFC;border-top:1px solid #E2E8F0;font-size:12px;color:#64748B;">
              此邮件由 VPS Hub 自动发出 · 时间：%s
            </td>
          </tr>
        </table>
      </td>
    </tr>
  </table>
</body>
</html>`,
		html.EscapeString(title),
		html.EscapeString(bannerColor),
		html.EscapeString(badgeText),
		html.EscapeString(title),
		bodyHTML,
		timestamp,
	)
}
