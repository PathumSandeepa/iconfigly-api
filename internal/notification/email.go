package notification

import (
	"context"
	"fmt"
	"html"
	"net/smtp"
	"strings"
)

type EmailSender interface {
	Send(ctx context.Context, msg EmailMessage) error
}

// SMTPSender delivers MIME multipart/alternative messages via SMTP (Mailpit-compatible).
type SMTPSender struct {
	addr string
	from string
}

func NewSMTPSender(host string, port int, from string) *SMTPSender {
	if strings.TrimSpace(host) == "" {
		host = "localhost"
	}
	if port <= 0 {
		port = 1025
	}
	if strings.TrimSpace(from) == "" {
		from = "no-reply@iconfigly.local"
	}
	return &SMTPSender{
		addr: fmt.Sprintf("%s:%d", strings.TrimSpace(host), port),
		from: strings.TrimSpace(from),
	}
}

func (s *SMTPSender) Send(ctx context.Context, msg EmailMessage) error {
	if err := ctx.Err(); err != nil {
		return err
	}

	recipients := dedupeStrings(msg.To)
	if len(recipients) == 0 {
		return nil
	}

	subject := sanitizeHeaderValue(msg.Subject)
	boundary := "iconfigly-boundary-7f9a2c"

	var sb strings.Builder
	sb.WriteString(fmt.Sprintf("From: %s\r\n", sanitizeHeaderValue(s.from)))
	sb.WriteString(fmt.Sprintf("To: %s\r\n", strings.Join(recipients, ", ")))
	sb.WriteString(fmt.Sprintf("Subject: %s\r\n", subject))
	sb.WriteString("MIME-Version: 1.0\r\n")
	sb.WriteString(fmt.Sprintf("Content-Type: multipart/alternative; boundary=\"%s\"\r\n\r\n", boundary))

	sb.WriteString(fmt.Sprintf("--%s\r\n", boundary))
	sb.WriteString("Content-Type: text/plain; charset=UTF-8\r\n\r\n")
	sb.WriteString(msg.TextBody)
	sb.WriteString("\r\n\r\n")

	if strings.TrimSpace(msg.HTMLBody) != "" {
		sb.WriteString(fmt.Sprintf("--%s\r\n", boundary))
		sb.WriteString("Content-Type: text/html; charset=UTF-8\r\n\r\n")
		sb.WriteString(msg.HTMLBody)
		sb.WriteString("\r\n\r\n")
	}

	sb.WriteString(fmt.Sprintf("--%s--\r\n", boundary))

	if err := smtp.SendMail(s.addr, nil, s.from, recipients, []byte(sb.String())); err != nil {
		return fmt.Errorf("send smtp email via %s: %w", s.addr, err)
	}
	return nil
}

func sanitizeHeaderValue(v string) string {
	v = strings.ReplaceAll(v, "\r", " ")
	v = strings.ReplaceAll(v, "\n", " ")
	return strings.TrimSpace(v)
}

// ComposeEventEmail renders human-readable text and HTML bodies for an outbox governance event.
func ComposeEventEmail(
	ev *OutboxEvent,
	recipients []string,
	summary renderedEventSummary,
) EmailMessage {
	subject := fmt.Sprintf("[Iconfigly][%s] %s", summary.Severity, summary.Title)

	var text strings.Builder
	text.WriteString(summary.Title + "\n")
	text.WriteString(strings.Repeat("=", len(summary.Title)) + "\n\n")
	text.WriteString(summary.Message + "\n\n")
	text.WriteString(fmt.Sprintf("Event: %s\n", ev.EventType))
	if summary.RiskLevel != "" {
		text.WriteString(fmt.Sprintf("Blast Radius Risk: %s (score %d)\n", summary.RiskLevel, summary.RiskScore))
	}
	if len(summary.AffectedTeamNames) > 0 {
		text.WriteString(fmt.Sprintf("Affected Teams: %s\n", strings.Join(summary.AffectedTeamNames, ", ")))
	}
	if summary.LinkURL != "" {
		text.WriteString(fmt.Sprintf("Details Path: %s\n", summary.LinkURL))
	}

	var htmlBuf strings.Builder
	htmlBuf.WriteString("<html><body style=\"font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', sans-serif; color: #111827;\">")
	htmlBuf.WriteString(fmt.Sprintf("<h2 style=\"margin-bottom:8px;\">%s</h2>", html.EscapeString(summary.Title)))
	htmlBuf.WriteString(fmt.Sprintf("<p style=\"margin-top:0;color:#374151;\">%s</p>", html.EscapeString(summary.Message)))
	htmlBuf.WriteString("<table style=\"border-collapse:collapse;margin-top:12px;\">")
	htmlBuf.WriteString(fmt.Sprintf("<tr><td style=\"padding:4px 12px 4px 0;font-weight:600;\">Event</td><td>%s</td></tr>", html.EscapeString(ev.EventType)))
	htmlBuf.WriteString(fmt.Sprintf("<tr><td style=\"padding:4px 12px 4px 0;font-weight:600;\">Severity</td><td>%s</td></tr>", html.EscapeString(string(summary.Severity))))
	if summary.RiskLevel != "" {
		htmlBuf.WriteString(fmt.Sprintf("<tr><td style=\"padding:4px 12px 4px 0;font-weight:600;\">Blast Radius</td><td>%s (score %d)</td></tr>", html.EscapeString(summary.RiskLevel), summary.RiskScore))
	}
	if len(summary.AffectedTeamNames) > 0 {
		htmlBuf.WriteString(fmt.Sprintf("<tr><td style=\"padding:4px 12px 4px 0;font-weight:600;\">Affected Teams</td><td>%s</td></tr>", html.EscapeString(strings.Join(summary.AffectedTeamNames, ", "))))
	}
	htmlBuf.WriteString("</table>")
	if summary.LinkURL != "" {
		htmlBuf.WriteString(fmt.Sprintf("<p style=\"margin-top:16px;\">Path: <code>%s</code></p>", html.EscapeString(summary.LinkURL)))
	}
	htmlBuf.WriteString("</body></html>")

	return EmailMessage{
		To:       dedupeStrings(recipients),
		Subject:  subject,
		TextBody: text.String(),
		HTMLBody: htmlBuf.String(),
	}
}
