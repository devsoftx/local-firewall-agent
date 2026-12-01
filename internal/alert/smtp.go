package alert

import (
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"mime"
	"mime/quotedprintable"
	"net"
	"net/smtp"
	"net/textproto"
	"strconv"
	"strings"
	"time"

	"github.com/devsoftx/local-firewall-agent/internal/intel"
)

// SMTPConfig configures an SMTP notifier.
type SMTPConfig struct {
	Name string
	Host string
	Port int
	// StartTLS upgrades a plain connection (port 587); otherwise TLS starts
	// at once (port 465). Either way mail goes only over TLS (SPEC section
	// 9): a server that does not offer STARTTLS is refused.
	StartTLS bool
	// LAN lets the server be on the home network (invariant I4). Its host
	// must be in the dialer's allowlist with LAN set too.
	LAN      bool
	Username string
	Password string // never logged
	From     string
	To       []string
	Timeout  time.Duration // the whole delivery; 0: 30 s
	// Dialer makes the connection: the allowlisted dialer, always
	// (invariant I4).
	Dialer *intel.Dialer
}

// SMTP sends each notification as a plain-text email.
type SMTP struct {
	c SMTPConfig
}

// NewSMTP returns an SMTP notifier.
func NewSMTP(c SMTPConfig) (*SMTP, error) {
	if c.Dialer == nil {
		return nil, errors.New("smtp: no dialer")
	}
	if c.Host == "" || c.Port < 1 || c.Port > 65535 || c.From == "" || len(c.To) == 0 {
		return nil, fmt.Errorf("smtp %s: host, port, from and to are required", c.Name)
	}
	if c.Timeout <= 0 {
		c.Timeout = 30 * time.Second
	}
	return &SMTP{c: c}, nil
}

// Name returns the channel's name.
func (m *SMTP) Name() string { return m.c.Name }

// Notify sends n as one email to every recipient.
func (m *SMTP) Notify(ctx context.Context, n Notification) error {
	msg := composeEmail(m.c.From, m.c.To, n)
	if err := m.send(ctx, msg); err != nil {
		err = fmt.Errorf("smtp %s: %w", m.c.Name, err)
		var te *textproto.Error
		if errors.As(err, &te) && te.Code >= 500 || errors.Is(err, intel.ErrHostNotAllowed) {
			return Permanent(err) // the server refused the message, the login or the sender
		}
		return err
	}
	return nil
}

func (m *SMTP) send(ctx context.Context, msg []byte) error {
	ctx, cancel := context.WithTimeout(ctx, m.c.Timeout)
	defer cancel()
	if m.c.LAN {
		ctx = intel.WithLAN(ctx)
	}
	conn, err := m.c.Dialer.DialContext(ctx, "tcp", net.JoinHostPort(m.c.Host, strconv.Itoa(m.c.Port)))
	if err != nil {
		return err
	}
	defer conn.Close()
	raw := conn // the TLS layer replaces conn; the deadline goes on the socket
	if dl, ok := ctx.Deadline(); ok {
		_ = raw.SetDeadline(dl)
	}
	// Cancellation interrupts whatever read or write is in progress.
	stop := context.AfterFunc(ctx, func() { _ = raw.SetDeadline(time.Unix(1, 0)) })
	defer stop()

	tlsConf := m.c.Dialer.TLSConfig(m.c.Host)
	if !m.c.StartTLS {
		tc := tls.Client(conn, tlsConf)
		if err := tc.HandshakeContext(ctx); err != nil {
			return err
		}
		conn = tc
	}
	c, err := smtp.NewClient(conn, m.c.Host)
	if err != nil {
		return err
	}
	defer c.Close()
	if err := c.Hello("localhost"); err != nil { // nothing about the install
		return err
	}
	if m.c.StartTLS {
		if ok, _ := c.Extension("STARTTLS"); !ok {
			return Permanent(errors.New("the server does not offer STARTTLS; LFA sends mail only over TLS"))
		}
		if err := c.StartTLS(tlsConf); err != nil {
			return err
		}
	}
	if _, ok := c.TLSConnectionState(); !ok {
		return Permanent(errors.New("the connection is not encrypted; LFA sends mail only over TLS"))
	}
	if m.c.Username != "" {
		if ok, _ := c.Extension("AUTH"); !ok {
			return Permanent(errors.New("the server does not offer AUTH, and a username is configured"))
		}
		if err := c.Auth(smtp.PlainAuth("", m.c.Username, m.c.Password, m.c.Host)); err != nil {
			return err
		}
	}
	if err := c.Mail(m.c.From); err != nil {
		return err
	}
	for _, to := range m.c.To {
		if err := c.Rcpt(to); err != nil {
			return err
		}
	}
	w, err := c.Data()
	if err != nil {
		return err
	}
	if _, err := w.Write(msg); err != nil {
		return err
	}
	if err := w.Close(); err != nil {
		return err
	}
	return c.Quit()
}

// composeEmail builds the message: fixed headers, a Subject encoded per
// RFC 2047, and a quoted-printable UTF-8 body. Every alert-derived string
// has been through clean, so none can add a header (invariant I6). Lines
// end in "\n"; the SMTP client sends them as CRLF.
func composeEmail(from string, to []string, n Notification) []byte {
	var b bytes.Buffer
	sent := n.Sent
	if sent.IsZero() {
		sent = time.Now()
	}
	fmt.Fprintf(&b, "From: %s\n", from)
	// One address per line keeps every line short (RFC 5322 folding).
	fmt.Fprintf(&b, "To: %s\n", strings.Join(to, ",\n "))
	fmt.Fprintf(&b, "Subject: %s\n", subjectHeader(subject(n)))
	fmt.Fprintf(&b, "Date: %s\n", sent.Format(time.RFC1123Z))
	b.WriteString("MIME-Version: 1.0\n")
	b.WriteString("Content-Type: text/plain; charset=utf-8\n")
	b.WriteString("Content-Transfer-Encoding: quoted-printable\n")
	fmt.Fprintf(&b, "X-LFA-Kind: %s\n", n.Kind)
	b.WriteString("\n")
	qp := quotedprintable.NewWriter(&b)
	_, _ = qp.Write([]byte(text(n)))
	_ = qp.Close()
	b.WriteString("\n")
	return b.Bytes()
}

// subjectHeader encodes a Subject (RFC 2047) and folds it, one encoded word
// per line, so no line nears the 998-octet limit. Text that looks like the
// start of an encoded word ("=?") is broken up first: a DNS name such as
// "=?utf-8?q?=0d=0a?=" must not be decoded by the mail client into the
// characters clean removed (invariant I6). Non-ASCII text is encoded
// whole, so nothing inside it is read as an encoded word either.
func subjectHeader(s string) string {
	s = strings.ReplaceAll(clean(s, shortText), "=?", "= ?")
	return strings.ReplaceAll(mime.QEncoding.Encode("utf-8", s), "?= =?", "?=\n =?")
}
