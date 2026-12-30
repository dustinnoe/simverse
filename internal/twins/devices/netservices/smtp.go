package netservices

import (
	"bufio"
	"context"
	"encoding/base64"
	"fmt"
	"net"
	"net/textproto"
	"strings"
	"time"
)

func (t *Twin) handleSMTPConn(ctx context.Context, port uint16, conn net.Conn) error {
	defer conn.Close()

	done := make(chan struct{})
	defer close(done)
	go func() {
		select {
		case <-ctx.Done():
			_ = conn.Close()
		case <-done:
		}
	}()

	t.mu.Lock()
	st := t.loadStateLocked(ctx)
	fqdn := st.FQDN
	if fqdn == "" {
		fqdn = t.hostname
	}
	t.mu.Unlock()

	rw := bufio.NewReadWriter(bufio.NewReader(conn), bufio.NewWriter(conn))
	writeLine := func(line string) error {
		if _, err := rw.WriteString(line + "\r\n"); err != nil {
			return err
		}
		return rw.Flush()
	}

	if err := writeLine(fmt.Sprintf("220 %s ESMTP Postfix (Simverse)", fqdn)); err != nil {
		return err
	}

	var (
		authUser    string
		hasMailFrom bool
		mailFrom    string
		rcptTo      []string
	)

	for {
		_ = conn.SetReadDeadline(time.Now().Add(2 * time.Minute))
		rawLine, err := rw.ReadString('\n')
		if err != nil {
			return nil
		}
		line := strings.TrimRight(rawLine, "\r\n")
		if line == "" {
			continue
		}

		cmd, arg := splitSMTPCommand(line)
		switch cmd {
		case "EHLO":
			clientHost := strings.TrimSpace(arg)
			if clientHost == "" {
				clientHost = "localhost"
			}
			lines := []string{
				fmt.Sprintf("250-%s Hello %s", fqdn, clientHost),
				"250-SIZE 26214400",
				"250-8BITMIME",
				"250-PIPELINING",
				"250 AUTH PLAIN LOGIN",
			}
			for _, l := range lines {
				if err := writeLine(l); err != nil {
					return err
				}
			}

		case "HELO":
			clientHost := strings.TrimSpace(arg)
			if clientHost == "" {
				clientHost = "localhost"
			}
			if err := writeLine(fmt.Sprintf("250 %s Hello %s", fqdn, clientHost)); err != nil {
				return err
			}

		case "AUTH":
			user, ok, err := t.handleSMTPAuth(ctx, port, arg, rw, writeLine)
			if err != nil {
				return err
			}
			if ok {
				authUser = user
			}

		case "MAIL":
			t.mu.Lock()
			cur := t.loadStateLocked(ctx)
			requireAuth := cur.Mail.SMTPAuthRequired
			domain := cur.Mail.Domain
			t.mu.Unlock()

			if requireAuth && authUser == "" {
				if err := writeLine("530 5.7.0 Authentication required"); err != nil {
					return err
				}
				continue
			}

			addr, ok := parseSMTPPath(arg, "FROM")
			if !ok {
				if err := writeLine("501 5.5.4 Syntax: MAIL FROM:<address>"); err != nil {
					return err
				}
				continue
			}
			if addr != "" {
				addr = normalizeMailAddress(addr, domain)
			}
			hasMailFrom = true
			mailFrom = addr
			rcptTo = nil
			if err := writeLine("250 2.1.0 Ok"); err != nil {
				return err
			}

		case "RCPT":
			if !hasMailFrom {
				if err := writeLine("503 5.5.1 Error: need MAIL command"); err != nil {
					return err
				}
				continue
			}
			t.mu.Lock()
			domain := t.loadStateLocked(ctx).Mail.Domain
			t.mu.Unlock()

			addr, ok := parseSMTPPath(arg, "TO")
			if !ok || addr == "" {
				if err := writeLine("501 5.5.4 Syntax: RCPT TO:<address>"); err != nil {
					return err
				}
				continue
			}
			rcptTo = append(rcptTo, normalizeMailAddress(addr, domain))
			if err := writeLine("250 2.1.5 Ok"); err != nil {
				return err
			}

		case "DATA":
			if !hasMailFrom || len(rcptTo) == 0 {
				if err := writeLine("503 5.5.1 Error: need MAIL and RCPT commands"); err != nil {
					return err
				}
				continue
			}
			if err := writeLine("354 End data with <CR><LF>.<CR><LF>"); err != nil {
				return err
			}

			var dataBuf strings.Builder
			for {
				_ = conn.SetReadDeadline(time.Now().Add(2 * time.Minute))
				dLine, err := rw.ReadString('\n')
				if err != nil {
					return nil
				}
				trimmed := strings.TrimRight(dLine, "\r\n")
				if trimmed == "." {
					break
				}
				// RFC 5321 transparency dot-unstuffing.
				if strings.HasPrefix(trimmed, "..") {
					trimmed = trimmed[1:]
				}
				dataBuf.WriteString(trimmed)
				dataBuf.WriteString("\r\n")
			}

			queueID, err := t.deliverEmail(ctx, mailFrom, rcptTo, dataBuf.String(), authUser, port)
			if err != nil {
				if werr := writeLine("451 4.3.0 Local delivery error"); werr != nil {
					return werr
				}
				continue
			}

			hasMailFrom = false
			mailFrom = ""
			rcptTo = nil
			if err := writeLine(fmt.Sprintf("250 2.0.0 Ok: queued as %s", queueID)); err != nil {
				return err
			}

		case "RSET":
			hasMailFrom = false
			mailFrom = ""
			rcptTo = nil
			if err := writeLine("250 2.0.0 Ok"); err != nil {
				return err
			}

		case "NOOP":
			if err := writeLine("250 2.0.0 Ok"); err != nil {
				return err
			}

		case "QUIT":
			_ = writeLine("221 2.0.0 Bye")
			return nil

		default:
			if err := writeLine("502 5.5.2 Error: command not recognized"); err != nil {
				return err
			}
		}
	}
}

func (t *Twin) handleSMTPAuth(
	ctx context.Context,
	port uint16,
	arg string,
	rw *bufio.ReadWriter,
	writeLine func(string) error,
) (string, bool, error) {
	parts := strings.Fields(arg)
	if len(parts) == 0 {
		return "", false, writeLine("501 5.5.4 Syntax: AUTH mechanism [initial-response]")
	}
	mech := strings.ToUpper(parts[0])
	var username, password string

	switch mech {
	case "PLAIN":
		var b64 string
		if len(parts) >= 2 {
			b64 = parts[1]
		} else {
			if err := writeLine("334 "); err != nil {
				return "", false, err
			}
			line, err := rw.ReadString('\n')
			if err != nil {
				return "", false, err
			}
			b64 = strings.TrimSpace(line)
		}
		decoded, err := base64.StdEncoding.DecodeString(b64)
		if err != nil {
			return "", false, writeLine("501 5.5.2 Invalid base64 in AUTH PLAIN")
		}
		fields := strings.Split(string(decoded), "\x00")
		if len(fields) < 3 {
			return "", false, writeLine("501 5.5.2 Malformed AUTH PLAIN payload")
		}
		username = fields[1]
		password = fields[2]

	case "LOGIN":
		var userB64 string
		if len(parts) >= 2 {
			userB64 = parts[1]
		} else {
			if err := writeLine("334 VXNlcm5hbWU6"); err != nil {
				return "", false, err
			}
			line, err := rw.ReadString('\n')
			if err != nil {
				return "", false, err
			}
			userB64 = strings.TrimSpace(line)
		}
		uBytes, err := base64.StdEncoding.DecodeString(userB64)
		if err != nil {
			return "", false, writeLine("501 5.5.2 Invalid base64 username")
		}
		username = string(uBytes)

		if err := writeLine("334 UGFzc3dvcmQ6"); err != nil {
			return "", false, err
		}
		passLine, err := rw.ReadString('\n')
		if err != nil {
			return "", false, err
		}
		pBytes, err := base64.StdEncoding.DecodeString(strings.TrimSpace(passLine))
		if err != nil {
			return "", false, writeLine("501 5.5.2 Invalid base64 password")
		}
		password = string(pBytes)

	default:
		return "", false, writeLine("504 5.5.4 Unrecognized authentication type")
	}

	resolvedUser, valid := t.validateMailCredentials(ctx, username, password)
	if !valid {
		t.emitEvent("auth", "warn", "smtp", fmt.Sprintf("SMTP AUTH %s failed for %q", mech, username), map[string]any{
			"username":  username,
			"mechanism": mech,
			"port":      port,
		})
		return "", false, writeLine("535 5.7.8 Authentication credentials invalid")
	}

	t.emitEvent("auth", "info", "smtp", fmt.Sprintf("SMTP AUTH %s succeeded for %q", mech, resolvedUser), map[string]any{
		"username":  resolvedUser,
		"mechanism": mech,
		"port":      port,
	})
	return resolvedUser, true, writeLine("235 2.7.0 Authentication successful")
}

func (t *Twin) validateMailCredentials(ctx context.Context, username, password string) (string, bool) {
	t.mu.Lock()
	st := t.loadStateLocked(ctx)
	t.mu.Unlock()

	u := strings.TrimSpace(username)
	if u == "" {
		return "", false
	}

	// Match exact mailbox address or local part.
	normFull := normalizeMailAddress(u, st.Mail.Domain)
	if mb, ok := st.Mail.Mailboxes[normFull]; ok {
		if mb.Password == password {
			return mb.Address, true
		}
		return "", false
	}

	// Also allow device admin credentials.
	if st.Username != "" && u == st.Username && password == st.Password {
		return normalizeMailAddress(u, st.Mail.Domain), true
	}

	return "", false
}

func (t *Twin) deliverEmail(ctx context.Context, from string, recipients []string, rawData, authUser string, port uint16) (string, error) {
	subject, hdrFrom, hdrTo, hdrDate, msgID, body := parseRawEmail(rawData)
	if from == "" && hdrFrom != "" {
		from = hdrFrom
	}
	if hdrDate == "" {
		hdrDate = time.Now().UTC().Format(time.RFC1123Z)
	}
	nowRFC3339 := time.Now().UTC().Format(time.RFC3339)

	t.mu.Lock()
	st := t.loadStateLocked(ctx)

	st.Mail.MessageSeq++
	queueID := fmt.Sprintf("Q%06X", st.Mail.MessageSeq)
	if msgID == "" {
		msgID = fmt.Sprintf("<%s@%s>", strings.ToLower(queueID), st.Mail.Domain)
	}

	// Ensure raw RFC 5322 payload always includes essential headers.
	canonicalRaw := rawData
	if !strings.Contains(rawData, "\r\n\r\n") && !strings.Contains(rawData, "\n\n") {
		canonicalRaw = buildRawRFC5322(from, recipients, subject, hdrDate, msgID, body)
	} else if hdrTo == "" && len(recipients) > 0 {
		canonicalRaw = "To: " + strings.Join(recipients, ", ") + "\r\n" + rawData
	}

	toCopy := append([]string(nil), recipients...)
	for _, rcpt := range recipients {
		addr := normalizeMailAddress(rcpt, st.Mail.Domain)
		if addr == "" {
			continue
		}
		if _, exists := st.Mail.Mailboxes[addr]; !exists {
			st.Mail.Mailboxes[addr] = Mailbox{
				Address:     addr,
				DisplayName: strings.SplitN(addr, "@", 2)[0],
				Password:    "simverse",
			}
		}
		uid := st.Mail.NextUID
		st.Mail.NextUID++
		st.Mail.Messages = append(st.Mail.Messages, EmailMessage{
			ID:         fmt.Sprintf("msg-%06d-%d", st.Mail.MessageSeq, uid),
			UID:        uid,
			Mailbox:    addr,
			Folder:     "INBOX",
			From:       from,
			To:         toCopy,
			Subject:    subject,
			Date:       hdrDate,
			MessageID:  msgID,
			Body:       body,
			Raw:        canonicalRaw,
			Flags:      []string{},
			AuthUser:   authUser,
			ReceivedAt: nowRFC3339,
		})
	}

	// Record a copy in the sender's Sent folder when the sender is a local mailbox or authenticated user.
	sentMailbox := authUser
	if sentMailbox == "" {
		cand := normalizeMailAddress(from, st.Mail.Domain)
		if _, ok := st.Mail.Mailboxes[cand]; ok {
			sentMailbox = cand
		}
	}
	if sentMailbox != "" {
		if _, exists := st.Mail.Mailboxes[sentMailbox]; !exists {
			st.Mail.Mailboxes[sentMailbox] = Mailbox{
				Address:     sentMailbox,
				DisplayName: strings.SplitN(sentMailbox, "@", 2)[0],
				Password:    "simverse",
			}
		}
		uid := st.Mail.NextUID
		st.Mail.NextUID++
		st.Mail.Messages = append(st.Mail.Messages, EmailMessage{
			ID:         fmt.Sprintf("msg-%06d-sent", st.Mail.MessageSeq),
			UID:        uid,
			Mailbox:    sentMailbox,
			Folder:     "Sent",
			From:       from,
			To:         toCopy,
			Subject:    subject,
			Date:       hdrDate,
			MessageID:  msgID,
			Body:       body,
			Raw:        canonicalRaw,
			Flags:      []string{`\Seen`},
			AuthUser:   authUser,
			ReceivedAt: nowRFC3339,
		})
	}

	err := t.saveStateLocked(ctx, st)
	t.mu.Unlock()
	if err != nil {
		return "", err
	}

	t.emitEvent("audit", "info", "smtp", fmt.Sprintf("SMTP message %s delivered from %s to %s", queueID, from, strings.Join(recipients, ", ")), map[string]any{
		"queue_id":   queueID,
		"message_id": msgID,
		"from":       from,
		"to":         toCopy,
		"subject":    subject,
		"auth_user":  authUser,
		"port":       port,
	})

	return queueID, nil
}

func splitSMTPCommand(line string) (string, string) {
	line = strings.TrimSpace(line)
	idx := strings.IndexAny(line, " \t")
	if idx < 0 {
		return strings.ToUpper(line), ""
	}
	return strings.ToUpper(line[:idx]), strings.TrimSpace(line[idx+1:])
}

func parseSMTPPath(arg, keyword string) (string, bool) {
	upper := strings.ToUpper(strings.TrimSpace(arg))
	prefix := keyword + ":"
	if !strings.HasPrefix(upper, prefix) {
		return "", false
	}
	rest := strings.TrimSpace(arg[len(prefix):])
	if rest == "" {
		return "", false
	}
	if strings.HasPrefix(rest, "<") {
		end := strings.Index(rest, ">")
		if end < 0 {
			return "", false
		}
		return strings.TrimSpace(rest[1:end]), true
	}
	// Tolerate bare address before optional ESMTP parameters.
	fields := strings.Fields(rest)
	if len(fields) == 0 {
		return "", false
	}
	return strings.TrimSpace(fields[0]), true
}

func parseRawEmail(raw string) (subject, from, to, date, msgID, body string) {
	norm := strings.ReplaceAll(raw, "\r\n", "\n")
	parts := strings.SplitN(norm, "\n\n", 2)
	if len(parts) == 2 {
		hdrReader := textproto.NewReader(bufio.NewReader(strings.NewReader(parts[0] + "\n\n")))
		if hdrs, err := hdrReader.ReadMIMEHeader(); err == nil {
			subject = hdrs.Get("Subject")
			from = hdrs.Get("From")
			to = hdrs.Get("To")
			date = hdrs.Get("Date")
			msgID = hdrs.Get("Message-Id")
		}
		body = strings.TrimRight(parts[1], "\r\n")
		return
	}
	body = strings.TrimRight(norm, "\r\n")
	return
}

func buildRawRFC5322(from string, to []string, subject, date, msgID, body string) string {
	var b strings.Builder
	fmt.Fprintf(&b, "From: %s\r\n", from)
	fmt.Fprintf(&b, "To: %s\r\n", strings.Join(to, ", "))
	fmt.Fprintf(&b, "Subject: %s\r\n", subject)
	fmt.Fprintf(&b, "Date: %s\r\n", date)
	fmt.Fprintf(&b, "Message-ID: %s\r\n", msgID)
	b.WriteString("\r\n")
	b.WriteString(strings.ReplaceAll(strings.ReplaceAll(body, "\r\n", "\n"), "\n", "\r\n"))
	b.WriteString("\r\n")
	return b.String()
}
