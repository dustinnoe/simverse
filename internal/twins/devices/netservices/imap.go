package netservices

import (
	"bufio"
	"context"
	"fmt"
	"net"
	"sort"
	"strconv"
	"strings"
	"time"
)

func (t *Twin) handleIMAPConn(ctx context.Context, conn net.Conn) error {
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

	rw := bufio.NewReadWriter(bufio.NewReader(conn), bufio.NewWriter(conn))
	writeRaw := func(s string) error {
		if _, err := rw.WriteString(s); err != nil {
			return err
		}
		return rw.Flush()
	}
	writeLine := func(line string) error {
		return writeRaw(line + "\r\n")
	}

	if err := writeLine("* OK IMAP4rev1 Service Ready"); err != nil {
		return err
	}

	var (
		authedMailbox  string
		selectedFolder string
	)

	for {
		_ = conn.SetReadDeadline(time.Now().Add(2 * time.Minute))
		rawLine, err := rw.ReadString('\n')
		if err != nil {
			return nil
		}
		line := strings.TrimRight(rawLine, "\r\n")
		if strings.TrimSpace(line) == "" {
			continue
		}

		tag, cmd, rest := parseIMAPLine(line)
		if tag == "" || cmd == "" {
			_ = writeLine("* BAD Invalid command syntax")
			continue
		}

		switch cmd {
		case "CAPABILITY":
			if err := writeLine("* CAPABILITY IMAP4rev1 AUTH=PLAIN LITERAL+"); err != nil {
				return err
			}
			if err := writeLine(tag + " OK CAPABILITY completed"); err != nil {
				return err
			}

		case "NOOP":
			if err := writeLine(tag + " OK NOOP completed"); err != nil {
				return err
			}

		case "LOGOUT":
			_ = writeLine("* BYE IMAP4rev1 Server logging out")
			_ = writeLine(tag + " OK LOGOUT completed")
			return nil

		case "LOGIN":
			tokens := splitIMAPArgs(rest)
			if len(tokens) < 2 {
				if err := writeLine(tag + " BAD LOGIN requires username and password"); err != nil {
					return err
				}
				continue
			}
			resolved, ok := t.validateMailCredentials(ctx, tokens[0], tokens[1])
			if !ok {
				t.emitEvent("auth", "warn", "imap", fmt.Sprintf("IMAP LOGIN failed for %q", tokens[0]), map[string]any{
					"username": tokens[0],
				})
				if err := writeLine(tag + " NO [AUTHENTICATIONFAILED] Authentication failed"); err != nil {
					return err
				}
				continue
			}
			authedMailbox = resolved
			t.emitEvent("auth", "info", "imap", fmt.Sprintf("IMAP LOGIN succeeded for %q", resolved), map[string]any{
				"username": resolved,
			})
			if err := writeLine(tag + " OK LOGIN completed"); err != nil {
				return err
			}

		case "LIST":
			if authedMailbox == "" {
				if err := writeLine(tag + " BAD Not authenticated"); err != nil {
					return err
				}
				continue
			}
			if err := writeLine(`* LIST (\HasNoChildren) "/" "INBOX"`); err != nil {
				return err
			}
			if err := writeLine(`* LIST (\HasNoChildren \Sent) "/" "Sent"`); err != nil {
				return err
			}
			if err := writeLine(tag + " OK LIST completed"); err != nil {
				return err
			}

		case "SELECT", "EXAMINE":
			if authedMailbox == "" {
				if err := writeLine(tag + " BAD Not authenticated"); err != nil {
					return err
				}
				continue
			}
			tokens := splitIMAPArgs(rest)
			if len(tokens) == 0 {
				if err := writeLine(tag + " BAD Missing mailbox name"); err != nil {
					return err
				}
				continue
			}
			folder := canonicalIMAPFolder(tokens[0])
			if folder == "" {
				if err := writeLine(tag + " NO Mailbox does not exist"); err != nil {
					return err
				}
				continue
			}
			selectedFolder = folder

			t.mu.Lock()
			st := t.loadStateLocked(ctx)
			msgs := filterMailboxMessages(st.Mail.Messages, authedMailbox, selectedFolder)
			nextUID := st.Mail.NextUID
			t.mu.Unlock()

			access := "READ-WRITE"
			if cmd == "EXAMINE" {
				access = "READ-ONLY"
			}
			lines := []string{
				fmt.Sprintf("* %d EXISTS", len(msgs)),
				"* 0 RECENT",
				`* FLAGS (\Answered \Flagged \Deleted \Seen \Draft)`,
				"* OK [UIDVALIDITY 1] UIDs valid",
				fmt.Sprintf("* OK [UIDNEXT %d] Predicted next UID", nextUID),
				fmt.Sprintf("%s OK [%s] %s completed", tag, access, cmd),
			}
			for _, l := range lines {
				if err := writeLine(l); err != nil {
					return err
				}
			}

		case "SEARCH":
			if authedMailbox == "" || selectedFolder == "" {
				if err := writeLine(tag + " BAD Select a mailbox first"); err != nil {
					return err
				}
				continue
			}
			t.mu.Lock()
			st := t.loadStateLocked(ctx)
			msgs := filterMailboxMessages(st.Mail.Messages, authedMailbox, selectedFolder)
			t.mu.Unlock()

			matched := evalIMAPSearch(msgs, rest)
			if len(matched) == 0 {
				if err := writeLine("* SEARCH"); err != nil {
					return err
				}
			} else {
				nums := make([]string, len(matched))
				for i, n := range matched {
					nums[i] = strconv.Itoa(n)
				}
				if err := writeLine("* SEARCH " + strings.Join(nums, " ")); err != nil {
					return err
				}
			}
			if err := writeLine(tag + " OK SEARCH completed"); err != nil {
				return err
			}

		case "FETCH":
			if authedMailbox == "" || selectedFolder == "" {
				if err := writeLine(tag + " BAD Select a mailbox first"); err != nil {
					return err
				}
				continue
			}
			seqPart, itemsPart := splitFirstToken(rest)
			if seqPart == "" || itemsPart == "" {
				if err := writeLine(tag + " BAD FETCH syntax error"); err != nil {
					return err
				}
				continue
			}
			items := parseIMAPFetchItems(itemsPart)
			if len(items) == 0 {
				if err := writeLine(tag + " BAD Invalid FETCH items"); err != nil {
					return err
				}
				continue
			}

			t.mu.Lock()
			st := t.loadStateLocked(ctx)
			msgs := filterMailboxMessages(st.Mail.Messages, authedMailbox, selectedFolder)
			seqNums := parseIMAPSequenceSet(seqPart, len(msgs))

			markSeen := false
			for _, it := range items {
				switch it {
				case "RFC822", "BODY[]", "BODY[TEXT]", "RFC822.TEXT":
					markSeen = true
				}
			}

			var out strings.Builder
			dirty := false
			for _, seq := range seqNums {
				msg := msgs[seq-1]
				if markSeen && !hasFlag(msg.Flags, `\Seen`) {
					msg.Flags = append(msg.Flags, `\Seen`)
					for i := range st.Mail.Messages {
						if st.Mail.Messages[i].ID == msg.ID {
							st.Mail.Messages[i].Flags = msg.Flags
							dirty = true
							break
						}
					}
				}
				out.WriteString(formatIMAPFetchResponse(seq, msg, items))
			}
			if dirty {
				_ = t.saveStateLocked(ctx, st)
			}
			t.mu.Unlock()

			if out.Len() > 0 {
				if err := writeRaw(out.String()); err != nil {
					return err
				}
			}
			if err := writeLine(tag + " OK FETCH completed"); err != nil {
				return err
			}

		default:
			if err := writeLine(tag + " BAD Command unrecognized"); err != nil {
				return err
			}
		}
	}
}

func parseIMAPLine(line string) (tag, cmd, rest string) {
	tag, afterTag := splitFirstToken(line)
	cmdRaw, afterCmd := splitFirstToken(afterTag)
	return tag, strings.ToUpper(cmdRaw), afterCmd
}

func splitFirstToken(s string) (string, string) {
	s = strings.TrimSpace(s)
	if s == "" {
		return "", ""
	}
	idx := strings.IndexAny(s, " \t")
	if idx < 0 {
		return s, ""
	}
	return s[:idx], strings.TrimSpace(s[idx+1:])
}

func splitIMAPArgs(s string) []string {
	var args []string
	i := 0
	for i < len(s) {
		for i < len(s) && (s[i] == ' ' || s[i] == '\t') {
			i++
		}
		if i >= len(s) {
			break
		}
		if s[i] == '"' {
			i++
			var buf strings.Builder
			for i < len(s) && s[i] != '"' {
				if s[i] == '\\' && i+1 < len(s) {
					i++
				}
				buf.WriteByte(s[i])
				i++
			}
			if i < len(s) && s[i] == '"' {
				i++
			}
			args = append(args, buf.String())
		} else {
			start := i
			for i < len(s) && s[i] != ' ' && s[i] != '\t' {
				i++
			}
			args = append(args, s[start:i])
		}
	}
	return args
}

func canonicalIMAPFolder(name string) string {
	switch strings.ToUpper(strings.TrimSpace(name)) {
	case "INBOX":
		return "INBOX"
	case "SENT":
		return "Sent"
	default:
		return ""
	}
}

func filterMailboxMessages(all []EmailMessage, mailbox, folder string) []EmailMessage {
	var out []EmailMessage
	for _, m := range all {
		if strings.EqualFold(m.Mailbox, mailbox) && strings.EqualFold(m.Folder, folder) {
			out = append(out, m)
		}
	}
	return out
}

func evalIMAPSearch(msgs []EmailMessage, criteria string) []int {
	tokens := splitIMAPArgs(criteria)
	var matched []int
	for idx, msg := range msgs {
		seq := idx + 1
		if matchesIMAPCriteria(msg, tokens) {
			matched = append(matched, seq)
		}
	}
	return matched
}

func matchesIMAPCriteria(msg EmailMessage, tokens []string) bool {
	if len(tokens) == 0 {
		return true
	}
	for i := 0; i < len(tokens); i++ {
		switch strings.ToUpper(tokens[i]) {
		case "ALL":
			continue
		case "SEEN":
			if !hasFlag(msg.Flags, `\Seen`) {
				return false
			}
		case "UNSEEN":
			if hasFlag(msg.Flags, `\Seen`) {
				return false
			}
		case "FROM":
			if i+1 < len(tokens) {
				i++
				if !strings.Contains(strings.ToLower(msg.From), strings.ToLower(tokens[i])) {
					return false
				}
			}
		case "SUBJECT":
			if i+1 < len(tokens) {
				i++
				if !strings.Contains(strings.ToLower(msg.Subject), strings.ToLower(tokens[i])) {
					return false
				}
			}
		}
	}
	return true
}

func parseIMAPFetchItems(raw string) []string {
	s := strings.TrimSpace(raw)
	if strings.HasPrefix(s, "(") && strings.HasSuffix(s, ")") {
		s = strings.TrimSpace(s[1 : len(s)-1])
	}
	parts := strings.Fields(s)
	out := make([]string, 0, len(parts))
	for _, p := range parts {
		u := strings.ToUpper(strings.TrimSpace(p))
		if u != "" {
			out = append(out, u)
		}
	}
	return out
}

func parseIMAPSequenceSet(spec string, total int) []int {
	if total <= 0 {
		return nil
	}
	seen := make(map[int]bool)
	for _, part := range strings.Split(spec, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		if strings.Contains(part, ":") {
			bounds := strings.SplitN(part, ":", 2)
			a := parseIMAPSeqBound(bounds[0], total)
			b := parseIMAPSeqBound(bounds[1], total)
			if a <= 0 || b <= 0 {
				continue
			}
			if a > b {
				a, b = b, a
			}
			for n := a; n <= b && n <= total; n++ {
				seen[n] = true
			}
		} else {
			n := parseIMAPSeqBound(part, total)
			if n >= 1 && n <= total {
				seen[n] = true
			}
		}
	}
	out := make([]int, 0, len(seen))
	for n := range seen {
		out = append(out, n)
	}
	sort.Ints(out)
	return out
}

func parseIMAPSeqBound(tok string, total int) int {
	tok = strings.TrimSpace(tok)
	if tok == "*" {
		return total
	}
	n, err := strconv.Atoi(tok)
	if err != nil || n < 1 {
		return 0
	}
	if n > total {
		return total
	}
	return n
}

func formatIMAPFetchResponse(seq int, msg EmailMessage, items []string) string {
	raw := msg.Raw
	if raw == "" {
		raw = buildRawRFC5322(msg.From, msg.To, msg.Subject, msg.Date, msg.MessageID, msg.Body)
	}
	headers, text := splitRawHeaderBody(raw)

	var fields []string
	for _, it := range items {
		switch it {
		case "FLAGS":
			fields = append(fields, fmt.Sprintf("FLAGS (%s)", strings.Join(msg.Flags, " ")))
		case "UID":
			fields = append(fields, fmt.Sprintf("UID %d", msg.UID))
		case "RFC822.SIZE":
			fields = append(fields, fmt.Sprintf("RFC822.SIZE %d", len(raw)))
		case "RFC822":
			fields = append(fields, fmt.Sprintf("RFC822 {%d}\r\n%s", len(raw), raw))
		case "BODY[]", "BODY.PEEK[]":
			fields = append(fields, fmt.Sprintf("BODY[] {%d}\r\n%s", len(raw), raw))
		case "BODY[HEADER]", "BODY.PEEK[HEADER]", "RFC822.HEADER":
			label := "BODY[HEADER]"
			if it == "RFC822.HEADER" {
				label = "RFC822.HEADER"
			}
			fields = append(fields, fmt.Sprintf("%s {%d}\r\n%s", label, len(headers), headers))
		case "BODY[TEXT]", "BODY.PEEK[TEXT]", "RFC822.TEXT":
			label := "BODY[TEXT]"
			if it == "RFC822.TEXT" {
				label = "RFC822.TEXT"
			}
			fields = append(fields, fmt.Sprintf("%s {%d}\r\n%s", label, len(text), text))
		}
	}
	return fmt.Sprintf("* %d FETCH (%s)\r\n", seq, strings.Join(fields, " "))
}

func splitRawHeaderBody(raw string) (string, string) {
	if idx := strings.Index(raw, "\r\n\r\n"); idx >= 0 {
		return raw[:idx+4], raw[idx+4:]
	}
	if idx := strings.Index(raw, "\n\n"); idx >= 0 {
		return raw[:idx+2], raw[idx+2:]
	}
	return raw, ""
}

func hasFlag(flags []string, target string) bool {
	for _, f := range flags {
		if strings.EqualFold(f, target) {
			return true
		}
	}
	return false
}
