package printer

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"regexp"
	"strconv"
	"strings"
	"time"
)

const (
	pjlUEL           = "\x1b%-12345X"
	maxJobPreviewLen = 512
	maxJobBytes      = 16 * 1024 * 1024 // 16 MiB safety cap
)

var (
	pjlDisplayRe = regexp.MustCompile(`(?i)DISPLAY\s*=\s*"([^"]*)"`)
	pjlJobNameRe = regexp.MustCompile(`(?i)NAME\s*=\s*"([^"]*)"`)
	pjlCopiesRe  = regexp.MustCompile(`(?i)\bCOPIES\s*=\s*(\d+)`)
	psPagesRe    = regexp.MustCompile(`(?m)^%%Pages:\s*(\d+)`)
)

// handleJetDirect serves HP JetDirect / AppSocket (:9100/tcp), parsing interactive or
// batched PJL commands and capturing raw print job payloads (PCL, PostScript, PDF, or text).
func (t *Twin) handleJetDirect(ctx context.Context, conn net.Conn) error {
	if conn == nil {
		return nil
	}
	defer conn.Close()

	// Tie connection deadline to context cancellation.
	done := make(chan struct{})
	defer close(done)
	go func() {
		select {
		case <-ctx.Done():
			_ = conn.SetDeadline(time.Now())
		case <-done:
		}
	}()

	reader := bufio.NewReader(conn)

	var (
		inRawData   bool
		rawBuf      bytes.Buffer
		rawTotal    int
		jobName     string
		jobFormat   string
		jobCopies   = 1
		pjlVars     = map[string]string{
			"COPIES":      "1",
			"PAPER":       "LETTER",
			"ORIENTATION": "PORTRAIT",
			"DUPLEX":      "OFF",
			"RESOLUTION":  "600",
			"TIMEOUT":     "15",
			"LANG":        "PCL",
		}
	)

	flushRawJob := func() {
		if rawTotal == 0 {
			return
		}
		data := rawBuf.Bytes()
		// Ignore whitespace-only trailing fragments unless significant.
		if len(bytes.TrimSpace(data)) == 0 {
			rawBuf.Reset()
			rawTotal = 0
			return
		}
		fmtDetected := jobFormat
		if fmtDetected == "" {
			fmtDetected = detectDocumentFormat(data)
		}
		name := jobName
		if name == "" {
			name = "JetDirect Raw Job"
		}
		pages := estimatePageCount(data, rawTotal)
		preview := makePreview(data)

		t.recordPrintJob(ctx, jobSubmission{
			Name:     name,
			User:     "jetdirect",
			Protocol: "jetdirect",
			Format:   fmtDetected,
			State:    "completed",
			Pages:    pages,
			Copies:   jobCopies,
			Bytes:    rawTotal,
			Preview:  preview,
		})

		rawBuf.Reset()
		rawTotal = 0
		jobName = ""
		jobFormat = ""
		jobCopies = 1
	}

	appendRaw := func(chunk []byte) {
		if len(chunk) == 0 {
			return
		}
		rawTotal += len(chunk)
		if rawBuf.Len() < maxJobBytes {
			remain := maxJobBytes - rawBuf.Len()
			if len(chunk) > remain {
				rawBuf.Write(chunk[:remain])
			} else {
				rawBuf.Write(chunk)
			}
		}
	}

	for {
		_ = conn.SetReadDeadline(time.Now().Add(30 * time.Second))
		line, err := reader.ReadBytes('\n')
		if len(line) > 0 {
			// A single line may contain one or more UEL markers (e.g. "\x1b%-12345X@PJL INFO ID\r\n"
			// or "<raw payload>\x1b%-12345X@PJL EOJ\r\n"). Split on UEL and process each segment in order.
			segments := splitOnUEL(line)
			for segIdx, seg := range segments {
				if segIdx > 0 {
					// We crossed a UEL boundary: finalize any in-progress raw print data and return to PJL mode.
					flushRawJob()
					inRawData = false
				}
				if len(seg) == 0 {
					continue
				}
				if inRawData {
					appendRaw(seg)
					continue
				}
				trimmed := strings.TrimRight(string(seg), "\r\n")
				trimmedLead := strings.TrimLeft(trimmed, " \t")
				if strings.HasPrefix(strings.ToUpper(trimmedLead), "@PJL") {
					// If raw data accumulated before a PJL block without UEL, flush it first.
					flushRawJob()
					resp, enterLang, eoj := t.execPJLCommand(ctx, trimmedLead, &jobName, &jobCopies, pjlVars)
					if resp != "" {
						_ = conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
						if _, werr := conn.Write([]byte(resp)); werr != nil {
							return werr
						}
					}
					if eoj {
						flushRawJob()
					}
					if enterLang != "" {
						inRawData = true
						jobFormat = pjlLanguageToMIME(enterLang)
					}
				} else {
					appendRaw(seg)
				}
			}
		}

		if err != nil {
			flushRawJob()
			if errors.Is(err, io.EOF) || isTimeoutOrClosed(err) {
				return nil
			}
			return err
		}
	}
}

func splitOnUEL(b []byte) [][]byte {
	uel := []byte(pjlUEL)
	if !bytes.Contains(b, uel) {
		return [][]byte{b}
	}
	return bytes.Split(b, uel)
}

func (t *Twin) execPJLCommand(ctx context.Context, line string, jobName *string, jobCopies *int, pjlVars map[string]string) (resp string, enterLang string, isEOJ bool) {
	// Strip leading "@PJL"
	rest := strings.TrimSpace(line[4:])
	if rest == "" {
		return "", "", false
	}
	upper := strings.ToUpper(rest)

	switch {
	case strings.HasPrefix(upper, "COMMENT"):
		return "", "", false

	case strings.HasPrefix(upper, "USTATUS"):
		return "", "", false

	case strings.HasPrefix(upper, "ECHO"):
		echoBody := strings.TrimSpace(rest[4:])
		return fmt.Sprintf("@PJL ECHO %s\r\n\f", echoBody), "", false

	case strings.HasPrefix(upper, "JOB"):
		if m := pjlJobNameRe.FindStringSubmatch(rest); len(m) == 2 {
			*jobName = m[1]
		}
		return "", "", false

	case strings.HasPrefix(upper, "EOJ"):
		return "", "", true

	case strings.HasPrefix(upper, "SET"):
		assign := strings.TrimSpace(rest[3:])
		if eq := strings.IndexByte(assign, '='); eq > 0 {
			k := strings.ToUpper(strings.TrimSpace(assign[:eq]))
			v := strings.Trim(strings.TrimSpace(assign[eq+1:]), `"`)
			pjlVars[k] = v
		}
		if m := pjlCopiesRe.FindStringSubmatch(rest); len(m) == 2 {
			if c, err := strconv.Atoi(m[1]); err == nil && c > 0 && c <= 999 {
				*jobCopies = c
			}
		}
		return "", "", false

	case strings.HasPrefix(upper, "ENTER"):
		// @PJL ENTER LANGUAGE = PCL
		if eq := strings.IndexByte(rest, '='); eq > 0 {
			lang := strings.ToUpper(strings.TrimSpace(rest[eq+1:]))
			return "", lang, false
		}
		return "", "AUTO", false

	case strings.HasPrefix(upper, "RDYMSG") || strings.HasPrefix(upper, "OPMSG") || strings.HasPrefix(upper, "STMSG"):
		if m := pjlDisplayRe.FindStringSubmatch(rest); len(m) == 2 {
			t.setDisplayMessage(ctx, m[1], "jetdirect", "warn")
		}
		return "", "", false

	case strings.HasPrefix(upper, "INFO"):
		sub := strings.ToUpper(strings.TrimSpace(rest[4:]))
		return t.handlePJLInfo(ctx, sub, pjlVars), "", false

	default:
		return "", "", false
	}
}

func (t *Twin) handlePJLInfo(ctx context.Context, sub string, pjlVars map[string]string) string {
	t.mu.Lock()
	st := t.loadStateLocked(ctx)
	t.mu.Unlock()
	p := st.effectiveProfile()

	switch {
	case sub == "ID":
		model := p.PJLModel
		if st.Model != "" && st.Model != p.Model {
			model = st.Model
		}
		return fmt.Sprintf("@PJL INFO ID\r\n\"%s\"\r\n\f", model)

	case sub == "STATUS":
		code := 10001
		online := "TRUE"
		if !st.Online {
			code = 10002
			online = "FALSE"
		} else if st.emptyToner() {
			code = 40038
		} else if st.lowToner() {
			code = 10006
		}
		return fmt.Sprintf("@PJL INFO STATUS\r\nCODE=%d\r\nDISPLAY=\"%s\"\r\nONLINE=%s\r\n\f", code, st.DisplayMessage, online)

	case sub == "PAGECOUNT":
		return fmt.Sprintf("@PJL INFO PAGECOUNT\r\n%d\r\n\f", st.PageCount)

	case sub == "CONFIG":
		mem := p.MemoryBytes
		if mem <= 0 {
			mem = 536870912
		}
		var b strings.Builder
		b.WriteString("@PJL INFO CONFIG\r\n")
		fmt.Fprintf(&b, "IN TRAYS [%d ENUMERATED]\r\n", len(st.Trays))
		for _, tray := range st.Trays {
			fmt.Fprintf(&b, "\tINTRAY%d PC\r\n", tray.Index)
		}
		b.WriteString("OUT TRAYS [1 ENUMERATED]\r\n\tOUTTRAY1\r\n")
		b.WriteString("PAPERS [4 ENUMERATED]\r\n\tLETTER\r\n\tLEGAL\r\n\tA4\r\n\tEXECUTIVE\r\n")
		b.WriteString("LANGUAGES [4 ENUMERATED]\r\n\tPCL\r\n\tPCLXL\r\n\tPOSTSCRIPT\r\n\tPDF\r\n")
		fmt.Fprintf(&b, "MEMORY=%d\r\n", mem)
		b.WriteString("DISPLAY LINES=2\r\n")
		b.WriteString("DISPLAY CHARACTER SIZE=20\r\n")
		b.WriteString("\f")
		return b.String()

	case sub == "MEMORY":
		mem := p.MemoryBytes
		if mem <= 0 {
			mem = 536870912
		}
		largest := (mem * 75) / 100
		return fmt.Sprintf("@PJL INFO MEMORY\r\nTOTAL=%d\r\nLARGEST=%d\r\n\f", mem, largest)

	case sub == "VARIABLES":
		var b strings.Builder
		b.WriteString("@PJL INFO VARIABLES\r\n")
		for _, k := range []string{"COPIES", "PAPER", "ORIENTATION", "DUPLEX", "RESOLUTION", "TIMEOUT", "LANG"} {
			fmt.Fprintf(&b, "%s=%s\r\n", k, pjlVars[k])
		}
		b.WriteString("\f")
		return b.String()

	default:
		return fmt.Sprintf("@PJL INFO %s\r\n\"%s\"\r\n\f", sub, st.Model)
	}
}

func pjlLanguageToMIME(lang string) string {
	switch strings.ToUpper(strings.TrimSpace(lang)) {
	case "POSTSCRIPT", "PS":
		return "application/postscript"
	case "PDF":
		return "application/pdf"
	case "PCL", "PCLXL", "PCL5", "PCL6":
		return "application/vnd.hp-pcl"
	case "TEXT", "ASCII":
		return "text/plain"
	default:
		return "application/octet-stream"
	}
}

func detectDocumentFormat(data []byte) string {
	trimmed := bytes.TrimLeft(data, " \t\r\n")
	switch {
	case bytes.HasPrefix(trimmed, []byte("%PDF-")):
		return "application/pdf"
	case bytes.HasPrefix(trimmed, []byte("%!PS")):
		return "application/postscript"
	case bytes.HasPrefix(data, []byte("\x1bE")) || bytes.HasPrefix(data, []byte("\x1b&")):
		return "application/vnd.hp-pcl"
	default:
		return "text/plain"
	}
}

func estimatePageCount(data []byte, totalBytes int) int {
	if m := psPagesRe.FindSubmatch(data); len(m) == 2 {
		if n, err := strconv.Atoi(string(m[1])); err == nil && n > 0 && n <= 10000 {
			return n
		}
	}
	if ff := bytes.Count(data, []byte{'\f'}); ff > 0 {
		// If the payload ends with a trailing form-feed, don't overcount an empty trailing page.
		if bytes.HasSuffix(bytes.TrimRight(data, "\r\n"), []byte{'\f'}) {
			return ff
		}
		return ff + 1
	}
	if totalBytes > 4096 {
		return (totalBytes + 4095) / 4096
	}
	return 1
}

func makePreview(data []byte) string {
	s := string(data)
	if len(s) > maxJobPreviewLen {
		s = s[:maxJobPreviewLen]
	}
	var b strings.Builder
	for _, r := range s {
		if r == '\n' || r == '\r' || r == '\t' || (r >= 0x20 && r < 0x7f) {
			b.WriteRune(r)
		}
	}
	return strings.TrimSpace(b.String())
}

func isTimeoutOrClosed(err error) bool {
	if err == nil {
		return false
	}
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return true
	}
	return errors.Is(err, net.ErrClosed)
}
