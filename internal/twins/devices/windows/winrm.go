package windows

import (
	"encoding/base64"
	"encoding/xml"
	"fmt"
	"io"
	"net/http"
	"regexp"
	"strings"

	"github.com/dustinnoe/simverse/internal/store"
)

type winrmShellState struct {
	ID       string
	User     string
	CWD      string
	Commands map[string]*winrmCommandState
}

type winrmCommandState struct {
	ID       string
	Stdout   string
	Stderr   string
	ExitCode uint32
	Received bool
}

// HandleWinRM serves WS-Management (WinRM) requests on /wsman over HTTP (:5985) and HTTPS (:5986).
// Supports Identify, Shell Create/Command/Receive/Signal/Delete, and Basic authentication.
func (t *Twin) HandleWinRM(w http.ResponseWriter, r *http.Request) {
	t.mu.Lock()
	st := t.loadStateLocked(r.Context())
	t.mu.Unlock()

	if !st.WinRM.Enabled {
		http.Error(w, "WinRM service is stopped", http.StatusServiceUnavailable)
		return
	}

	// Authenticate request via HTTP Basic (or challenge with Basic + Negotiate).
	user, ok := t.authenticateWinRM(st, r)
	if !ok {
		w.Header().Set("WWW-Authenticate", `Basic realm="WSMAN"`)
		w.Header().Add("WWW-Authenticate", "Negotiate")
		w.WriteHeader(http.StatusUnauthorized)
		return
	}

	bodyBytes, _ := io.ReadAll(io.LimitReader(r.Body, 2<<20))
	body := string(bodyBytes)
	action := extractSOAPAction(body)
	msgID := extractXMLTag(body, "MessageID")
	if msgID == "" {
		msgID = "uuid:" + store.NewUUIDv7()
	}

	w.Header().Set("Content-Type", "application/soap+xml;charset=UTF-8")

	switch {
	case strings.Contains(action, "/Identify") || strings.Contains(body, ":Identify") || strings.Contains(body, "<Identify"):
		resp := fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8"?>
<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" xmlns:wsmid="http://schemas.dmtf.org/wbem/wsman/identity/1/wsmanidentity.xsd">
  <s:Header/>
  <s:Body>
    <wsmid:IdentifyResponse>
      <wsmid:ProtocolVersion>http://schemas.dmtf.org/wbem/wsman/1/wsman.xsd</wsmid:ProtocolVersion>
      <wsmid:ProductVendor>Microsoft Corporation</wsmid:ProductVendor>
      <wsmid:ProductVersion>OS: %d.%d.%d SP: 0.0 Stack: 3.0</wsmid:ProductVersion>
    </wsmid:IdentifyResponse>
  </s:Body>
</s:Envelope>`, st.OS.MajorVersion, st.OS.MinorVersion, st.OS.BuildNumber)
		_, _ = w.Write([]byte(resp))

	case strings.HasSuffix(action, "/transfer/Create"):
		shellID := strings.ToUpper(store.NewUUIDv7())
		t.mu.Lock()
		t.winrmShells[shellID] = &winrmShellState{
			ID:       shellID,
			User:     user,
			CWD:      `C:\Users\` + user,
			Commands: make(map[string]*winrmCommandState),
		}
		t.mu.Unlock()
		resp := fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8"?>
<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" xmlns:a="http://schemas.xmlsoap.org/ws/2004/08/addressing" xmlns:w="http://schemas.dmtf.org/wbem/wsman/1/wsman.xsd" xmlns:rsp="http://schemas.microsoft.com/wbem/wsman/1/windows/shell" xmlns:x="http://schemas.xmlsoap.org/ws/2004/09/transfer">
  <s:Header>
    <a:Action>http://schemas.xmlsoap.org/ws/2004/09/transfer/CreateResponse</a:Action>
    <a:RelatesTo>%s</a:RelatesTo>
  </s:Header>
  <s:Body>
    <x:ResourceCreated>
      <a:Address>http://schemas.xmlsoap.org/ws/2004/08/addressing/role/anonymous</a:Address>
      <a:ReferenceParameters>
        <w:ResourceURI>http://schemas.microsoft.com/wbem/wsman/1/windows/shell/cmd</w:ResourceURI>
        <w:SelectorSet><w:Selector Name="ShellId">%s</w:Selector></w:SelectorSet>
      </a:ReferenceParameters>
    </x:ResourceCreated>
    <rsp:Shell><rsp:ShellId>%s</rsp:ShellId></rsp:Shell>
  </s:Body>
</s:Envelope>`, xmlEscape(msgID), shellID, shellID)
		_, _ = w.Write([]byte(resp))

	case strings.HasSuffix(action, "/windows/shell/Command"):
		shellID := extractShellID(body)
		cmdStr := extractXMLTag(body, "Command")
		args := extractAllXMLTags(body, "Arguments")
		fullCmd := strings.TrimSpace(cmdStr + " " + strings.Join(args, " "))
		cmdID := strings.ToUpper(store.NewUUIDv7())

		cwd := `C:\Users\` + user
		t.mu.Lock()
		sh := t.winrmShells[shellID]
		if sh != nil {
			cwd = sh.CWD
		}
		t.mu.Unlock()

		t.recordActivity(r.Context(), "winrm", "COMMAND", r.URL.Path, r.RemoteAddr, 200, fmt.Sprintf("user=%s cmd=%s", user, fullCmd))
		res := t.ExecuteCommand(r.Context(), user, cwd, fullCmd)

		t.mu.Lock()
		if sh == nil {
			sh = &winrmShellState{ID: shellID, User: user, CWD: res.NewCWD, Commands: make(map[string]*winrmCommandState)}
			t.winrmShells[shellID] = sh
		}
		sh.CWD = res.NewCWD
		sh.Commands[cmdID] = &winrmCommandState{
			ID:       cmdID,
			Stdout:   res.Stdout,
			Stderr:   res.Stderr,
			ExitCode: res.ExitCode,
		}
		t.mu.Unlock()

		resp := fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8"?>
<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" xmlns:a="http://schemas.xmlsoap.org/ws/2004/08/addressing" xmlns:rsp="http://schemas.microsoft.com/wbem/wsman/1/windows/shell">
  <s:Header>
    <a:Action>http://schemas.microsoft.com/wbem/wsman/1/windows/shell/CommandResponse</a:Action>
    <a:RelatesTo>%s</a:RelatesTo>
  </s:Header>
  <s:Body>
    <rsp:CommandResponse>
      <rsp:CommandId>%s</rsp:CommandId>
    </rsp:CommandResponse>
  </s:Body>
</s:Envelope>`, xmlEscape(msgID), cmdID)
		_, _ = w.Write([]byte(resp))

	case strings.HasSuffix(action, "/windows/shell/Receive"):
		shellID := extractShellID(body)
		cmdID := extractCommandID(body)
		var outB64, errB64 string
		var exitCode uint32
		t.mu.Lock()
		if sh := t.winrmShells[shellID]; sh != nil {
			if cmdState := sh.Commands[cmdID]; cmdState != nil {
				if !cmdState.Received {
					if cmdState.Stdout != "" {
						outB64 = base64.StdEncoding.EncodeToString([]byte(cmdState.Stdout + "\r\n"))
					}
					if cmdState.Stderr != "" {
						errB64 = base64.StdEncoding.EncodeToString([]byte(cmdState.Stderr + "\r\n"))
					}
					cmdState.Received = true
				}
				exitCode = cmdState.ExitCode
			}
		}
		t.mu.Unlock()

		var streams strings.Builder
		if outB64 != "" {
			fmt.Fprintf(&streams, `<rsp:Stream Name="stdout" CommandId="%s">%s</rsp:Stream>`, cmdID, outB64)
		}
		if errB64 != "" {
			fmt.Fprintf(&streams, `<rsp:Stream Name="stderr" CommandId="%s">%s</rsp:Stream>`, cmdID, errB64)
		}
		resp := fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8"?>
<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" xmlns:a="http://schemas.xmlsoap.org/ws/2004/08/addressing" xmlns:rsp="http://schemas.microsoft.com/wbem/wsman/1/windows/shell">
  <s:Header>
    <a:Action>http://schemas.microsoft.com/wbem/wsman/1/windows/shell/ReceiveResponse</a:Action>
    <a:RelatesTo>%s</a:RelatesTo>
  </s:Header>
  <s:Body>
    <rsp:ReceiveResponse>
      %s
      <rsp:CommandState CommandId="%s" State="http://schemas.microsoft.com/wbem/wsman/1/windows/shell/CommandState/Done">
        <rsp:ExitCode>%d</rsp:ExitCode>
      </rsp:CommandState>
    </rsp:ReceiveResponse>
  </s:Body>
</s:Envelope>`, xmlEscape(msgID), streams.String(), cmdID, exitCode)
		_, _ = w.Write([]byte(resp))

	case strings.HasSuffix(action, "/windows/shell/Signal"):
		resp := fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8"?>
<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" xmlns:a="http://schemas.xmlsoap.org/ws/2004/08/addressing" xmlns:rsp="http://schemas.microsoft.com/wbem/wsman/1/windows/shell">
  <s:Header>
    <a:Action>http://schemas.microsoft.com/wbem/wsman/1/windows/shell/SignalResponse</a:Action>
    <a:RelatesTo>%s</a:RelatesTo>
  </s:Header>
  <s:Body><rsp:SignalResponse/></s:Body>
</s:Envelope>`, xmlEscape(msgID))
		_, _ = w.Write([]byte(resp))

	case strings.HasSuffix(action, "/transfer/Delete"):
		shellID := extractShellID(body)
		t.mu.Lock()
		delete(t.winrmShells, shellID)
		t.mu.Unlock()
		resp := fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8"?>
<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope" xmlns:a="http://schemas.xmlsoap.org/ws/2004/08/addressing">
  <s:Header>
    <a:Action>http://schemas.xmlsoap.org/ws/2004/09/transfer/DeleteResponse</a:Action>
    <a:RelatesTo>%s</a:RelatesTo>
  </s:Header>
  <s:Body/>
</s:Envelope>`, xmlEscape(msgID))
		_, _ = w.Write([]byte(resp))

	default:
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte(`<s:Envelope xmlns:s="http://www.w3.org/2003/05/soap-envelope"><s:Body><s:Fault><s:Reason><s:Text>Unsupported WS-Man Action</s:Text></s:Reason></s:Fault></s:Body></s:Envelope>`))
	}
}

func (t *Twin) authenticateWinRM(st WindowsState, r *http.Request) (string, bool) {
	if st.WinRM.AllowBasic {
		if user, pass, ok := r.BasicAuth(); ok {
			if acct, exists := st.FindUser(user); exists && acct.Enabled && acct.Password == pass {
				return acct.Username, true
			}
		}
	}
	return "", false
}

var (
	reShellID = regexp.MustCompile(`(?i)Name=["']ShellId["'][^>]*>([^<]+)<`)
	reCmdID   = regexp.MustCompile(`(?i)CommandId=["']([^"']+)["']`)
)

func extractSOAPAction(body string) string {
	return strings.TrimSpace(extractXMLTag(body, "Action"))
}

func extractShellID(body string) string {
	if m := reShellID.FindStringSubmatch(body); len(m) == 2 {
		return strings.TrimSpace(m[1])
	}
	return strings.TrimSpace(extractXMLTag(body, "ShellId"))
}

func extractCommandID(body string) string {
	if m := reCmdID.FindStringSubmatch(body); len(m) == 2 {
		return strings.TrimSpace(m[1])
	}
	return strings.TrimSpace(extractXMLTag(body, "CommandId"))
}

func extractXMLTag(body, localName string) string {
	re := regexp.MustCompile(`(?is)<(?:[a-z0-9_-]+:)?` + regexp.QuoteMeta(localName) + `(?:\s[^>]*)?>([^<]*)</(?:[a-z0-9_-]+:)?` + regexp.QuoteMeta(localName) + `>`)
	if m := re.FindStringSubmatch(body); len(m) == 2 {
		return strings.TrimSpace(xmlUnescape(m[1]))
	}
	return ""
}

func extractAllXMLTags(body, localName string) []string {
	re := regexp.MustCompile(`(?is)<(?:[a-z0-9_-]+:)?` + regexp.QuoteMeta(localName) + `(?:\s[^>]*)?>([^<]*)</(?:[a-z0-9_-]+:)?` + regexp.QuoteMeta(localName) + `>`)
	matches := re.FindAllStringSubmatch(body, -1)
	out := make([]string, 0, len(matches))
	for _, m := range matches {
		if len(m) == 2 {
			out = append(out, strings.TrimSpace(xmlUnescape(m[1])))
		}
	}
	return out
}

func xmlEscape(s string) string {
	var b strings.Builder
	_ = xml.EscapeText(&b, []byte(s))
	return b.String()
}

func xmlUnescape(s string) string {
	repl := strings.NewReplacer("&lt;", "<", "&gt;", ">", "&amp;", "&", "&quot;", `"`, "&apos;", "'")
	return repl.Replace(s)
}
