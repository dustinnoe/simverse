package windows

import (
	"bytes"
	"crypto/rand"
	"crypto/subtle"
	"encoding/base64"
	"encoding/binary"
	"encoding/xml"
	"fmt"
	"io"
	"net"
	"net/http"
	"regexp"
	"strings"

	"github.com/dustinnoe/simverse/internal/store"
	"github.com/sonroyaalmerol/go-smb-server/smb/ntlmssp"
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
// Supports Identify (including unauthenticated /wsman-anon/identify), Shell Create/Command/Receive/Signal/Delete,
// HTTP Basic, and NTLM/Negotiate authentication, while returning authentic Microsoft-HTTPAPI/2.0 404 responses
// for all non-WinRM paths so web vulnerability scanners do not misclassify WinRM as a general web server.
func (t *Twin) HandleWinRM(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Server", "Microsoft-HTTPAPI/2.0")

	t.mu.Lock()
	st := t.loadStateLocked(r.Context())
	t.mu.Unlock()

	if !st.WinRM.Enabled {
		http.Error(w, "WinRM service is stopped", http.StatusServiceUnavailable)
		return
	}

	cleanPath := strings.ToLower(strings.TrimRight(r.URL.Path, "/"))
	switch cleanPath {
	case "/wsman", "/wsman-anon/identify", "/wsman-anon":
	default:
		w.Header().Set("Content-Type", "text/html; charset=us-ascii")
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte(`<!DOCTYPE HTML PUBLIC "-//W3C//DTD HTML 4.01//EN""http://www.w3.org/TR/html4/strict.dtd"><HTML><HEAD><TITLE>Not Found</TITLE><META HTTP-EQUIV="Content-Type" Content="text/html; charset=us-ascii"></HEAD><BODY><h2>Not Found</h2><hr><p>HTTP Error 404. The requested resource is not found.</p></BODY></HTML>`))
		return
	}

	if r.Method != http.MethodPost {
		w.Header().Set("Allow", "POST")
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}

	// Unauthenticated WS-Management Identify endpoint used by scanners and WinRM clients.
	if cleanPath == "/wsman-anon/identify" || cleanPath == "/wsman-anon" {
		w.Header().Set("Content-Type", "application/soap+xml;charset=UTF-8")
		_, _ = w.Write([]byte(winrmIdentifyXML(st)))
		return
	}

	// Authenticate request via HTTP Basic or NTLM/Negotiate.
	user, challengeHdr, ok := t.authenticateWinRM(st, r)
	if !ok {
		if challengeHdr != "" {
			w.Header().Set("WWW-Authenticate", challengeHdr)
		} else {
			w.Header().Set("WWW-Authenticate", "Negotiate")
			w.Header().Add("WWW-Authenticate", "NTLM")
			if st.WinRM.AllowBasic {
				w.Header().Add("WWW-Authenticate", `Basic realm="WSMAN"`)
			}
		}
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
		_, _ = w.Write([]byte(winrmIdentifyXML(st)))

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

func winrmIdentifyXML(st WindowsState) string {
	return fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8"?>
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
}

func (t *Twin) authenticateWinRM(st WindowsState, r *http.Request) (string, string, bool) {
	if st.WinRM.AllowBasic {
		if user, pass, ok := r.BasicAuth(); ok {
			if acct, exists := st.FindUser(user); exists && acct.Enabled && acct.Password == pass {
				return acct.Username, "", true
			}
		}
	}

	authHdr := strings.TrimSpace(r.Header.Get("Authorization"))
	if authHdr == "" {
		return "", "", false
	}
	parts := strings.SplitN(authHdr, " ", 2)
	if len(parts) != 2 {
		return "", "", false
	}
	scheme := parts[0]
	if !strings.EqualFold(scheme, "Negotiate") && !strings.EqualFold(scheme, "NTLM") {
		return "", "", false
	}
	rawTok, err := base64.StdEncoding.DecodeString(strings.TrimSpace(parts[1]))
	if err != nil || len(rawTok) < 12 {
		return "", "", false
	}

	isSPNEGO := !bytes.HasPrefix(rawTok, ntlmssp.Signature[:])
	msg := rawTok
	if isSPNEGO {
		msg, err = ntlmssp.UnwrapSPNEGOToken(rawTok)
		if err != nil || len(msg) < 12 {
			return "", "", false
		}
	}
	if !bytes.HasPrefix(msg, ntlmssp.Signature[:]) {
		return "", "", false
	}

	clientKey := r.RemoteAddr
	if host, _, splitErr := net.SplitHostPort(r.RemoteAddr); splitErr == nil && host != "" {
		clientKey = host
	}

	msgType := binary.LittleEndian.Uint32(msg[8:12])
	switch msgType {
	case ntlmssp.MsgNegotiate:
		if _, err := ntlmssp.ParseNegotiateMessage(msg); err != nil {
			return "", "", false
		}
		var challenge [8]byte
		_, _ = rand.Read(challenge[:])
		t.mu.Lock()
		if t.winrmChallenges == nil {
			t.winrmChallenges = make(map[string][8]byte)
		}
		if len(t.winrmChallenges) > 256 {
			clear(t.winrmChallenges)
		}
		t.winrmChallenges[clientKey] = challenge
		t.mu.Unlock()

		challBytes := buildWindowsNTLMChallenge(st, challenge)
		outTok := challBytes
		if isSPNEGO {
			if wrapped, wErr := ntlmssp.WrapSPNEGOChallenge(challBytes); wErr == nil {
				outTok = wrapped
			}
		}
		return "", scheme + " " + base64.StdEncoding.EncodeToString(outTok), false

	case ntlmssp.MsgAuthenticate:
		t.mu.Lock()
		challenge, hasChallenge := t.winrmChallenges[clientKey]
		delete(t.winrmChallenges, clientKey)
		t.mu.Unlock()
		if !hasChallenge {
			return "", "", false
		}
		am, err := ntlmssp.ParseAuthenticateMessage(msg)
		if err != nil {
			return "", "", false
		}
		domain := ntlmssp.UTF16String(am.DomainName)
		user := ntlmssp.UTF16String(am.UserName)
		acct, exists := st.FindUser(user)
		if !exists || !acct.Enabled || len(am.NtChallengeResponse) < 16 {
			return "", "", false
		}
		for _, domCandidate := range []string{domain, st.Domain, st.ComputerName, ""} {
			key := ntlmssp.NTOWFv2(acct.Password, user, domCandidate)
			proof := ntlmssp.ComputeNTProofStr(key, challenge[:], am.NtChallengeResponse)
			if subtle.ConstantTimeCompare(proof, am.NtChallengeResponse[:16]) == 1 {
				return acct.Username, "", true
			}
		}
	}

	return "", "", false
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
