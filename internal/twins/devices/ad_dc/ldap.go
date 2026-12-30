package ad_dc

import (
	"bufio"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf16"
)

// LDAP v3 protocol operation tags (RFC 4511).
const (
	ldapTagBindRequest       byte = 0x60
	ldapTagBindResponse      byte = 0x61
	ldapTagUnbindRequest     byte = 0x42
	ldapTagSearchRequest     byte = 0x63
	ldapTagSearchResultEntry byte = 0x64
	ldapTagSearchResultDone  byte = 0x65
	ldapTagModifyRequest     byte = 0x66
	ldapTagModifyResponse    byte = 0x67
	ldapTagAddRequest        byte = 0x68
	ldapTagAddResponse       byte = 0x69
	ldapTagDelRequest        byte = 0x4A
	ldapTagDelRequestConst   byte = 0x6A
	ldapTagDelResponse       byte = 0x6B
	ldapTagExtendedRequest   byte = 0x77
	ldapTagExtendedResponse  byte = 0x78
)

// LDAP v3 result codes (RFC 4511 §4.1.9).
const (
	ldapResultSuccess                = 0
	ldapResultProtocolError          = 2
	ldapResultAuthMethodNotSupported = 7
	ldapResultNoSuchObject           = 32
	ldapResultInvalidCredentials     = 49
	ldapResultUnwillingToPerform     = 53
	ldapResultEntryAlreadyExists     = 68
)

// Active Directory LDAP bitwise matching rule OIDs.
const (
	oidBitwiseAnd = "1.2.840.113556.1.4.803"
	oidBitwiseOr  = "1.2.840.113556.1.4.804"
	oidStartTLS   = "1.3.6.1.4.1.1466.20037"
)

func (t *Twin) handleLDAPSConn(ctx context.Context, conn net.Conn) error {
	if conn == nil {
		return nil
	}
	defer func() { _ = conn.Close() }()

	tlsCfg, err := t.ldapsTLSConfig()
	if err != nil {
		return fmt.Errorf("ldaps tls config: %w", err)
	}
	tlsConn := tls.Server(conn, tlsCfg)
	if err := tlsConn.HandshakeContext(ctx); err != nil {
		return fmt.Errorf("ldaps handshake: %w", err)
	}
	return t.handleLDAPConn(ctx, tlsConn, true)
}

func (t *Twin) handleLDAPConn(ctx context.Context, conn net.Conn, isTLS bool) error {
	if conn == nil {
		return nil
	}
	defer func() { _ = conn.Close() }()

	remoteAddr := ""
	if conn.RemoteAddr() != nil {
		remoteAddr = conn.RemoteAddr().String()
	}

	protoName := "ldap"
	if isTLS {
		protoName = "ldaps"
	}

	reader := bufio.NewReader(conn)
	boundDN := ""

	for {
		select {
		case <-ctx.Done():
			return nil
		default:
		}
		_ = conn.SetReadDeadline(time.Now().Add(2 * time.Minute))

		msg, err := readBERElement(reader)
		if err != nil {
			if errors.Is(err, io.EOF) || errors.Is(err, net.ErrClosed) {
				return nil
			}
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				return nil
			}
			return err
		}

		if msg.TagByte != berTagSequence || len(msg.Children) < 2 {
			continue
		}
		msgID, err := msg.Children[0].Int64()
		if err != nil {
			continue
		}
		op := msg.Children[1]

		switch op.TagByte {
		case ldapTagUnbindRequest:
			return nil

		case ldapTagBindRequest:
			resp, newBindDN := t.handleLDAPBind(ctx, msgID, op, remoteAddr, protoName, isTLS)
			if newBindDN != "" {
				boundDN = newBindDN
			}
			if _, err := conn.Write(resp); err != nil {
				return err
			}

		case ldapTagSearchRequest:
			packets := t.handleLDAPSearch(ctx, msgID, op)
			for _, pkt := range packets {
				if _, err := conn.Write(pkt); err != nil {
					return err
				}
			}

		case ldapTagAddRequest:
			resp := t.handleLDAPAdd(ctx, msgID, op, boundDN, protoName)
			if _, err := conn.Write(resp); err != nil {
				return err
			}

		case ldapTagModifyRequest:
			resp := t.handleLDAPModify(ctx, msgID, op, boundDN, protoName)
			if _, err := conn.Write(resp); err != nil {
				return err
			}

		case ldapTagDelRequest, ldapTagDelRequestConst:
			resp := t.handleLDAPDelete(ctx, msgID, op, boundDN, protoName)
			if _, err := conn.Write(resp); err != nil {
				return err
			}

		case ldapTagExtendedRequest:
			resp, upgradeTLS := t.handleLDAPExtended(msgID, op, isTLS)
			if _, err := conn.Write(resp); err != nil {
				return err
			}
			if upgradeTLS {
				tlsCfg, err := t.ldapsTLSConfig()
				if err != nil {
					return err
				}
				tlsConn := tls.Server(conn, tlsCfg)
				if err := tlsConn.HandshakeContext(ctx); err != nil {
					return err
				}
				conn = tlsConn
				reader = bufio.NewReader(conn)
				isTLS = true
				protoName = "ldaps"
			}

		default:
			resp := encodeLDAPMessage(msgID, encodeBERAppConstructed(
				int(ldapTagExtendedResponse&0x1F),
				encodeBEREnum(ldapResultUnwillingToPerform),
				encodeBEROctetString(""),
				encodeBEROctetString("unsupported LDAP operation"),
			))
			if _, err := conn.Write(resp); err != nil {
				return err
			}
		}
	}
}

func encodeLDAPMessage(msgID int64, protocolOp []byte) []byte {
	return encodeBERSequence(encodeBERInt(msgID), protocolOp)
}

func encodeLDAPResult(msgID int64, appTag byte, code int, matchedDN, diagnostic string) []byte {
	op := encodeBERConcat(
		appTag,
		encodeBEREnum(int64(code)),
		encodeBEROctetString(matchedDN),
		encodeBEROctetString(diagnostic),
	)
	return encodeLDAPMessage(msgID, op)
}

func (t *Twin) handleLDAPBind(ctx context.Context, msgID int64, op *berElem, remoteAddr, protoName string, isTLS bool) ([]byte, string) {
	if len(op.Children) < 3 {
		return encodeLDAPResult(msgID, ldapTagBindResponse, ldapResultProtocolError, "", "malformed BindRequest"), ""
	}
	name := strings.TrimSpace(op.Children[1].String())
	authElem := op.Children[2]

	// Simple authentication is context tag [0] primitive (0x80).
	if authElem.Class != berClassContext || authElem.TagNumber != 0 {
		t.emitEvent("auth", "warn", protoName, fmt.Sprintf("Unsupported LDAP bind auth mechanism for %q", name), map[string]any{
			"bind_name":   name,
			"remote_addr": remoteAddr,
			"tls":         isTLS,
			"result":      "auth_method_not_supported",
		})
		return encodeLDAPResult(msgID, ldapTagBindResponse, ldapResultAuthMethodNotSupported, "", "only Simple Bind is supported"), ""
	}

	password := authElem.String()

	// Anonymous bind (empty name and empty password): allowed for RootDSE discovery.
	if name == "" && password == "" {
		return encodeLDAPResult(msgID, ldapTagBindResponse, ldapResultSuccess, "", ""), ""
	}

	t.mu.Lock()
	st := t.loadStateLocked(ctx)
	idx := st.findUserIndexByIdentifier(name)
	if idx < 0 {
		t.mu.Unlock()
		t.emitEvent("auth", "warn", protoName, fmt.Sprintf("LDAP bind failed: unknown principal %q", name), map[string]any{
			"bind_name":   name,
			"remote_addr": remoteAddr,
			"tls":         isTLS,
			"reason":      "user_not_found",
			"result_code": ldapResultInvalidCredentials,
		})
		return encodeLDAPResult(msgID, ldapTagBindResponse, ldapResultInvalidCredentials, "",
			"80090308: LdapErr: DSID-0C09044E, comment: AcceptSecurityContext error, data 52e, v4563"), ""
	}

	u := &st.Users[idx]
	if !u.Enabled || (u.UserAccountControl&UACAccountDisable) != 0 {
		sam := u.SAMAccountName
		dn := u.DN
		t.mu.Unlock()
		t.emitEvent("auth", "warn", protoName, fmt.Sprintf("LDAP bind denied: account %s is disabled", sam), map[string]any{
			"bind_name":        name,
			"sam_account_name": sam,
			"dn":               dn,
			"remote_addr":      remoteAddr,
			"tls":              isTLS,
			"reason":           "account_disabled",
			"result_code":      ldapResultInvalidCredentials,
		})
		return encodeLDAPResult(msgID, ldapTagBindResponse, ldapResultInvalidCredentials, "",
			"80090308: LdapErr: DSID-0C09044E, comment: AcceptSecurityContext error, data 533, v4563"), ""
	}

	if u.Locked || (u.UserAccountControl&UACLockout) != 0 {
		sam := u.SAMAccountName
		dn := u.DN
		t.mu.Unlock()
		t.emitEvent("auth", "warn", protoName, fmt.Sprintf("LDAP bind denied: account %s is locked out", sam), map[string]any{
			"bind_name":        name,
			"sam_account_name": sam,
			"dn":               dn,
			"remote_addr":      remoteAddr,
			"tls":              isTLS,
			"reason":           "account_locked",
			"result_code":      ldapResultInvalidCredentials,
		})
		return encodeLDAPResult(msgID, ldapTagBindResponse, ldapResultInvalidCredentials, "",
			"80090308: LdapErr: DSID-0C09044E, comment: AcceptSecurityContext error, data 775, v4563"), ""
	}

	if password != u.Password {
		u.FailedLogins++
		lockedNow := false
		if st.Domain.LockoutThreshold > 0 && u.FailedLogins >= st.Domain.LockoutThreshold {
			u.Locked = true
			u.syncUACFromFlags()
			lockedNow = true
		}
		sam := u.SAMAccountName
		dn := u.DN
		failedCount := u.FailedLogins
		_ = t.saveStateLocked(ctx, st)
		t.mu.Unlock()

		reason := "invalid_password"
		if lockedNow {
			reason = "account_locked_out"
		}
		t.emitEvent("auth", "warn", protoName, fmt.Sprintf("LDAP bind failed for %s: %s", sam, reason), map[string]any{
			"bind_name":        name,
			"sam_account_name": sam,
			"dn":               dn,
			"failed_logins":    failedCount,
			"locked":           lockedNow,
			"remote_addr":      remoteAddr,
			"tls":              isTLS,
			"reason":           reason,
			"result_code":      ldapResultInvalidCredentials,
		})
		return encodeLDAPResult(msgID, ldapTagBindResponse, ldapResultInvalidCredentials, "",
			"80090308: LdapErr: DSID-0C09044E, comment: AcceptSecurityContext error, data 52e, v4563"), ""
	}

	// Successful bind.
	if u.FailedLogins > 0 {
		u.FailedLogins = 0
		_ = t.saveStateLocked(ctx, st)
	}
	sam := u.SAMAccountName
	dn := u.DN
	t.mu.Unlock()

	t.emitEvent("auth", "info", protoName, fmt.Sprintf("LDAP simple bind succeeded for %s", sam), map[string]any{
		"bind_name":        name,
		"sam_account_name": sam,
		"dn":               dn,
		"remote_addr":      remoteAddr,
		"tls":              isTLS,
		"result":           "success",
	})
	return encodeLDAPResult(msgID, ldapTagBindResponse, ldapResultSuccess, "", ""), dn
}

func (t *Twin) handleLDAPSearch(ctx context.Context, msgID int64, op *berElem) [][]byte {
	if len(op.Children) < 8 {
		return [][]byte{encodeLDAPResult(msgID, ldapTagSearchResultDone, ldapResultProtocolError, "", "malformed SearchRequest")}
	}

	baseObject := strings.TrimSpace(op.Children[0].String())
	scope, _ := op.Children[1].Int64()
	sizeLimit, _ := op.Children[3].Int64()
	typesOnly := op.Children[5].Bool()
	filterElem := op.Children[6]
	attrSeq := op.Children[7]

	reqAttrs := make([]string, 0, len(attrSeq.Children))
	for _, a := range attrSeq.Children {
		if s := strings.TrimSpace(a.String()); s != "" {
			reqAttrs = append(reqAttrs, s)
		}
	}

	t.mu.Lock()
	st := t.loadStateLocked(ctx)
	t.mu.Unlock()

	// RootDSE query: baseObject == "" and scope == baseObject (0).
	if baseObject == "" && scope == 0 {
		rootEntry := t.buildRootDSE(st)
		if evalLDAPFilter(filterElem, rootEntry) {
			return [][]byte{
				encodeSearchResultEntry(msgID, rootEntry, reqAttrs, typesOnly),
				encodeLDAPResult(msgID, ldapTagSearchResultDone, ldapResultSuccess, "", ""),
			}
		}
		return [][]byte{encodeLDAPResult(msgID, ldapTagSearchResultDone, ldapResultSuccess, "", "")}
	}

	allEntries := st.allLDAPEntries()
	var out [][]byte
	matched := int64(0)

	for _, entry := range allEntries {
		if !matchesScope(entry.DN, baseObject, scope) {
			continue
		}
		if !evalLDAPFilter(filterElem, entry) {
			continue
		}
		out = append(out, encodeSearchResultEntry(msgID, entry, reqAttrs, typesOnly))
		matched++
		if sizeLimit > 0 && matched >= sizeLimit {
			break
		}
	}

	out = append(out, encodeLDAPResult(msgID, ldapTagSearchResultDone, ldapResultSuccess, "", ""))
	return out
}

func (t *Twin) buildRootDSE(st DeviceState) ldapEntry {
	p := st.effectiveProfile()
	attrs := map[string][]string{
		"defaultNamingContext":    {st.Domain.BaseDN},
		"rootDomainNamingContext": {st.Domain.BaseDN},
		"dnsHostName":             {st.Domain.DNSHostName},
		"supportedLDAPVersion":    {"3"},
		"supportedSASLMechanisms": {"GSSAPI", "GSS-SPNEGO", "EXTERNAL", "DIGEST-MD5"},
		"isSynchronized":          {"TRUE"},
	}

	if p.IsActiveDirectory {
		configNC := "CN=Configuration," + st.Domain.BaseDN
		schemaNC := "CN=Schema," + configNC
		attrs["objectClass"] = []string{"top"}
		attrs["configurationNamingContext"] = []string{configNC}
		attrs["schemaNamingContext"] = []string{schemaNC}
		attrs["namingContexts"] = []string{st.Domain.BaseDN, configNC, schemaNC}
		attrs["domainFunctionality"] = []string{strconv.Itoa(st.Domain.DomainFunctionality)}
		attrs["forestFunctionality"] = []string{strconv.Itoa(st.Domain.ForestFunctionality)}
		attrs["domainControllerFunctionality"] = []string{strconv.Itoa(st.Domain.DCFunctionality)}
		attrs["isGlobalCatalogReady"] = []string{"TRUE"}
		attrs["ldapServiceName"] = []string{fmt.Sprintf("%s:%s$@%s", st.Domain.Name, strings.ToLower(st.Domain.ShortHostname), st.Domain.Realm)}
		attrs["serverName"] = []string{fmt.Sprintf("CN=%s,CN=Servers,CN=Default-First-Site-Name,CN=Sites,%s", st.Domain.ShortHostname, configNC)}
		attrs["currentTime"] = []string{time.Now().UTC().Format("20060102150405.0Z")}
	} else {
		attrs["objectClass"] = []string{"top", "OpenLDAProotDSE"}
		attrs["namingContexts"] = []string{st.Domain.BaseDN}
		attrs["vendorName"] = []string{p.VendorName}
		attrs["vendorVersion"] = []string{p.VendorVersion}
		attrs["supportedExtension"] = []string{oidStartTLS}
	}

	return ldapEntry{DN: "", Attrs: attrs}
}

func matchesScope(entryDN, baseDN string, scope int64) bool {
	if baseDN == "" {
		return scope != 0
	}
	entryLower := strings.ToLower(strings.TrimSpace(entryDN))
	baseLower := strings.ToLower(strings.TrimSpace(baseDN))

	switch scope {
	case 0: // baseObject
		return entryLower == baseLower
	case 1: // singleLevel
		return strings.ToLower(parentDN(entryDN)) == baseLower
	case 2: // wholeSubtree
		return entryLower == baseLower || strings.HasSuffix(entryLower, ","+baseLower)
	default:
		return entryLower == baseLower || strings.HasSuffix(entryLower, ","+baseLower)
	}
}

func lookupAttrValues(entry ldapEntry, attrName string) ([]string, bool) {
	if strings.EqualFold(attrName, "dn") || strings.EqualFold(attrName, "distinguishedName") {
		if entry.DN != "" {
			return []string{entry.DN}, true
		}
	}
	for k, vals := range entry.Attrs {
		if strings.EqualFold(k, attrName) {
			return vals, true
		}
	}
	return nil, false
}

func evalLDAPFilter(f *berElem, entry ldapEntry) bool {
	if f == nil {
		return true
	}
	if f.Class != berClassContext {
		return true
	}

	switch f.TagNumber {
	case 0: // and (0xA0)
		for _, sub := range f.Children {
			if !evalLDAPFilter(sub, entry) {
				return false
			}
		}
		return true

	case 1: // or (0xA1)
		for _, sub := range f.Children {
			if evalLDAPFilter(sub, entry) {
				return true
			}
		}
		return false

	case 2: // not (0xA2)
		if len(f.Children) == 0 {
			return false
		}
		return !evalLDAPFilter(f.Children[0], entry)

	case 3: // equalityMatch (0xA3)
		if len(f.Children) < 2 {
			return false
		}
		attr := f.Children[0].String()
		val := f.Children[1].String()
		vals, ok := lookupAttrValues(entry, attr)
		if !ok {
			return false
		}
		for _, v := range vals {
			if strings.EqualFold(v, val) {
				return true
			}
		}
		return false

	case 4: // substrings (0xA4)
		if len(f.Children) < 2 {
			return false
		}
		attr := f.Children[0].String()
		subSeq := f.Children[1]
		vals, ok := lookupAttrValues(entry, attr)
		if !ok {
			return false
		}
		for _, v := range vals {
			if matchSubstrings(v, subSeq.Children) {
				return true
			}
		}
		return false

	case 5: // greaterOrEqual (0xA5)
		if len(f.Children) < 2 {
			return false
		}
		return compareAttr(entry, f.Children[0].String(), f.Children[1].String(), true)

	case 6: // lessOrEqual (0xA6)
		if len(f.Children) < 2 {
			return false
		}
		return compareAttr(entry, f.Children[0].String(), f.Children[1].String(), false)

	case 7: // present (0x87)
		attr := f.String()
		if strings.EqualFold(attr, "objectClass") {
			return true
		}
		vals, ok := lookupAttrValues(entry, attr)
		return ok && len(vals) > 0

	case 8: // approxMatch (0xA8)
		if len(f.Children) < 2 {
			return false
		}
		attr := f.Children[0].String()
		val := strings.ToLower(f.Children[1].String())
		vals, ok := lookupAttrValues(entry, attr)
		if !ok {
			return false
		}
		for _, v := range vals {
			if strings.Contains(strings.ToLower(v), val) {
				return true
			}
		}
		return false

	case 9: // extensibleMatch (0xA9)
		var ruleOID, attrType, matchVal string
		for _, c := range f.Children {
			if c.Class != berClassContext {
				continue
			}
			switch c.TagNumber {
			case 1:
				ruleOID = c.String()
			case 2:
				attrType = c.String()
			case 3:
				matchVal = c.String()
			}
		}
		if attrType == "" {
			return false
		}
		vals, ok := lookupAttrValues(entry, attrType)
		if !ok {
			return false
		}
		switch ruleOID {
		case oidBitwiseAnd, oidBitwiseOr:
			mask, err := strconv.ParseInt(matchVal, 10, 64)
			if err != nil {
				return false
			}
			for _, v := range vals {
				iv, err := strconv.ParseInt(v, 10, 64)
				if err != nil {
					continue
				}
				if ruleOID == oidBitwiseAnd && (iv&mask) == mask {
					return true
				}
				if ruleOID == oidBitwiseOr && (iv&mask) != 0 {
					return true
				}
			}
			return false
		default:
			for _, v := range vals {
				if strings.EqualFold(v, matchVal) {
					return true
				}
			}
			return false
		}

	default:
		return false
	}
}

func matchSubstrings(candidate string, parts []*berElem) bool {
	lower := strings.ToLower(candidate)
	pos := 0
	for _, p := range parts {
		if p.Class != berClassContext {
			continue
		}
		sub := strings.ToLower(p.String())
		switch p.TagNumber {
		case 0: // initial
			if !strings.HasPrefix(lower, sub) {
				return false
			}
			pos = len(sub)
		case 1: // any
			idx := strings.Index(lower[pos:], sub)
			if idx < 0 {
				return false
			}
			pos += idx + len(sub)
		case 2: // final
			if !strings.HasSuffix(lower[pos:], sub) {
				return false
			}
			pos = len(lower)
		}
	}
	return true
}

func compareAttr(entry ldapEntry, attr, target string, greaterOrEqual bool) bool {
	vals, ok := lookupAttrValues(entry, attr)
	if !ok {
		return false
	}
	tNum, tErr := strconv.ParseInt(target, 10, 64)
	for _, v := range vals {
		if tErr == nil {
			if vNum, vErr := strconv.ParseInt(v, 10, 64); vErr == nil {
				if greaterOrEqual && vNum >= tNum {
					return true
				}
				if !greaterOrEqual && vNum <= tNum {
					return true
				}
				continue
			}
		}
		cmp := strings.Compare(strings.ToLower(v), strings.ToLower(target))
		if greaterOrEqual && cmp >= 0 {
			return true
		}
		if !greaterOrEqual && cmp <= 0 {
			return true
		}
	}
	return false
}

func encodeSearchResultEntry(msgID int64, entry ldapEntry, reqAttrs []string, typesOnly bool) []byte {
	includeAll := len(reqAttrs) == 0
	wantSet := make(map[string]bool, len(reqAttrs))
	for _, a := range reqAttrs {
		if a == "*" || a == "+" {
			includeAll = true
		} else {
			wantSet[strings.ToLower(a)] = true
		}
	}

	keys := make([]string, 0, len(entry.Attrs))
	for k := range entry.Attrs {
		if includeAll || wantSet[strings.ToLower(k)] {
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)

	attrParts := make([][]byte, 0, len(keys))
	for _, k := range keys {
		vals := entry.Attrs[k]
		valParts := make([][]byte, 0, len(vals))
		if !typesOnly {
			for _, v := range vals {
				valParts = append(valParts, encodeBEROctetString(v))
			}
		}
		attrParts = append(attrParts, encodeBERSequence(
			encodeBEROctetString(k),
			encodeBERSet(valParts...),
		))
	}

	op := encodeBERConcat(
		ldapTagSearchResultEntry,
		encodeBEROctetString(entry.DN),
		encodeBERSequence(attrParts...),
	)
	return encodeLDAPMessage(msgID, op)
}

func (t *Twin) handleLDAPAdd(ctx context.Context, msgID int64, op *berElem, boundDN, protoName string) []byte {
	if len(op.Children) < 2 {
		return encodeLDAPResult(msgID, ldapTagAddResponse, ldapResultProtocolError, "", "malformed AddRequest")
	}
	dn := strings.TrimSpace(op.Children[0].String())
	if dn == "" {
		return encodeLDAPResult(msgID, ldapTagAddResponse, ldapResultProtocolError, "", "empty entry DN")
	}

	attrs := make(map[string][]string)
	for _, attrSeq := range op.Children[1].Children {
		if len(attrSeq.Children) < 2 {
			continue
		}
		attrName := strings.TrimSpace(attrSeq.Children[0].String())
		vals := make([]string, 0, len(attrSeq.Children[1].Children))
		for _, v := range attrSeq.Children[1].Children {
			vals = append(vals, v.String())
		}
		attrs[strings.ToLower(attrName)] = vals
	}

	t.mu.Lock()
	st := t.loadStateLocked(ctx)
	if st.hasDN(dn) {
		t.mu.Unlock()
		return encodeLDAPResult(msgID, ldapTagAddResponse, ldapResultEntryAlreadyExists, dn, "entry already exists")
	}

	classes := attrs["objectclass"]
	now := time.Now().UTC().Format(time.RFC3339)
	firstVal := func(k string) string {
		if v := attrs[strings.ToLower(k)]; len(v) > 0 {
			return v[0]
		}
		return ""
	}
	hasClass := func(names ...string) bool {
		for _, c := range classes {
			for _, want := range names {
				if strings.EqualFold(c, want) {
					return true
				}
			}
		}
		return false
	}

	objKind := "custom"
	switch {
	case hasClass("computer"):
		objKind = "computer"
		cn := firstVal("cn")
		if cn == "" {
			cn = rdnValue(dn)
		}
		sam := firstVal("samaccountname")
		if sam == "" {
			sam = strings.ToUpper(cn) + "$"
		}
		uac := UACWorkstationTrust
		if raw := firstVal("useraccountcontrol"); raw != "" {
			if parsed, err := strconv.Atoi(raw); err == nil {
				uac = parsed
			}
		}
		st.Computers = append(st.Computers, DirectoryComputer{
			CN:                     cn,
			SAMAccountName:         sam,
			DN:                     dn,
			DNSHostName:            firstVal("dnshostname"),
			OperatingSystem:        firstVal("operatingsystem"),
			OperatingSystemVersion: firstVal("operatingsystemversion"),
			Description:            firstVal("description"),
			UserAccountControl:     uac,
			Enabled:                (uac & UACAccountDisable) == 0,
			SPNs:                   slices.Clone(attrs["serviceprincipalname"]),
			SID:                    st.allocSID(),
		})

	case hasClass("user", "person", "inetorgperson", "posixaccount"):
		objKind = "user"
		cn := firstVal("cn")
		if cn == "" {
			cn = rdnValue(dn)
		}
		sam := firstVal("samaccountname")
		if sam == "" {
			sam = firstVal("uid")
		}
		if sam == "" {
			sam = cn
		}
		uid := firstVal("uid")
		if uid == "" {
			uid = sam
		}
		upn := firstVal("userprincipalname")
		if upn == "" {
			upn = strings.ToLower(sam) + "@" + st.Domain.Name
		}
		uac := UACDefaultEnabledUser
		if raw := firstVal("useraccountcontrol"); raw != "" {
			if parsed, err := strconv.Atoi(raw); err == nil {
				uac = parsed
			}
		}
		pass := firstVal("userpassword")
		if pass == "" {
			pass = decodeUnicodePwd(firstVal("unicodepwd"))
		}
		u := DirectoryUser{
			SAMAccountName:     sam,
			CN:                 cn,
			DN:                 dn,
			UID:                uid,
			UserPrincipalName:  upn,
			DisplayName:        firstVal("displayname"),
			GivenName:          firstVal("givenname"),
			SN:                 firstVal("sn"),
			Mail:               firstVal("mail"),
			Title:              firstVal("title"),
			Department:         firstVal("department"),
			Description:        firstVal("description"),
			Password:           pass,
			UserAccountControl: uac,
			SPNs:               slices.Clone(attrs["serviceprincipalname"]),
			SID:                st.allocSID(),
			WhenCreated:        now,
			WhenChanged:        now,
		}
		u.syncFlagsFromUAC()
		if u.DisplayName == "" {
			u.DisplayName = cn
		}
		st.Users = append(st.Users, u)

	case hasClass("group", "groupofnames", "posixgroup"):
		objKind = "group"
		cn := firstVal("cn")
		if cn == "" {
			cn = rdnValue(dn)
		}
		sam := firstVal("samaccountname")
		if sam == "" {
			sam = cn
		}
		st.Groups = append(st.Groups, DirectoryGroup{
			CN:             cn,
			SAMAccountName: sam,
			DN:             dn,
			Description:    firstVal("description"),
			GroupType:      -2147483646,
			Members:        slices.Clone(attrs["member"]),
			SID:            st.allocSID(),
		})

	case hasClass("organizationalunit"):
		objKind = "ou"
		name := firstVal("ou")
		if name == "" {
			name = rdnValue(dn)
		}
		st.OUs = append(st.OUs, DirectoryOU{
			Name:        name,
			DN:          dn,
			Description: firstVal("description"),
			ManagedBy:   firstVal("managedby"),
		})

	default:
		preserved := make(map[string][]string)
		for _, attrSeq := range op.Children[1].Children {
			if len(attrSeq.Children) < 2 {
				continue
			}
			k := strings.TrimSpace(attrSeq.Children[0].String())
			vals := make([]string, 0, len(attrSeq.Children[1].Children))
			for _, v := range attrSeq.Children[1].Children {
				vals = append(vals, v.String())
			}
			preserved[k] = vals
		}
		st.CustomEntries = append(st.CustomEntries, CustomEntry{DN: dn, Attributes: preserved})
	}

	st.syncGroupMemberships()
	_ = t.saveStateLocked(ctx, st)
	t.mu.Unlock()

	t.emitEvent("audit", "info", protoName, fmt.Sprintf("LDAP entry added: %s (%s)", dn, objKind), map[string]any{
		"action":   "ldap_add",
		"dn":       dn,
		"kind":     objKind,
		"bound_dn": boundDN,
	})
	return encodeLDAPResult(msgID, ldapTagAddResponse, ldapResultSuccess, "", "")
}

func (t *Twin) handleLDAPModify(ctx context.Context, msgID int64, op *berElem, boundDN, protoName string) []byte {
	if len(op.Children) < 2 {
		return encodeLDAPResult(msgID, ldapTagModifyResponse, ldapResultProtocolError, "", "malformed ModifyRequest")
	}
	dn := strings.TrimSpace(op.Children[0].String())
	changesSeq := op.Children[1]

	t.mu.Lock()
	st := t.loadStateLocked(ctx)

	uIdx := st.findUserIndexByDN(dn)
	gIdx := st.findGroupIndexByDN(dn)
	cIdx := st.findComputerIndexByDN(dn)
	oIdx := st.findOUIndexByDN(dn)
	eIdx := st.findCustomIndexByDN(dn)

	if uIdx < 0 && gIdx < 0 && cIdx < 0 && oIdx < 0 && eIdx < 0 {
		t.mu.Unlock()
		return encodeLDAPResult(msgID, ldapTagModifyResponse, ldapResultNoSuchObject, dn, "no such object")
	}

	severity := "info"
	modifiedAttrs := make([]string, 0, len(changesSeq.Children))
	now := time.Now().UTC().Format(time.RFC3339)

	for _, ch := range changesSeq.Children {
		if len(ch.Children) < 2 {
			continue
		}
		modOp, _ := ch.Children[0].Int64() // 0=add, 1=delete, 2=replace
		modAttr := ch.Children[1]
		if len(modAttr.Children) < 2 {
			continue
		}
		attrName := strings.TrimSpace(modAttr.Children[0].String())
		attrLower := strings.ToLower(attrName)
		vals := make([]string, 0, len(modAttr.Children[1].Children))
		for _, v := range modAttr.Children[1].Children {
			vals = append(vals, v.String())
		}
		modifiedAttrs = append(modifiedAttrs, attrName)

		firstOrEmpty := ""
		if len(vals) > 0 {
			firstOrEmpty = vals[0]
		}

		switch {
		case uIdx >= 0:
			u := &st.Users[uIdx]
			u.WhenChanged = now
			switch attrLower {
			case "useraccountcontrol":
				if modOp == 2 || modOp == 0 {
					if parsed, err := strconv.Atoi(firstOrEmpty); err == nil {
						u.UserAccountControl = parsed
						u.syncFlagsFromUAC()
						if !u.Enabled || u.Locked {
							severity = "warn"
						}
					}
				}
			case "lockouttime":
				if firstOrEmpty == "0" || modOp == 1 {
					u.Locked = false
					u.FailedLogins = 0
					u.syncUACFromFlags()
				}
			case "description":
				if modOp == 1 {
					u.Description = ""
				} else {
					u.Description = firstOrEmpty
				}
			case "title":
				if modOp == 1 {
					u.Title = ""
				} else {
					u.Title = firstOrEmpty
				}
			case "department":
				if modOp == 1 {
					u.Department = ""
				} else {
					u.Department = firstOrEmpty
				}
			case "mail":
				if modOp == 1 {
					u.Mail = ""
				} else {
					u.Mail = firstOrEmpty
				}
			case "displayname":
				if modOp == 1 {
					u.DisplayName = ""
				} else {
					u.DisplayName = firstOrEmpty
				}
			case "givenname":
				if modOp == 1 {
					u.GivenName = ""
				} else {
					u.GivenName = firstOrEmpty
				}
			case "sn":
				if modOp == 1 {
					u.SN = ""
				} else {
					u.SN = firstOrEmpty
				}
			case "userprincipalname":
				if modOp != 1 && firstOrEmpty != "" {
					u.UserPrincipalName = firstOrEmpty
				}
			case "userpassword":
				if modOp != 1 {
					u.Password = firstOrEmpty
					severity = "warn"
				}
			case "unicodepwd":
				if modOp != 1 {
					u.Password = decodeUnicodePwd(firstOrEmpty)
					severity = "warn"
				}
			case "serviceprincipalname":
				u.SPNs = applyMultiValMod(u.SPNs, modOp, vals)
				severity = "warn"
			}

		case gIdx >= 0:
			g := &st.Groups[gIdx]
			switch attrLower {
			case "member":
				g.Members = applyMultiValMod(g.Members, modOp, vals)
				if st.isPrivilegedGroup(*g) {
					severity = "warn"
				}
			case "description":
				if modOp == 1 {
					g.Description = ""
				} else {
					g.Description = firstOrEmpty
				}
			}

		case cIdx >= 0:
			c := &st.Computers[cIdx]
			switch attrLower {
			case "description":
				if modOp == 1 {
					c.Description = ""
				} else {
					c.Description = firstOrEmpty
				}
			case "operatingsystem":
				if modOp == 1 {
					c.OperatingSystem = ""
				} else {
					c.OperatingSystem = firstOrEmpty
				}
			case "operatingsystemversion":
				if modOp == 1 {
					c.OperatingSystemVersion = ""
				} else {
					c.OperatingSystemVersion = firstOrEmpty
				}
			case "dnshostname":
				if modOp == 1 {
					c.DNSHostName = ""
				} else {
					c.DNSHostName = firstOrEmpty
				}
			case "useraccountcontrol":
				if parsed, err := strconv.Atoi(firstOrEmpty); err == nil {
					c.UserAccountControl = parsed
					c.Enabled = (parsed & UACAccountDisable) == 0
				}
			case "serviceprincipalname":
				c.SPNs = applyMultiValMod(c.SPNs, modOp, vals)
			}

		case oIdx >= 0:
			o := &st.OUs[oIdx]
			switch attrLower {
			case "description":
				if modOp == 1 {
					o.Description = ""
				} else {
					o.Description = firstOrEmpty
				}
			case "managedby":
				if modOp == 1 {
					o.ManagedBy = ""
				} else {
					o.ManagedBy = firstOrEmpty
				}
			}

		case eIdx >= 0:
			ce := &st.CustomEntries[eIdx]
			if ce.Attributes == nil {
				ce.Attributes = make(map[string][]string)
			}
			key := attrName
			for existing := range ce.Attributes {
				if strings.EqualFold(existing, attrName) {
					key = existing
					break
				}
			}
			ce.Attributes[key] = applyMultiValMod(ce.Attributes[key], modOp, vals)
		}
	}

	st.syncGroupMemberships()
	_ = t.saveStateLocked(ctx, st)
	t.mu.Unlock()

	t.emitEvent("audit", severity, protoName, fmt.Sprintf("LDAP entry modified: %s (%s)", dn, strings.Join(modifiedAttrs, ", ")), map[string]any{
		"action":     "ldap_modify",
		"dn":         dn,
		"attributes": modifiedAttrs,
		"bound_dn":   boundDN,
	})
	return encodeLDAPResult(msgID, ldapTagModifyResponse, ldapResultSuccess, "", "")
}

func (t *Twin) handleLDAPDelete(ctx context.Context, msgID int64, op *berElem, boundDN, protoName string) []byte {
	dn := strings.TrimSpace(op.String())
	if dn == "" {
		return encodeLDAPResult(msgID, ldapTagDelResponse, ldapResultProtocolError, "", "empty delete DN")
	}

	t.mu.Lock()
	st := t.loadStateLocked(ctx)
	deleted := false

	if idx := st.findUserIndexByDN(dn); idx >= 0 {
		removedDN := st.Users[idx].DN
		st.Users = append(st.Users[:idx], st.Users[idx+1:]...)
		for gi := range st.Groups {
			st.Groups[gi].Members, _ = removeFold(st.Groups[gi].Members, removedDN)
		}
		deleted = true
	} else if idx := st.findGroupIndexByDN(dn); idx >= 0 {
		st.Groups = append(st.Groups[:idx], st.Groups[idx+1:]...)
		deleted = true
	} else if idx := st.findComputerIndexByDN(dn); idx >= 0 {
		st.Computers = append(st.Computers[:idx], st.Computers[idx+1:]...)
		deleted = true
	} else if idx := st.findOUIndexByDN(dn); idx >= 0 {
		st.OUs = append(st.OUs[:idx], st.OUs[idx+1:]...)
		deleted = true
	} else if idx := st.findCustomIndexByDN(dn); idx >= 0 {
		st.CustomEntries = append(st.CustomEntries[:idx], st.CustomEntries[idx+1:]...)
		deleted = true
	}

	if !deleted {
		t.mu.Unlock()
		return encodeLDAPResult(msgID, ldapTagDelResponse, ldapResultNoSuchObject, dn, "no such object")
	}

	st.syncGroupMemberships()
	_ = t.saveStateLocked(ctx, st)
	t.mu.Unlock()

	t.emitEvent("audit", "warn", protoName, fmt.Sprintf("LDAP entry deleted: %s", dn), map[string]any{
		"action":   "ldap_delete",
		"dn":       dn,
		"bound_dn": boundDN,
	})
	return encodeLDAPResult(msgID, ldapTagDelResponse, ldapResultSuccess, "", "")
}

func (t *Twin) handleLDAPExtended(msgID int64, op *berElem, alreadyTLS bool) ([]byte, bool) {
	oidElem := op.findContext(0)
	if oidElem != nil && oidElem.String() == oidStartTLS {
		if alreadyTLS {
			return encodeLDAPResult(msgID, ldapTagExtendedResponse, ldapResultUnwillingToPerform, "", "TLS already active"), false
		}
		respOp := encodeBERConcat(
			ldapTagExtendedResponse,
			encodeBEREnum(ldapResultSuccess),
			encodeBEROctetString(""),
			encodeBEROctetString(""),
			encodeBERContextPrimitive(10, []byte(oidStartTLS)),
		)
		return encodeLDAPMessage(msgID, respOp), true
	}
	return encodeLDAPResult(msgID, ldapTagExtendedResponse, ldapResultUnwillingToPerform, "", "unsupported extended operation"), false
}

func applyMultiValMod(existing []string, modOp int64, vals []string) []string {
	switch modOp {
	case 0: // add
		out := slices.Clone(existing)
		for _, v := range vals {
			if !containsFold(out, v) {
				out = append(out, v)
			}
		}
		return out
	case 1: // delete
		if len(vals) == 0 {
			return nil
		}
		out := slices.Clone(existing)
		for _, v := range vals {
			out, _ = removeFold(out, v)
		}
		return out
	case 2: // replace
		return slices.Clone(vals)
	default:
		return existing
	}
}

func decodeUnicodePwd(raw string) string {
	if raw == "" {
		return ""
	}
	// AD unicodePwd is UTF-16LE wrapped in double quotes (e.g. `"NewPass"`).
	b := []byte(raw)
	if len(b) >= 4 && len(b)%2 == 0 && b[1] == 0x00 && b[len(b)-1] == 0x00 {
		u16 := make([]uint16, len(b)/2)
		for i := range u16 {
			u16[i] = uint16(b[2*i]) | uint16(b[2*i+1])<<8
		}
		decoded := string(utf16.Decode(u16))
		return strings.Trim(decoded, `"`)
	}
	return strings.Trim(raw, `"`)
}
