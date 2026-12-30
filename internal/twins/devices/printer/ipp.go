package printer

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"
)

// RFC 8010 IPP delimiter tags.
const (
	ippTagOperationAttributes   byte = 0x01
	ippTagJobAttributes         byte = 0x02
	ippTagEndOfAttributes       byte = 0x03
	ippTagPrinterAttributes     byte = 0x04
	ippTagUnsupportedAttributes byte = 0x05
)

// RFC 8010 IPP value tags.
const (
	ippTagInteger             byte = 0x21
	ippTagBoolean             byte = 0x22
	ippTagEnum                byte = 0x23
	ippTagTextWithoutLanguage byte = 0x41
	ippTagNameWithoutLanguage byte = 0x42
	ippTagKeyword             byte = 0x44
	ippTagURI                 byte = 0x45
	ippTagCharset             byte = 0x47
	ippTagNaturalLanguage     byte = 0x48
	ippTagMimeMediaType       byte = 0x49
)

// RFC 8011 IPP operation IDs.
const (
	ippOpPrintJob             uint16 = 0x0002
	ippOpValidateJob          uint16 = 0x0004
	ippOpCancelJob            uint16 = 0x0008
	ippOpGetJobAttributes     uint16 = 0x0009
	ippOpGetJobs              uint16 = 0x000A
	ippOpGetPrinterAttributes uint16 = 0x000B
)

// RFC 8011 IPP status codes.
const (
	ippStatusOK                         uint16 = 0x0000
	ippStatusClientErrorBadRequest      uint16 = 0x0400
	ippStatusClientErrorNotFound        uint16 = 0x0406
	ippStatusClientErrorNotPossible     uint16 = 0x040E
	ippStatusServerErrorOpNotSupported  uint16 = 0x0501
	ippStatusServerErrorVersionNotSupp  uint16 = 0x0503
)

// ippAttrValue holds one typed value inside an IPP attribute.
type ippAttrValue struct {
	Tag   byte
	Value any // string, int32, bool, or []byte
}

// ippAttr represents a single (possibly multi-valued) IPP attribute.
type ippAttr struct {
	Name   string
	Values []ippAttrValue
}

// ippGroup represents one IPP attribute group (operation, job, or printer attributes).
type ippGroup struct {
	Tag   byte
	Attrs []ippAttr
}

// ippMessage represents a decoded RFC 8010 IPP request or response packet.
type ippMessage struct {
	VersionMajor byte
	VersionMinor byte
	Code         uint16 // operation-id for requests, status-code for responses
	RequestID    uint32
	Groups       []ippGroup
	Data         []byte
}

func (m *ippMessage) attrString(groupTag byte, name string) (string, bool) {
	for _, g := range m.Groups {
		if groupTag != 0 && g.Tag != groupTag {
			continue
		}
		for _, a := range g.Attrs {
			if a.Name == name && len(a.Values) > 0 {
				switch v := a.Values[0].Value.(type) {
				case string:
					return v, true
				case []byte:
					return string(v), true
				}
			}
		}
	}
	return "", false
}

func (m *ippMessage) attrStrings(groupTag byte, name string) []string {
	var out []string
	for _, g := range m.Groups {
		if groupTag != 0 && g.Tag != groupTag {
			continue
		}
		for _, a := range g.Attrs {
			if a.Name == name {
				for _, val := range a.Values {
					switch v := val.Value.(type) {
					case string:
						out = append(out, v)
					case []byte:
						out = append(out, string(v))
					}
				}
			}
		}
	}
	return out
}

func (m *ippMessage) attrInt(groupTag byte, name string) (int32, bool) {
	for _, g := range m.Groups {
		if groupTag != 0 && g.Tag != groupTag {
			continue
		}
		for _, a := range g.Attrs {
			if a.Name == name && len(a.Values) > 0 {
				if v, ok := a.Values[0].Value.(int32); ok {
					return v, true
				}
			}
		}
	}
	return 0, false
}

func decodeIPPMessage(raw []byte) (*ippMessage, error) {
	if len(raw) < 9 {
		return nil, fmt.Errorf("ipp packet too short (%d bytes)", len(raw))
	}
	msg := &ippMessage{
		VersionMajor: raw[0],
		VersionMinor: raw[1],
		Code:         binary.BigEndian.Uint16(raw[2:4]),
		RequestID:    binary.BigEndian.Uint32(raw[4:8]),
	}

	pos := 8
	var curGroup *ippGroup
	foundEnd := false

	for pos < len(raw) {
		tag := raw[pos]
		pos++

		if tag == ippTagEndOfAttributes {
			foundEnd = true
			break
		}

		// Delimiter tags are 0x00..0x0F.
		if tag <= 0x0F {
			msg.Groups = append(msg.Groups, ippGroup{Tag: tag})
			curGroup = &msg.Groups[len(msg.Groups)-1]
			continue
		}

		if curGroup == nil {
			return nil, fmt.Errorf("ipp attribute value tag 0x%02x appeared before any attribute group tag", tag)
		}
		if pos+2 > len(raw) {
			return nil, fmt.Errorf("truncated ipp attribute name length at offset %d", pos)
		}
		nameLen := int(binary.BigEndian.Uint16(raw[pos : pos+2]))
		pos += 2
		if pos+nameLen+2 > len(raw) {
			return nil, fmt.Errorf("truncated ipp attribute name/value length at offset %d", pos)
		}
		name := string(raw[pos : pos+nameLen])
		pos += nameLen

		valLen := int(binary.BigEndian.Uint16(raw[pos : pos+2]))
		pos += 2
		if pos+valLen > len(raw) {
			return nil, fmt.Errorf("truncated ipp attribute value (%d bytes) at offset %d", valLen, pos)
		}
		valBytes := raw[pos : pos+valLen]
		pos += valLen

		val := decodeIPPValue(tag, valBytes)
		if nameLen == 0 {
			// Additional value for the preceding attribute.
			if len(curGroup.Attrs) == 0 {
				return nil, fmt.Errorf("ipp additional value without preceding attribute name")
			}
			last := &curGroup.Attrs[len(curGroup.Attrs)-1]
			last.Values = append(last.Values, val)
		} else {
			curGroup.Attrs = append(curGroup.Attrs, ippAttr{
				Name:   name,
				Values: []ippAttrValue{val},
			})
		}
	}

	if !foundEnd {
		return nil, fmt.Errorf("ipp packet missing end-of-attributes tag (0x03)")
	}
	if pos < len(raw) {
		msg.Data = append([]byte(nil), raw[pos:]...)
	}
	return msg, nil
}

func decodeIPPValue(tag byte, b []byte) ippAttrValue {
	switch tag {
	case ippTagInteger, ippTagEnum:
		if len(b) == 4 {
			return ippAttrValue{Tag: tag, Value: int32(binary.BigEndian.Uint32(b))}
		}
	case ippTagBoolean:
		if len(b) == 1 {
			return ippAttrValue{Tag: tag, Value: b[0] != 0}
		}
	case ippTagTextWithoutLanguage, ippTagNameWithoutLanguage, ippTagKeyword,
		ippTagURI, ippTagCharset, ippTagNaturalLanguage, ippTagMimeMediaType:
		return ippAttrValue{Tag: tag, Value: string(b)}
	}
	cp := make([]byte, len(b))
	copy(cp, b)
	return ippAttrValue{Tag: tag, Value: cp}
}

func encodeIPPMessage(msg *ippMessage) []byte {
	var buf bytes.Buffer
	buf.WriteByte(msg.VersionMajor)
	buf.WriteByte(msg.VersionMinor)
	var u16 [2]byte
	var u32 [4]byte
	binary.BigEndian.PutUint16(u16[:], msg.Code)
	buf.Write(u16[:])
	binary.BigEndian.PutUint32(u32[:], msg.RequestID)
	buf.Write(u32[:])

	for _, g := range msg.Groups {
		buf.WriteByte(g.Tag)
		for _, a := range g.Attrs {
			for idx, v := range a.Values {
				buf.WriteByte(v.Tag)
				if idx == 0 {
					binary.BigEndian.PutUint16(u16[:], uint16(len(a.Name)))
					buf.Write(u16[:])
					buf.WriteString(a.Name)
				} else {
					buf.Write([]byte{0x00, 0x00})
				}
				valBytes := encodeIPPValue(v)
				binary.BigEndian.PutUint16(u16[:], uint16(len(valBytes)))
				buf.Write(u16[:])
				buf.Write(valBytes)
			}
		}
	}
	buf.WriteByte(ippTagEndOfAttributes)
	if len(msg.Data) > 0 {
		buf.Write(msg.Data)
	}
	return buf.Bytes()
}

func encodeIPPValue(v ippAttrValue) []byte {
	switch val := v.Value.(type) {
	case int32:
		var b [4]byte
		binary.BigEndian.PutUint32(b[:], uint32(val))
		return b[:]
	case int:
		var b [4]byte
		binary.BigEndian.PutUint32(b[:], uint32(int32(val)))
		return b[:]
	case bool:
		if val {
			return []byte{0x01}
		}
		return []byte{0x00}
	case string:
		return []byte(val)
	case []byte:
		return val
	default:
		return nil
	}
}

func ippStringAttr(tag byte, name, val string) ippAttr {
	return ippAttr{Name: name, Values: []ippAttrValue{{Tag: tag, Value: val}}}
}

func ippMultiStringAttr(tag byte, name string, vals ...string) ippAttr {
	out := make([]ippAttrValue, len(vals))
	for i, s := range vals {
		out[i] = ippAttrValue{Tag: tag, Value: s}
	}
	return ippAttr{Name: name, Values: out}
}

func ippIntAttr(tag byte, name string, val int32) ippAttr {
	return ippAttr{Name: name, Values: []ippAttrValue{{Tag: tag, Value: val}}}
}

func ippMultiEnumAttr(name string, vals ...int32) ippAttr {
	out := make([]ippAttrValue, len(vals))
	for i, v := range vals {
		out[i] = ippAttrValue{Tag: ippTagEnum, Value: v}
	}
	return ippAttr{Name: name, Values: out}
}

func ippBoolAttr(name string, val bool) ippAttr {
	return ippAttr{Name: name, Values: []ippAttrValue{{Tag: ippTagBoolean, Value: val}}}
}

// handleIPP handles HTTP requests arriving on port 631 (IPP RFC 8010/8011).
func (t *Twin) handleIPP(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodGet || r.Method == http.MethodHead {
		// Browsers and health checks hitting :631 via GET get the EWS page/API.
		t.HandleHTTP(w, r)
		return
	}
	if r.Method != http.MethodPost {
		w.WriteHeader(http.StatusMethodNotAllowed)
		return
	}

	raw, err := io.ReadAll(io.LimitReader(r.Body, maxJobBytes+64*1024))
	if err != nil {
		http.Error(w, "failed to read IPP body", http.StatusBadRequest)
		return
	}

	reqMsg, err := decodeIPPMessage(raw)
	if err != nil {
		resp := t.buildIPPError(1, 1, 0, ippStatusClientErrorBadRequest, err.Error())
		writeIPPResponse(w, resp)
		return
	}

	// Validate supported IPP versions (1.0, 1.1, 2.0, 2.1, 2.2).
	if reqMsg.VersionMajor < 1 || reqMsg.VersionMajor > 2 {
		resp := t.buildIPPError(1, 1, reqMsg.RequestID, ippStatusServerErrorVersionNotSupp,
			fmt.Sprintf("unsupported IPP version %d.%d", reqMsg.VersionMajor, reqMsg.VersionMinor))
		writeIPPResponse(w, resp)
		return
	}

	var resp *ippMessage
	switch reqMsg.Code {
	case ippOpGetPrinterAttributes:
		resp = t.handleIPPGetPrinterAttributes(r, reqMsg)
	case ippOpPrintJob:
		resp = t.handleIPPPrintJob(r, reqMsg)
	case ippOpValidateJob:
		resp = t.buildIPPOk(reqMsg.VersionMajor, reqMsg.VersionMinor, reqMsg.RequestID, "job validated")
	case ippOpGetJobs:
		resp = t.handleIPPGetJobs(r, reqMsg)
	case ippOpGetJobAttributes:
		resp = t.handleIPPGetJobAttributes(r, reqMsg)
	case ippOpCancelJob:
		resp = t.handleIPPCancelJob(r, reqMsg)
	default:
		resp = t.buildIPPError(reqMsg.VersionMajor, reqMsg.VersionMinor, reqMsg.RequestID,
			ippStatusServerErrorOpNotSupported, fmt.Sprintf("operation 0x%04x not supported", reqMsg.Code))
	}
	writeIPPResponse(w, resp)
}

func writeIPPResponse(w http.ResponseWriter, msg *ippMessage) {
	payload := encodeIPPMessage(msg)
	w.Header().Set("Content-Type", "application/ipp")
	w.Header().Set("Content-Length", strconv.Itoa(len(payload)))
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(payload)
}

func (t *Twin) buildIPPOk(maj, min byte, reqID uint32, statusMsg string) *ippMessage {
	opAttrs := []ippAttr{
		ippStringAttr(ippTagCharset, "attributes-charset", "utf-8"),
		ippStringAttr(ippTagNaturalLanguage, "attributes-natural-language", "en"),
	}
	if statusMsg != "" {
		opAttrs = append(opAttrs, ippStringAttr(ippTagTextWithoutLanguage, "status-message", statusMsg))
	}
	return &ippMessage{
		VersionMajor: maj,
		VersionMinor: min,
		Code:         ippStatusOK,
		RequestID:    reqID,
		Groups: []ippGroup{
			{Tag: ippTagOperationAttributes, Attrs: opAttrs},
		},
	}
}

func (t *Twin) buildIPPError(maj, min byte, reqID uint32, status uint16, msg string) *ippMessage {
	return &ippMessage{
		VersionMajor: maj,
		VersionMinor: min,
		Code:         status,
		RequestID:    reqID,
		Groups: []ippGroup{
			{
				Tag: ippTagOperationAttributes,
				Attrs: []ippAttr{
					ippStringAttr(ippTagCharset, "attributes-charset", "utf-8"),
					ippStringAttr(ippTagNaturalLanguage, "attributes-natural-language", "en"),
					ippStringAttr(ippTagTextWithoutLanguage, "status-message", msg),
				},
			},
		},
	}
}

func (t *Twin) printerURI() string {
	host := t.ip.String()
	if !t.ip.IsValid() {
		host = t.hostname
	}
	return fmt.Sprintf("ipp://%s:%d/ipp/print", host, PortIPP)
}

func (t *Twin) jobURI(id int) string {
	host := t.ip.String()
	if !t.ip.IsValid() {
		host = t.hostname
	}
	return fmt.Sprintf("ipp://%s:%d/jobs/%d", host, PortIPP, id)
}

func (t *Twin) handleIPPGetPrinterAttributes(r *http.Request, req *ippMessage) *ippMessage {
	t.mu.Lock()
	st := t.loadStateLocked(r.Context())
	t.mu.Unlock()
	p := st.effectiveProfile()

	var printerState int32 = 3 // idle
	if !st.Online {
		printerState = 5 // stopped
	} else if st.activeJobCount() > 0 {
		printerState = 4 // processing
	}

	stateReason := "none"
	if !st.Online {
		stateReason = "paused"
	} else if st.emptyToner() {
		stateReason = "toner-empty"
	} else if st.lowToner() {
		stateReason = "toner-low"
	}

	uptimeSec := int32(time.Since(t.startedAt).Seconds())
	if uptimeSec < 1 {
		uptimeSec = 1
	}

	allAttrs := []ippAttr{
		ippStringAttr(ippTagURI, "printer-uri-supported", t.printerURI()),
		ippStringAttr(ippTagKeyword, "uri-security-supported", "none"),
		ippStringAttr(ippTagKeyword, "uri-authentication-supported", "none"),
		ippStringAttr(ippTagNameWithoutLanguage, "printer-name", st.Hostname),
		ippStringAttr(ippTagTextWithoutLanguage, "printer-info", st.Model),
		ippStringAttr(ippTagTextWithoutLanguage, "printer-location", st.SNMP.SysLocation),
		ippStringAttr(ippTagTextWithoutLanguage, "printer-make-and-model", st.Model),
		ippIntAttr(ippTagEnum, "printer-state", printerState),
		ippStringAttr(ippTagKeyword, "printer-state-reasons", stateReason),
		ippStringAttr(ippTagTextWithoutLanguage, "printer-state-message", st.DisplayMessage),
		ippMultiStringAttr(ippTagKeyword, "ipp-versions-supported", "1.1", "2.0"),
		ippMultiEnumAttr("operations-supported",
			int32(ippOpPrintJob),
			int32(ippOpValidateJob),
			int32(ippOpCancelJob),
			int32(ippOpGetJobAttributes),
			int32(ippOpGetJobs),
			int32(ippOpGetPrinterAttributes),
		),
		ippStringAttr(ippTagCharset, "charset-configured", "utf-8"),
		ippStringAttr(ippTagCharset, "charset-supported", "utf-8"),
		ippStringAttr(ippTagNaturalLanguage, "natural-language-configured", "en"),
		ippStringAttr(ippTagNaturalLanguage, "generated-natural-language-supported", "en"),
		ippStringAttr(ippTagMimeMediaType, "document-format-default", "application/octet-stream"),
		ippMultiStringAttr(ippTagMimeMediaType, "document-format-supported",
			"application/pdf",
			"application/postscript",
			"application/vnd.hp-pcl",
			"text/plain",
			"application/octet-stream",
		),
		ippBoolAttr("printer-is-accepting-jobs", st.Online),
		ippIntAttr(ippTagInteger, "queued-job-count", int32(st.activeJobCount())),
		ippStringAttr(ippTagKeyword, "pdl-override-supported", "attempted"),
		ippIntAttr(ippTagInteger, "printer-up-time", uptimeSec),
		ippBoolAttr("color-supported", p.ColorSupported),
		ippIntAttr(ippTagInteger, "pages-per-minute", int32(p.PagesPerMinute)),
		ippIntAttr(ippTagInteger, "printer-impressions-completed", int32(st.PageCount)),
	}

	requested := req.attrStrings(ippTagOperationAttributes, "requested-attributes")
	filtered := filterRequestedAttrs(allAttrs, requested)

	resp := t.buildIPPOk(req.VersionMajor, req.VersionMinor, req.RequestID, "")
	resp.Groups = append(resp.Groups, ippGroup{
		Tag:   ippTagPrinterAttributes,
		Attrs: filtered,
	})
	return resp
}

func filterRequestedAttrs(attrs []ippAttr, requested []string) []ippAttr {
	if len(requested) == 0 {
		return attrs
	}
	want := make(map[string]bool, len(requested))
	for _, r := range requested {
		r = strings.ToLower(strings.TrimSpace(r))
		if r == "all" || r == "printer-description" {
			return attrs
		}
		want[r] = true
	}
	out := make([]ippAttr, 0, len(requested))
	for _, a := range attrs {
		if want[strings.ToLower(a.Name)] {
			out = append(out, a)
		}
	}
	return out
}

func (t *Twin) handleIPPPrintJob(r *http.Request, req *ippMessage) *ippMessage {
	jobName, _ := req.attrString(ippTagOperationAttributes, "job-name")
	if jobName == "" {
		jobName = "IPP Print Job"
	}
	user, _ := req.attrString(ippTagOperationAttributes, "requesting-user-name")
	if user == "" {
		user = "ipp-user"
	}
	docFormat, _ := req.attrString(ippTagOperationAttributes, "document-format")
	if docFormat == "" {
		docFormat = detectDocumentFormat(req.Data)
	}
	copies := 1
	if c, ok := req.attrInt(ippTagJobAttributes, "copies"); ok && c > 0 && c <= 999 {
		copies = int(c)
	}
	state := "processing"
	if hold, ok := req.attrString(ippTagJobAttributes, "job-hold-until"); ok && hold != "" && hold != "no-hold" {
		state = "pending-held"
	}

	pages := estimatePageCount(req.Data, len(req.Data))
	job, _ := t.recordPrintJob(r.Context(), jobSubmission{
		Name:     jobName,
		User:     user,
		Protocol: "ipp",
		Format:   docFormat,
		State:    state,
		Pages:    pages,
		Copies:   copies,
		Bytes:    len(req.Data),
		Preview:  makePreview(req.Data),
	})

	resp := t.buildIPPOk(req.VersionMajor, req.VersionMinor, req.RequestID, "")
	resp.Groups = append(resp.Groups, ippGroup{
		Tag: ippTagJobAttributes,
		Attrs: []ippAttr{
			ippIntAttr(ippTagInteger, "job-id", int32(job.ID)),
			ippStringAttr(ippTagURI, "job-uri", t.jobURI(job.ID)),
			ippIntAttr(ippTagEnum, "job-state", job.IPPStateEnum()),
			ippStringAttr(ippTagKeyword, "job-state-reasons", job.IPPStateReason()),
			ippStringAttr(ippTagNameWithoutLanguage, "job-name", job.Name),
		},
	})
	return resp
}

func (t *Twin) handleIPPGetJobs(r *http.Request, req *ippMessage) *ippMessage {
	whichJobs, _ := req.attrString(ippTagOperationAttributes, "which-jobs")
	whichJobs = strings.ToLower(strings.TrimSpace(whichJobs))
	limit, hasLimit := req.attrInt(ippTagOperationAttributes, "limit")

	t.mu.Lock()
	st := t.loadStateLocked(r.Context())
	t.mu.Unlock()

	resp := t.buildIPPOk(req.VersionMajor, req.VersionMinor, req.RequestID, "")
	added := 0
	for _, job := range st.Jobs {
		switch whichJobs {
		case "completed":
			if !job.IsTerminal() {
				continue
			}
		case "not-completed":
			if job.IsTerminal() {
				continue
			}
		default:
			// "all" or omitted returns both active and completed jobs.
		}
		if hasLimit && limit > 0 && added >= int(limit) {
			break
		}
		resp.Groups = append(resp.Groups, ippGroup{
			Tag:   ippTagJobAttributes,
			Attrs: t.jobToIPPAttrs(job),
		})
		added++
	}
	return resp
}

func (t *Twin) handleIPPGetJobAttributes(r *http.Request, req *ippMessage) *ippMessage {
	jobID, ok := extractIPPJobID(req)
	if !ok {
		return t.buildIPPError(req.VersionMajor, req.VersionMinor, req.RequestID,
			ippStatusClientErrorBadRequest, "missing job-id or job-uri")
	}

	t.mu.Lock()
	st := t.loadStateLocked(r.Context())
	t.mu.Unlock()

	for _, job := range st.Jobs {
		if job.ID == jobID {
			resp := t.buildIPPOk(req.VersionMajor, req.VersionMinor, req.RequestID, "")
			resp.Groups = append(resp.Groups, ippGroup{
				Tag:   ippTagJobAttributes,
				Attrs: t.jobToIPPAttrs(job),
			})
			return resp
		}
	}
	return t.buildIPPError(req.VersionMajor, req.VersionMinor, req.RequestID,
		ippStatusClientErrorNotFound, fmt.Sprintf("job %d not found", jobID))
}

func (t *Twin) handleIPPCancelJob(r *http.Request, req *ippMessage) *ippMessage {
	jobID, ok := extractIPPJobID(req)
	if !ok {
		return t.buildIPPError(req.VersionMajor, req.VersionMinor, req.RequestID,
			ippStatusClientErrorBadRequest, "missing job-id or job-uri")
	}

	_, found, canceled := t.cancelJob(r.Context(), jobID, "ipp")
	if !found {
		return t.buildIPPError(req.VersionMajor, req.VersionMinor, req.RequestID,
			ippStatusClientErrorNotFound, fmt.Sprintf("job %d not found", jobID))
	}
	if !canceled {
		return t.buildIPPError(req.VersionMajor, req.VersionMinor, req.RequestID,
			ippStatusClientErrorNotPossible, fmt.Sprintf("job %d is already in a terminal state", jobID))
	}
	return t.buildIPPOk(req.VersionMajor, req.VersionMinor, req.RequestID, fmt.Sprintf("job %d canceled", jobID))
}

func extractIPPJobID(req *ippMessage) (int, bool) {
	if id, ok := req.attrInt(ippTagOperationAttributes, "job-id"); ok && id > 0 {
		return int(id), true
	}
	if uri, ok := req.attrString(ippTagOperationAttributes, "job-uri"); ok && uri != "" {
		idx := strings.LastIndexByte(uri, '/')
		if idx >= 0 && idx+1 < len(uri) {
			if n, err := strconv.Atoi(uri[idx+1:]); err == nil && n > 0 {
				return n, true
			}
		}
	}
	return 0, false
}

func (t *Twin) jobToIPPAttrs(job PrintJob) []ippAttr {
	kOctets := (job.Bytes + 1023) / 1024
	if kOctets < 1 && job.Bytes > 0 {
		kOctets = 1
	}
	return []ippAttr{
		ippIntAttr(ippTagInteger, "job-id", int32(job.ID)),
		ippStringAttr(ippTagURI, "job-uri", t.jobURI(job.ID)),
		ippStringAttr(ippTagNameWithoutLanguage, "job-name", job.Name),
		ippStringAttr(ippTagNameWithoutLanguage, "job-originating-user-name", job.User),
		ippIntAttr(ippTagEnum, "job-state", job.IPPStateEnum()),
		ippStringAttr(ippTagKeyword, "job-state-reasons", job.IPPStateReason()),
		ippIntAttr(ippTagInteger, "job-impressions-completed", int32(job.Pages*max(job.Copies, 1))),
		ippIntAttr(ippTagInteger, "job-k-octets", int32(kOctets)),
		ippStringAttr(ippTagMimeMediaType, "document-format", job.Format),
	}
}
