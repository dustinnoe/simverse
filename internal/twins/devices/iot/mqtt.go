package iot

import (
	"bufio"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"sort"
	"strings"
	"sync"
	"time"
)

const (
	mqttConnect     byte = 1
	mqttConnack     byte = 2
	mqttPublish     byte = 3
	mqttPuback      byte = 4
	mqttPubrec      byte = 5
	mqttPubrel      byte = 6
	mqttPubcomp     byte = 7
	mqttSubscribe   byte = 8
	mqttSuback      byte = 9
	mqttUnsubscribe byte = 10
	mqttUnsuback    byte = 11
	mqttPingreq     byte = 12
	mqttPingresp    byte = 13
	mqttDisconnect  byte = 14

	mqttMaxPacketSize = 1 << 20 // 1 MiB
)

type mqttClientSub struct {
	id       uint64
	clientID string
	conn     net.Conn
	writeMu  sync.Mutex
	mu       sync.RWMutex
	filters  map[string]uint8
}

func (c *mqttClientSub) writeFrame(frame []byte) error {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	_ = c.conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
	_, err := c.conn.Write(frame)
	return err
}

func (c *mqttClientSub) matches(topic string) bool {
	c.mu.RLock()
	defer c.mu.RUnlock()
	for f := range c.filters {
		if mqttTopicMatch(f, topic) {
			return true
		}
	}
	return false
}

func (t *Twin) handleMQTTConn(ctx context.Context, conn net.Conn) error {
	defer conn.Close()

	// Unblock blocking reads if context is cancelled.
	done := make(chan struct{})
	defer close(done)
	go func() {
		select {
		case <-ctx.Done():
			_ = conn.Close()
		case <-done:
		}
	}()

	reader := bufio.NewReader(conn)
	var sub *mqttClientSub
	defer func() {
		if sub != nil {
			t.mu.Lock()
			delete(t.mqttSubs, sub.id)
			t.mu.Unlock()
		}
	}()

	connected := false
	clientID := ""

	for {
		pktType, flags, body, err := readMQTTPacket(reader)
		if err != nil {
			if errors.Is(err, io.EOF) || errors.Is(err, net.ErrClosed) || ctx.Err() != nil {
				return nil
			}
			return err
		}

		if !connected && pktType != mqttConnect {
			return fmt.Errorf("mqtt: expected CONNECT first, got packet type %d", pktType)
		}

		switch pktType {
		case mqttConnect:
			cid, user, pass, hasUser, hasPass, err := parseMQTTConnect(body)
			if err != nil {
				return err
			}
			t.mu.Lock()
			st := t.loadStateLocked(ctx)
			t.mu.Unlock()

			// Validate credentials if mqtt_auth_required is enabled OR if credentials were supplied.
			authOK := true
			if st.MQTTAuthRequired {
				authOK = hasUser && user == st.Username && (!hasPass && st.Password == "" || pass == st.Password)
			} else if (hasUser || hasPass) && (st.Username != "" || st.Password != "") {
				authOK = user == st.Username && pass == st.Password
			}

			if !authOK {
				t.emitEvent("auth", "warn", "mqtt", fmt.Sprintf("MQTT authentication failed for client %q user %q", cid, user), map[string]any{
					"client_id": cid,
					"username":  user,
				})
				_, _ = conn.Write(encodeMQTTPacket(mqttConnack, 0, []byte{0x00, 0x04}))
				return nil
			}

			connected = true
			clientID = cid
			if clientID == "" {
				clientID = fmt.Sprintf("mqtt-client-%d", time.Now().UnixNano())
			}

			t.mu.Lock()
			t.mqttSubSeq++
			sub = &mqttClientSub{
				id:       t.mqttSubSeq,
				clientID: clientID,
				conn:     conn,
				filters:  make(map[string]uint8),
			}
			t.mqttSubs[sub.id] = sub
			t.mu.Unlock()

			if err := sub.writeFrame(encodeMQTTPacket(mqttConnack, 0, []byte{0x00, 0x00})); err != nil {
				return err
			}

		case mqttPingreq:
			if err := sub.writeFrame(encodeMQTTPacket(mqttPingresp, 0, nil)); err != nil {
				return err
			}

		case mqttDisconnect:
			return nil

		case mqttSubscribe:
			pktID, subs, err := parseMQTTSubscribe(body)
			if err != nil {
				return err
			}
			retCodes := make([]byte, len(subs))
			sub.mu.Lock()
			for i, req := range subs {
				granted := req.qos
				if granted > 1 {
					granted = 1
				}
				sub.filters[req.filter] = granted
				retCodes[i] = granted
			}
			sub.mu.Unlock()

			subackBody := make([]byte, 2+len(retCodes))
			binary.BigEndian.PutUint16(subackBody[0:2], pktID)
			copy(subackBody[2:], retCodes)
			if err := sub.writeFrame(encodeMQTTPacket(mqttSuback, 0, subackBody)); err != nil {
				return err
			}

			// Deliver any matching retained messages immediately after SUBACK.
			t.mu.Lock()
			st := t.loadStateLocked(ctx)
			topics := make([]TopicMessage, 0, len(st.Topics))
			for _, msg := range st.Topics {
				if msg.Retained {
					topics = append(topics, msg)
				}
			}
			t.mu.Unlock()
			sort.Slice(topics, func(i, j int) bool { return topics[i].Topic < topics[j].Topic })

			for _, msg := range topics {
				matched := false
				for _, req := range subs {
					if mqttTopicMatch(req.filter, msg.Topic) {
						matched = true
						break
					}
				}
				if matched {
					frame := encodeMQTTPublish(msg.Topic, []byte(msg.Payload), 0, true, 0)
					if err := sub.writeFrame(frame); err != nil {
						return err
					}
				}
			}

		case mqttUnsubscribe:
			pktID, filters, err := parseMQTTUnsubscribe(body)
			if err != nil {
				return err
			}
			sub.mu.Lock()
			for _, f := range filters {
				delete(sub.filters, f)
			}
			sub.mu.Unlock()

			ackBody := make([]byte, 2)
			binary.BigEndian.PutUint16(ackBody, pktID)
			if err := sub.writeFrame(encodeMQTTPacket(mqttUnsuback, 0, ackBody)); err != nil {
				return err
			}

		case mqttPublish:
			qos := (flags & 0x06) >> 1
			retain := (flags & 0x01) != 0
			topic, pktID, payload, err := parseMQTTPublish(body, qos)
			if err != nil {
				return err
			}

			msg := t.storeAndFanoutTopic(ctx, topic, string(payload), qos, retain, clientID, sub.id)

			switch qos {
			case 1:
				ackBody := make([]byte, 2)
				binary.BigEndian.PutUint16(ackBody, pktID)
				if err := sub.writeFrame(encodeMQTTPacket(mqttPuback, 0, ackBody)); err != nil {
					return err
				}
			case 2:
				recBody := make([]byte, 2)
				binary.BigEndian.PutUint16(recBody, pktID)
				if err := sub.writeFrame(encodeMQTTPacket(mqttPubrec, 0, recBody)); err != nil {
					return err
				}
			}

			t.emitEvent("iot", "info", "mqtt", fmt.Sprintf("MQTT publish on %s (%d bytes)", msg.Topic, len(msg.Payload)), map[string]any{
				"topic":     msg.Topic,
				"payload":   msg.Payload,
				"qos":       msg.QoS,
				"retained":  msg.Retained,
				"client_id": clientID,
			})

		case mqttPubrel:
			if len(body) >= 2 {
				pktID := binary.BigEndian.Uint16(body[0:2])
				compBody := make([]byte, 2)
				binary.BigEndian.PutUint16(compBody, pktID)
				if err := sub.writeFrame(encodeMQTTPacket(mqttPubcomp, 0, compBody)); err != nil {
					return err
				}
			}

		case mqttPuback, mqttPubrec, mqttPubcomp:
			// Client acknowledgments ignored for QoS 0 server deliveries.
		}
	}
}

func (t *Twin) storeAndFanoutTopic(ctx context.Context, topic, payload string, qos uint8, retain bool, clientID string, excludeSubID uint64) TopicMessage {
	now := time.Now().UTC().Format(time.RFC3339)
	msg := TopicMessage{
		Topic:     topic,
		Payload:   payload,
		QoS:       qos,
		Retained:  retain,
		ClientID:  clientID,
		UpdatedAt: now,
	}

	t.mu.Lock()
	st := t.loadStateLocked(ctx)
	if retain && payload == "" {
		// MQTT 3.1.1 section 3.3.1.3: zero-byte retained publish clears retained message.
		delete(st.Topics, topic)
	} else {
		st.Topics[topic] = msg
	}
	_ = t.saveStateLocked(ctx, st)

	targets := make([]*mqttClientSub, 0, len(t.mqttSubs))
	for id, c := range t.mqttSubs {
		if id == excludeSubID {
			continue
		}
		if c.matches(topic) {
			targets = append(targets, c)
		}
	}
	t.mu.Unlock()

	if len(targets) > 0 {
		frame := encodeMQTTPublish(topic, []byte(payload), 0, false, 0)
		for _, c := range targets {
			go func(sub *mqttClientSub) {
				_ = sub.writeFrame(frame)
			}(c)
		}
	}
	return msg
}

func readMQTTPacket(r *bufio.Reader) (byte, byte, []byte, error) {
	first, err := r.ReadByte()
	if err != nil {
		return 0, 0, nil, err
	}
	pktType := first >> 4
	flags := first & 0x0F

	remLen, err := readMQTTRemainingLength(r)
	if err != nil {
		return 0, 0, nil, err
	}
	if remLen > mqttMaxPacketSize {
		return 0, 0, nil, fmt.Errorf("mqtt packet too large: %d bytes", remLen)
	}

	body := make([]byte, remLen)
	if remLen > 0 {
		if _, err := io.ReadFull(r, body); err != nil {
			return 0, 0, nil, err
		}
	}
	return pktType, flags, body, nil
}

func readMQTTRemainingLength(r *bufio.Reader) (int, error) {
	multiplier := 1
	value := 0
	for i := 0; i < 4; i++ {
		b, err := r.ReadByte()
		if err != nil {
			return 0, err
		}
		value += int(b&0x7F) * multiplier
		if (b & 0x80) == 0 {
			return value, nil
		}
		multiplier *= 128
	}
	return 0, fmt.Errorf("malformed mqtt remaining length")
}

func encodeMQTTRemainingLength(n int) []byte {
	var out [4]byte
	i := 0
	for {
		b := byte(n % 128)
		n /= 128
		if n > 0 {
			b |= 0x80
		}
		out[i] = b
		i++
		if n == 0 || i == 4 {
			break
		}
	}
	return out[:i]
}

func encodeMQTTPacket(pktType, flags byte, body []byte) []byte {
	rem := encodeMQTTRemainingLength(len(body))
	buf := make([]byte, 1+len(rem)+len(body))
	buf[0] = (pktType << 4) | (flags & 0x0F)
	copy(buf[1:], rem)
	copy(buf[1+len(rem):], body)
	return buf
}

func encodeMQTTPublish(topic string, payload []byte, qos uint8, retain bool, pktID uint16) []byte {
	var flags byte
	flags |= (qos & 0x03) << 1
	if retain {
		flags |= 0x01
	}
	bodyLen := 2 + len(topic) + len(payload)
	if qos > 0 {
		bodyLen += 2
	}
	body := make([]byte, 0, bodyLen)
	body = appendMQTTString(body, topic)
	if qos > 0 {
		body = append(body, byte(pktID>>8), byte(pktID))
	}
	body = append(body, payload...)
	return encodeMQTTPacket(mqttPublish, flags, body)
}

func appendMQTTString(dst []byte, s string) []byte {
	dst = append(dst, byte(len(s)>>8), byte(len(s)))
	return append(dst, s...)
}

func readMQTTString(b []byte, offset int) (string, int, error) {
	if offset+2 > len(b) {
		return "", offset, fmt.Errorf("mqtt string length truncated")
	}
	n := int(binary.BigEndian.Uint16(b[offset : offset+2]))
	offset += 2
	if offset+n > len(b) {
		return "", offset, fmt.Errorf("mqtt string payload truncated")
	}
	return string(b[offset : offset+n]), offset + n, nil
}

func parseMQTTConnect(body []byte) (clientID, user, pass string, hasUser, hasPass bool, err error) {
	// Protocol Name
	_, off, err := readMQTTString(body, 0)
	if err != nil {
		return "", "", "", false, false, err
	}
	// Protocol Level (1) + Connect Flags (1) + Keep Alive (2)
	if off+4 > len(body) {
		return "", "", "", false, false, fmt.Errorf("mqtt connect header truncated")
	}
	connectFlags := body[off+1]
	off += 4

	clientID, off, err = readMQTTString(body, off)
	if err != nil {
		return "", "", "", false, false, err
	}
	if (connectFlags & 0x04) != 0 { // Will Flag
		_, off, err = readMQTTString(body, off) // Will Topic
		if err != nil {
			return "", "", "", false, false, err
		}
		_, off, err = readMQTTString(body, off) // Will Message
		if err != nil {
			return "", "", "", false, false, err
		}
	}
	if (connectFlags & 0x80) != 0 { // User Name Flag
		hasUser = true
		user, off, err = readMQTTString(body, off)
		if err != nil {
			return "", "", "", false, false, err
		}
	}
	if (connectFlags & 0x40) != 0 { // Password Flag
		hasPass = true
		pass, off, err = readMQTTString(body, off)
		if err != nil {
			return "", "", "", false, false, err
		}
	}
	return clientID, user, pass, hasUser, hasPass, nil
}

type mqttSubReq struct {
	filter string
	qos    uint8
}

func parseMQTTSubscribe(body []byte) (uint16, []mqttSubReq, error) {
	if len(body) < 2 {
		return 0, nil, fmt.Errorf("mqtt subscribe missing packet id")
	}
	pktID := binary.BigEndian.Uint16(body[0:2])
	off := 2
	var reqs []mqttSubReq
	for off < len(body) {
		var filter string
		var err error
		filter, off, err = readMQTTString(body, off)
		if err != nil {
			return 0, nil, err
		}
		if off >= len(body) {
			return 0, nil, fmt.Errorf("mqtt subscribe missing qos byte")
		}
		qos := body[off] & 0x03
		off++
		reqs = append(reqs, mqttSubReq{filter: filter, qos: qos})
	}
	return pktID, reqs, nil
}

func parseMQTTUnsubscribe(body []byte) (uint16, []string, error) {
	if len(body) < 2 {
		return 0, nil, fmt.Errorf("mqtt unsubscribe missing packet id")
	}
	pktID := binary.BigEndian.Uint16(body[0:2])
	off := 2
	var filters []string
	for off < len(body) {
		var f string
		var err error
		f, off, err = readMQTTString(body, off)
		if err != nil {
			return 0, nil, err
		}
		filters = append(filters, f)
	}
	return pktID, filters, nil
}

func parseMQTTPublish(body []byte, qos uint8) (topic string, pktID uint16, payload []byte, err error) {
	topic, off, err := readMQTTString(body, 0)
	if err != nil {
		return "", 0, nil, err
	}
	if qos > 0 {
		if off+2 > len(body) {
			return "", 0, nil, fmt.Errorf("mqtt publish missing packet id")
		}
		pktID = binary.BigEndian.Uint16(body[off : off+2])
		off += 2
	}
	return topic, pktID, body[off:], nil
}

// mqttTopicMatch evaluates MQTT 3.1.1 topic filter wildcards ('+' and '#').
func mqttTopicMatch(filter, topic string) bool {
	if filter == "" || topic == "" {
		return false
	}
	if strings.HasPrefix(topic, "$") && (strings.HasPrefix(filter, "#") || strings.HasPrefix(filter, "+")) {
		return false
	}
	fParts := strings.Split(filter, "/")
	tParts := strings.Split(topic, "/")

	for i := 0; i < len(fParts); i++ {
		if fParts[i] == "#" {
			return true
		}
		if i >= len(tParts) {
			return false
		}
		if fParts[i] == "+" {
			continue
		}
		if fParts[i] != tParts[i] {
			return false
		}
	}
	if len(tParts) == len(fParts) {
		return true
	}
	return len(fParts) == len(tParts)+1 && fParts[len(fParts)-1] == "#"
}
