package ics

import (
	"context"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"time"
)

const (
	opcuaIdleTimeout      = 30 * time.Second
	opcuaDefaultBufSize   = 65535
	opcuaDefaultMaxMsg    = 16 * 1024 * 1024
	opcuaDefaultMaxChunks = 5000
	opcuaSecurityNoneURI  = "http://opcfoundation.org/UA/SecurityPolicy#None"
)

func (t *Twin) handleOPCUATCP(ctx context.Context, conn net.Conn) error {
	var hdr [8]byte
	var channelID uint32 = 1
	var seqNum uint32 = 1

	for {
		if ctx.Err() != nil {
			return nil
		}
		_ = conn.SetReadDeadline(time.Now().Add(opcuaIdleTimeout))
		if _, err := io.ReadFull(conn, hdr[:]); err != nil {
			if errors.Is(err, io.EOF) || errors.Is(err, net.ErrClosed) {
				return nil
			}
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				return nil
			}
			return err
		}

		msgType := string(hdr[0:3])
		msgSize := binary.LittleEndian.Uint32(hdr[4:8])
		if msgSize < 8 || msgSize > 65536 {
			_, _ = conn.Write(buildOPCUAError(0x80020000, "invalid message size"))
			return nil
		}

		body := make([]byte, msgSize-8)
		if len(body) > 0 {
			if _, err := io.ReadFull(conn, body); err != nil {
				return nil
			}
		}

		switch msgType {
		case "HEL":
			recvBuf := uint32(opcuaDefaultBufSize)
			sendBuf := uint32(opcuaDefaultBufSize)
			if len(body) >= 12 {
				clientRecv := binary.LittleEndian.Uint32(body[4:8])
				clientSend := binary.LittleEndian.Uint32(body[8:12])
				if clientRecv >= 8192 && clientRecv < sendBuf {
					sendBuf = clientRecv
				}
				if clientSend >= 8192 && clientSend < recvBuf {
					recvBuf = clientSend
				}
			}
			ack := buildOPCUAACK(0, recvBuf, sendBuf, opcuaDefaultMaxMsg, opcuaDefaultMaxChunks)
			_ = conn.SetWriteDeadline(time.Now().Add(10 * time.Second))
			if _, err := conn.Write(ack); err != nil {
				return err
			}

		case "OPN":
			reqID := uint32(1)
			reqHandle := uint32(0)
			if len(body) >= 4 {
				cid := binary.LittleEndian.Uint32(body[0:4])
				if cid != 0 {
					channelID = cid
				}
				if parsedSeq, parsedReqID, ok := parseOPCUAOPNSeqHeader(body[4:]); ok {
					seqNum = parsedSeq
					reqID = parsedReqID
				}
			}
			resp := buildOPCUAOPNResponse(channelID, seqNum, reqID, reqHandle)
			seqNum++
			_ = conn.SetWriteDeadline(time.Now().Add(10 * time.Second))
			if _, err := conn.Write(resp); err != nil {
				return err
			}

		case "CLO":
			return nil

		default:
			_ = conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
			_, _ = conn.Write(buildOPCUAError(0x80810000, "unsupported OPC-UA message type"))
			return nil
		}
	}
}

func buildOPCUAACK(protoVer, recvBuf, sendBuf, maxMsgSize, maxChunkCount uint32) []byte {
	msg := make([]byte, 28)
	copy(msg[0:4], "ACKF")
	binary.LittleEndian.PutUint32(msg[4:8], uint32(len(msg)))
	binary.LittleEndian.PutUint32(msg[8:12], protoVer)
	binary.LittleEndian.PutUint32(msg[12:16], recvBuf)
	binary.LittleEndian.PutUint32(msg[16:20], sendBuf)
	binary.LittleEndian.PutUint32(msg[20:24], maxMsgSize)
	binary.LittleEndian.PutUint32(msg[24:28], maxChunkCount)
	return msg
}

func parseOPCUAOPNSeqHeader(asymAndRest []byte) (seqNum, reqID uint32, ok bool) {
	// Skip 3 OPC-UA ByteStrings/Strings: SecurityPolicyUri, SenderCertificate, ReceiverCertificateThumbprint.
	off := 0
	for i := 0; i < 3; i++ {
		if off+4 > len(asymAndRest) {
			return 0, 0, false
		}
		l := int32(binary.LittleEndian.Uint32(asymAndRest[off : off+4]))
		off += 4
		if l > 0 {
			if off+int(l) > len(asymAndRest) {
				return 0, 0, false
			}
			off += int(l)
		}
	}
	if off+8 > len(asymAndRest) {
		return 0, 0, false
	}
	return binary.LittleEndian.Uint32(asymAndRest[off : off+4]),
		binary.LittleEndian.Uint32(asymAndRest[off+4 : off+8]),
		true
}

func buildOPCUAOPNResponse(channelID, seqNum, reqID, reqHandle uint32) []byte {
	// Windows FILETIME (100ns ticks since 1601-01-01 UTC).
	filetime := uint64((time.Now().UTC().Unix() + 11644473600) * 10000000)

	var body []byte
	// SecureChannelId
	body = binary.LittleEndian.AppendUint32(body, channelID)
	// AsymmetricAlgorithmSecurityHeader: SecurityPolicyUri, SenderCert (null), ReceiverThumbprint (null)
	body = appendOPCUAString(body, opcuaSecurityNoneURI)
	body = binary.LittleEndian.AppendUint32(body, 0xFFFFFFFF)
	body = binary.LittleEndian.AppendUint32(body, 0xFFFFFFFF)
	// SequenceHeader
	body = binary.LittleEndian.AppendUint32(body, seqNum)
	body = binary.LittleEndian.AppendUint32(body, reqID)
	// Body: Four-byte NodeId 449 (OpenSecureChannelResponse = 0x01C1)
	body = append(body, 0x01, 0x00, 0xC1, 0x01)
	// ResponseHeader
	body = binary.LittleEndian.AppendUint64(body, filetime)   // Timestamp
	body = binary.LittleEndian.AppendUint32(body, reqHandle)  // RequestHandle
	body = binary.LittleEndian.AppendUint32(body, 0x00000000) // ServiceResult: Good
	body = append(body, 0x00)                                 // ServiceDiagnostics: empty mask
	body = binary.LittleEndian.AppendUint32(body, 0xFFFFFFFF) // StringTable: null
	body = append(body, 0x00, 0x00, 0x00)                     // AdditionalHeader: empty ExtensionObject
	// ServerProtocolVersion
	body = binary.LittleEndian.AppendUint32(body, 0)
	// ChannelSecurityToken: ChannelId, TokenId, CreatedAt, RevisedLifetime (300000ms)
	body = binary.LittleEndian.AppendUint32(body, channelID)
	body = binary.LittleEndian.AppendUint32(body, 1)
	body = binary.LittleEndian.AppendUint64(body, filetime)
	body = binary.LittleEndian.AppendUint32(body, 300000)
	// ServerNonce: null ByteString
	body = binary.LittleEndian.AppendUint32(body, 0xFFFFFFFF)

	msg := make([]byte, 8+len(body))
	copy(msg[0:4], "OPNF")
	binary.LittleEndian.PutUint32(msg[4:8], uint32(len(msg)))
	copy(msg[8:], body)
	return msg
}

func buildOPCUAError(statusCode uint32, reason string) []byte {
	var body []byte
	body = binary.LittleEndian.AppendUint32(body, statusCode)
	body = appendOPCUAString(body, reason)

	msg := make([]byte, 8+len(body))
	copy(msg[0:4], "ERRF")
	binary.LittleEndian.PutUint32(msg[4:8], uint32(len(msg)))
	copy(msg[8:], body)
	return msg
}

func appendOPCUAString(dst []byte, s string) []byte {
	dst = binary.LittleEndian.AppendUint32(dst, uint32(len(s)))
	return append(dst, s...)
}
