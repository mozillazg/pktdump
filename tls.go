package pktdump

import (
	"encoding/binary"
	"fmt"
	"strings"

	"github.com/gopacket/gopacket/layers"
)

const (
	tlsRecordTypeHandshake = 22

	tlsHandshakeClientHello = 1
	tlsHandshakeServerHello = 2

	tlsExtServerName        = 0
	tlsExtSupportedVersions = 43
)

type tlsHandshakeInfo struct {
	recordVersion uint16
	handshakeType uint8
	sni           []byte
	supported     []uint16
}

func (f *Formatter) formatTls(tcp *layers.TCP) string {
	if tcp == nil {
		return ""
	}

	handshakes := parseTLSHandshakes(tcp.LayerPayload())
	if len(handshakes) == 0 {
		return ""
	}

	buf := strings.Builder{}
	var hts []string
	var version uint16
	for _, handshake := range handshakes {
		switch handshake.handshakeType {
		case tlsHandshakeClientHello:
			if len(handshake.sni) > 0 {
				hts = append(hts, fmt.Sprintf("Client Hello (SNI=%s)", handshake.sni))
			} else {
				hts = append(hts, "Client Hello")
			}
		case tlsHandshakeServerHello:
			hts = append(hts, "Server Hello")
			if len(handshake.supported) > 0 {
				version = handshake.supported[0]
			}
		}
	}
	if len(hts) == 0 {
		return ""
	}
	if version == 0 {
		version = handshakes[len(handshakes)-1].recordVersion
	}
	buf.WriteString(formatTlsVersion(version) + ": ")
	buf.WriteString(strings.Join(hts, ", "))
	return buf.String()
}

func parseTLSHandshakes(payload []byte) []tlsHandshakeInfo {
	var handshakes []tlsHandshakeInfo
	data := payload
	for len(data) >= 5 {
		contentType := data[0]
		recordVersion := binary.BigEndian.Uint16(data[1:3])
		recordLen := int(binary.BigEndian.Uint16(data[3:5]))
		if !isTLSRecordVersion(recordVersion) {
			break
		}
		if len(data) < 5+recordLen {
			break
		}
		recordBody := data[5 : 5+recordLen]
		data = data[5+recordLen:]

		if contentType != tlsRecordTypeHandshake {
			continue
		}
		handshakes = append(handshakes, parseTLSHandshakeRecord(recordVersion, recordBody)...)
	}
	return handshakes
}

func parseTLSHandshakeRecord(recordVersion uint16, body []byte) []tlsHandshakeInfo {
	var handshakes []tlsHandshakeInfo
	for len(body) >= 4 {
		handshakeType := body[0]
		handshakeLen := int(body[1])<<16 | int(body[2])<<8 | int(body[3])
		if len(body) < 4+handshakeLen {
			break
		}
		handshakeBody := body[4 : 4+handshakeLen]
		body = body[4+handshakeLen:]

		switch handshakeType {
		case tlsHandshakeClientHello:
			handshakes = append(handshakes, tlsHandshakeInfo{
				recordVersion: recordVersion,
				handshakeType: handshakeType,
				sni:           parseClientHelloSNI(handshakeBody),
			})
		case tlsHandshakeServerHello:
			handshakes = append(handshakes, tlsHandshakeInfo{
				recordVersion: recordVersion,
				handshakeType: handshakeType,
				supported:     parseServerHelloSupportedVersions(handshakeBody),
			})
		}
	}
	return handshakes
}

func parseClientHelloSNI(data []byte) []byte {
	// version(2) + random(32) + session_id_length(1)
	const prefixLen = 2 + 32 + 1
	if len(data) < prefixLen {
		return nil
	}
	pos := prefixLen - 1
	sessionIDLen := int(data[pos])
	pos++
	if len(data) < pos+sessionIDLen+2 {
		return nil
	}
	pos += sessionIDLen
	cipherSuitesLen := int(binary.BigEndian.Uint16(data[pos : pos+2]))
	pos += 2
	if len(data) < pos+cipherSuitesLen+1 {
		return nil
	}
	pos += cipherSuitesLen
	compressionMethodsLen := int(data[pos])
	pos++
	if len(data) < pos+compressionMethodsLen+2 {
		return nil
	}
	pos += compressionMethodsLen
	extensionsLen := int(binary.BigEndian.Uint16(data[pos : pos+2]))
	pos += 2
	if len(data) < pos+extensionsLen {
		return nil
	}
	return parseSNIExtensions(data[pos : pos+extensionsLen])
}

func parseServerHelloSupportedVersions(data []byte) []uint16 {
	// version(2) + random(32) + session_id_length(1)
	const prefixLen = 2 + 32 + 1
	if len(data) < prefixLen {
		return nil
	}
	pos := prefixLen - 1
	sessionIDLen := int(data[pos])
	pos++
	if len(data) < pos+sessionIDLen+3 {
		return nil
	}
	pos += sessionIDLen
	pos += 2 // cipher suite
	pos++    // compression method
	if len(data) < pos+2 {
		return nil
	}
	extensionsLen := int(binary.BigEndian.Uint16(data[pos : pos+2]))
	pos += 2
	if len(data) < pos+extensionsLen {
		return nil
	}
	return parseSupportedVersionsExtensions(data[pos : pos+extensionsLen])
}

func parseSNIExtensions(extensions []byte) []byte {
	for len(extensions) >= 4 {
		extensionType := binary.BigEndian.Uint16(extensions[:2])
		extensionLen := int(binary.BigEndian.Uint16(extensions[2:4]))
		extensions = extensions[4:]
		if len(extensions) < extensionLen {
			return nil
		}
		extension := extensions[:extensionLen]
		extensions = extensions[extensionLen:]
		if extensionType == tlsExtServerName {
			return parseServerNameExtension(extension)
		}
	}
	return nil
}

func parseServerNameExtension(extension []byte) []byte {
	if len(extension) < 2 {
		return nil
	}
	listLen := int(binary.BigEndian.Uint16(extension[:2]))
	if listLen > len(extension)-2 {
		return nil
	}
	list := extension[2 : 2+listLen]
	for len(list) >= 3 {
		nameType := list[0]
		nameLen := int(binary.BigEndian.Uint16(list[1:3]))
		list = list[3:]
		if nameLen > len(list) {
			return nil
		}
		if nameType == 0 {
			return list[:nameLen]
		}
		list = list[nameLen:]
	}
	return nil
}

func parseSupportedVersionsExtensions(extensions []byte) []uint16 {
	for len(extensions) >= 4 {
		extensionType := binary.BigEndian.Uint16(extensions[:2])
		extensionLen := int(binary.BigEndian.Uint16(extensions[2:4]))
		extensions = extensions[4:]
		if len(extensions) < extensionLen {
			return nil
		}
		extension := extensions[:extensionLen]
		extensions = extensions[extensionLen:]
		if extensionType == tlsExtSupportedVersions {
			var versions []uint16
			for i := 0; i+2 <= len(extension); i += 2 {
				versions = append(versions, binary.BigEndian.Uint16(extension[i:i+2]))
			}
			return versions
		}
	}
	return nil
}

func isTLSRecordVersion(version uint16) bool {
	switch version {
	case 0x0200, 0x0300, 0x0301, 0x0302, 0x0303, 0x0304:
		return true
	default:
		return false
	}
}

func formatTlsVersion(version uint16) string {
	var name string
	switch version {
	case 0x0200:
		name = "SSL 2.0"
	case 0x0300:
		name = "SSL 3.0"
	case 0x0301:
		name = "TLS 1.0"
	case 0x0302:
		name = "TLS 1.1"
	case 0x0303:
		name = "TLS 1.2"
	case 0x0304:
		name = "TLS 1.3"
	default:
		return "Unknown"
	}
	return strings.Replace(name, " ", "v", 1)
}
