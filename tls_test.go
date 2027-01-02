package pktdump

import (
	"encoding/binary"
	"encoding/hex"
	"testing"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
)

func TestFormatTLSClientHelloSNI(t *testing.T) {
	payload := buildTLSRecord(0x0301, buildHandshake(byte(layers.TLSHandshakeClientHello), buildClientHello("example.com")))
	pkt := gopacket.NewPacket(nil, layers.LayerTypeEthernet, gopacket.NoCopy)
	tcp := &layers.TCP{BaseLayer: layers.BaseLayer{Payload: payload}}
	got := (&Formatter{}).formatTls(&pkt, tcp, len(payload))
	want := "TLSv1.0: Client Hello (SNI=example.com)"
	if got != want {
		t.Fatalf("got %q, want %q", got, want)
	}
}

func TestFormatTLSClientHelloWithoutExtensions(t *testing.T) {
	payload, err := hex.DecodeString("16030000530100004f0300000000000000000000000000000000000000000000000000000000000000000000002800160013000a006600050004006500640063006200610060001500120009001400110008000600030100")
	if err != nil {
		t.Fatal(err)
	}
	pkt := gopacket.NewPacket(nil, layers.LayerTypeEthernet, gopacket.NoCopy)
	tcp := &layers.TCP{BaseLayer: layers.BaseLayer{Payload: payload}}
	got := (&Formatter{}).formatTls(&pkt, tcp, len(payload))
	want := "SSLv3.0: Client Hello"
	if got != want {
		t.Fatalf("got %q, want %q", got, want)
	}
}

func TestFormatTLSServerHelloSupportedVersions(t *testing.T) {
	payload := buildTLSRecord(0x0303, buildHandshake(byte(layers.TLSHandshakeServerHello), buildServerHello(0x0304)))
	pkt := gopacket.NewPacket(nil, layers.LayerTypeEthernet, gopacket.NoCopy)
	tcp := &layers.TCP{BaseLayer: layers.BaseLayer{Payload: payload}}
	got := (&Formatter{}).formatTls(&pkt, tcp, len(payload))
	want := "TLSv1.3: Server Hello"
	if got != want {
		t.Fatalf("got %q, want %q", got, want)
	}
}

func TestFormatTLSMalformedPayloadsDoNotPanic(t *testing.T) {
	payloads := [][]byte{
		nil,
		{},
		{0x16},
		{0x16, 0x03, 0x03, 0x00, 0x00},
		{0x16, 0x03, 0x03, 0x00, 0x20, 0x01, 0x00, 0x00, 0x01},
		{0x16, 0x03, 0x03, 0x00, 0x04, 0x01, 0x00, 0x00, 0xff},
		[]byte("not a tls record at all"),
	}
	for _, payload := range payloads {
		pkt := gopacket.NewPacket(nil, layers.LayerTypeEthernet, gopacket.NoCopy)
		tcp := &layers.TCP{BaseLayer: layers.BaseLayer{Payload: payload}}
		got := (&Formatter{}).formatTls(&pkt, tcp, len(payload))
		if got != "" {
			t.Fatalf("payload %x: got %q, want empty", payload, got)
		}
	}
}

func buildTLSRecord(version uint16, handshake []byte) []byte {
	record := make([]byte, 5+len(handshake))
	record[0] = byte(layers.TLSHandshake)
	binary.BigEndian.PutUint16(record[1:3], version)
	binary.BigEndian.PutUint16(record[3:5], uint16(len(handshake)))
	copy(record[5:], handshake)
	return record
}

func buildHandshake(handshakeType byte, body []byte) []byte {
	handshake := make([]byte, 4+len(body))
	handshake[0] = handshakeType
	handshake[1] = byte(len(body) >> 16)
	handshake[2] = byte(len(body) >> 8)
	handshake[3] = byte(len(body))
	copy(handshake[4:], body)
	return handshake
}

func buildClientHello(sni string) []byte {
	extensions := buildSNIExtension(sni)
	body := make([]byte, 0, 2+32+1+2+2+1+1+2+len(extensions))
	body = append(body, 0x03, 0x03)
	body = append(body, make([]byte, 32)...)
	body = append(body, 0)          // session ID length
	body = append(body, 0x00, 0x02) // cipher suites length
	body = append(body, 0x13, 0x01) // cipher suite
	body = append(body, 1)          // compression methods length
	body = append(body, 0)          // compression method
	body = append(body, byte(len(extensions)>>8), byte(len(extensions)))
	body = append(body, extensions...)
	return body
}

func buildSNIExtension(sni string) []byte {
	name := []byte(sni)
	entry := make([]byte, 3+len(name))
	entry[0] = 0 // host_name
	binary.BigEndian.PutUint16(entry[1:3], uint16(len(name)))
	copy(entry[3:], name)

	data := make([]byte, 2+len(entry))
	binary.BigEndian.PutUint16(data[:2], uint16(len(entry)))
	copy(data[2:], entry)

	ext := make([]byte, 4+len(data))
	binary.BigEndian.PutUint16(ext[:2], uint16(layers.TLSExtServerName))
	binary.BigEndian.PutUint16(ext[2:4], uint16(len(data)))
	copy(ext[4:], data)
	return ext
}

func buildServerHello(supportedVersion uint16) []byte {
	ext := make([]byte, 6)
	binary.BigEndian.PutUint16(ext[:2], uint16(layers.TLSExtSupportedVersions))
	binary.BigEndian.PutUint16(ext[2:4], 2)
	binary.BigEndian.PutUint16(ext[4:6], supportedVersion)

	body := make([]byte, 0, 2+32+1+2+1+2+len(ext))
	body = append(body, 0x03, 0x03)
	body = append(body, make([]byte, 32)...)
	body = append(body, 0)          // session ID length
	body = append(body, 0x13, 0x01) // cipher suite
	body = append(body, 0)          // compression method
	body = append(body, byte(len(ext)>>8), byte(len(ext)))
	body = append(body, ext...)
	return body
}
