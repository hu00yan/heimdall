package main

import (
	"encoding/binary"
	"errors"
)

type helloResult struct {
	NeedMore bool
	SNI      string
	ECH      bool
	DupSNI   bool
	ALPN     []string
	Err      error
}

var errNotTLS = errors.New("not_tls")

// parseTLSClientHello parses a TLS ClientHello from buf, reassembling
// handshake bytes across multiple TLS records. It returns NeedMore when the
// buffer does not hold a complete ClientHello yet.
func parseTLSClientHello(buf []byte) helloResult {
	if len(buf) < 5 {
		return helloResult{NeedMore: true}
	}
	if buf[0] != 0x16 {
		// Not a TLS handshake record (e.g. plain HTTP or SSLv2)
		if buf[0] >= 0x41 && buf[0] <= 0x5a { // ASCII letter -> likely HTTP
			return helloResult{Err: errNotTLS}
		}
		return helloResult{Err: errors.New("not_handshake_record")}
	}
	// Reassemble record payloads until we have a full handshake message.
	var hs []byte
	off := 0
	for off+5 <= len(buf) {
		typ := buf[off]
		if typ != 0x16 {
			return helloResult{Err: errors.New("non_handshake_record_in_stream")}
		}
		rlen := int(binary.BigEndian.Uint16(buf[off+3 : off+5]))
		if rlen == 0 || rlen > 18432 {
			return helloResult{Err: errors.New("bad_record_length")}
		}
		if off+5+rlen > len(buf) {
			return helloResult{NeedMore: true}
		}
		hs = append(hs, buf[off+5:off+5+rlen]...)
		off += 5 + rlen
		if len(hs) >= 4 {
			msgLen := int(hs[1])<<16 | int(hs[2])<<8 | int(hs[3])
			if hs[0] != 0x01 {
				return helloResult{Err: errors.New("not_client_hello")}
			}
			if msgLen > 65536 {
				return helloResult{Err: errors.New("client_hello_too_large")}
			}
			if len(hs) >= 4+msgLen {
				return parseClientHelloBody(hs[4 : 4+msgLen])
			}
		}
	}
	if len(hs) == 0 {
		return helloResult{NeedMore: true}
	}
	// Partial record payload present; only need more if we can still make progress.
	msgLen := -1
	if len(hs) >= 4 {
		msgLen = int(hs[1])<<16 | int(hs[2])<<8 | int(hs[3])
	}
	if msgLen >= 0 && len(hs) >= 4+msgLen {
		return parseClientHelloBody(hs[4 : 4+msgLen])
	}
	return helloResult{NeedMore: true}
}

func parseClientHelloBody(b []byte) helloResult {
	res := helloResult{}
	if len(b) < 34 {
		return helloResult{Err: errors.New("short_client_hello")}
	}
	pos := 34 // version(2) + random(32)
	if pos >= len(b) {
		return helloResult{Err: errors.New("truncated")}
	}
	sidLen := int(b[pos])
	pos += 1 + sidLen
	if pos+2 > len(b) {
		return helloResult{Err: errors.New("truncated")}
	}
	csLen := int(binary.BigEndian.Uint16(b[pos : pos+2]))
	pos += 2 + csLen
	if pos+1 > len(b) {
		return helloResult{Err: errors.New("truncated")}
	}
	cmLen := int(b[pos])
	pos += 1 + cmLen
	if pos+2 > len(b) {
		// No extensions at all: valid ClientHello without SNI.
		return res
	}
	extLen := int(binary.BigEndian.Uint16(b[pos : pos+2]))
	pos += 2
	end := pos + extLen
	if end > len(b) {
		return helloResult{Err: errors.New("bad_extensions_length")}
	}
	for pos+4 <= end {
		etype := binary.BigEndian.Uint16(b[pos : pos+2])
		elen := int(binary.BigEndian.Uint16(b[pos+2 : pos+4]))
		pos += 4
		if pos+elen > end {
			return helloResult{Err: errors.New("bad_extension_length")}
		}
		data := b[pos : pos+elen]
		pos += elen
		switch etype {
		case 0x0000: // server_name
			if len(data) >= 5 {
				listLen := int(binary.BigEndian.Uint16(data[0:2]))
				if listLen+2 <= len(data) {
					p := 2
					count := 0
					for p+3 <= 2+listLen {
						ntype := data[p]
						nlen := int(binary.BigEndian.Uint16(data[p+1 : p+3]))
						p += 3
						if p+nlen > len(data) {
							break
						}
						if ntype == 0 {
							count++
							if count == 1 {
								res.SNI = string(data[p : p+nlen])
							} else {
								res.DupSNI = true
							}
						}
						p += nlen
					}
				}
			}
		case 0xfe0d: // encrypted_client_hello (RFC 9849 / draft)
			res.ECH = true
		case 0x0010: // ALPN
			if len(data) >= 2 {
				listLen := int(binary.BigEndian.Uint16(data[0:2]))
				p := 2
				lim := 2 + listLen
				if lim > len(data) {
					lim = len(data)
				}
				for p < lim {
					l := int(data[p])
					p++
					if p+l > lim {
						break
					}
					res.ALPN = append(res.ALPN, string(data[p:p+l]))
					p += l
				}
			}
		}
	}
	return res
}
