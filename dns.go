package main

import (
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strings"
	"time"
)

type dnsQuestion struct {
	Name  string
	QType uint16
	QClass uint16
	End   int
}

func parseDNSName(msg []byte, off int) (string, int, error) {
	var labels []string
	jumps := 0
	for {
		if off >= len(msg) {
			return "", 0, errors.New("name_out_of_range")
		}
		l := int(msg[off])
		if l == 0 {
			return strings.Join(labels, "."), off + 1, nil
		}
		if l&0xc0 == 0xc0 {
			if off+1 >= len(msg) {
				return "", 0, errors.New("bad_pointer")
			}
			ptr := int(binary.BigEndian.Uint16(msg[off:off+2]) & 0x3fff)
			jumps++
			if jumps > 16 {
				return "", 0, errors.New("pointer_loop")
			}
			sub, _, err := parseDNSName(msg, ptr)
			if err != nil {
				return "", 0, err
			}
			if sub != "" {
				labels = append(labels, sub)
			}
			return strings.Join(labels, "."), off + 2, nil
		}
		if off+1+l > len(msg) {
			return "", 0, errors.New("label_out_of_range")
		}
		labels = append(labels, strings.ToLower(string(msg[off+1:off+1+l])))
		off += 1 + l
	}
}

func parseDNSQuery(msg []byte) (dnsQuestion, error) {
	if len(msg) < 12 {
		return dnsQuestion{}, errors.New("short_dns")
	}
	qd := int(binary.BigEndian.Uint16(msg[4:6]))
	if qd != 1 {
		return dnsQuestion{}, errors.New("qdcount_not_1")
	}
	name, off, err := parseDNSName(msg, 12)
	if err != nil {
		return dnsQuestion{}, err
	}
	if off+4 > len(msg) {
		return dnsQuestion{}, errors.New("short_question")
	}
	return dnsQuestion{
		Name:   name,
		QType:  binary.BigEndian.Uint16(msg[off : off+2]),
		QClass: binary.BigEndian.Uint16(msg[off+2 : off+4]),
		End:    off + 4,
	}, nil
}

func encodeDNSName(name string) []byte {
	var out []byte
	name = strings.TrimSuffix(name, ".")
	if name != "" {
		for _, lab := range strings.Split(name, ".") {
			out = append(out, byte(len(lab)))
			out = append(out, []byte(lab)...)
		}
	}
	out = append(out, 0)
	return out
}

func buildDNSResponse(req []byte, q dnsQuestion, answers []string, ttl int, rcode int, aa bool) []byte {
	out := make([]byte, 12)
	binary.BigEndian.PutUint16(out[0:2], binary.BigEndian.Uint16(req[0:2])) // id
	flags := uint16(0x8180) | uint16(rcode&0xf)                              // QR, RD, RA
	if aa {
		flags |= 0x0400
	}
	binary.BigEndian.PutUint16(out[2:4], flags)
	binary.BigEndian.PutUint16(out[4:6], 1) // qd
	binary.BigEndian.PutUint16(out[6:8], uint16(len(answers)))
	out = append(out, encodeDNSName(q.Name)...)
	out = append(out, 0, byte(q.QType), 0, byte(q.QClass))
	for _, ip := range answers {
		v4 := net.ParseIP(ip).To4()
		if v4 == nil {
			continue
		}
		// pointer to question name at offset 12
		out = append(out, 0xc0, 0x0c)
		out = append(out, 0, 1, 0, 1) // type A, class IN
		var tb [4]byte
		binary.BigEndian.PutUint32(tb[:], uint32(ttl))
		out = append(out, tb[:]...)
		out = append(out, 0, 4)
		out = append(out, v4...)
	}
	return out
}

// parseAnswers extracts A records (name, ip, ttl) from a raw DNS response.
func parseAnswers(msg []byte) ([]string, int) {
	if len(msg) < 12 {
		return nil, 0
	}
	qd := int(binary.BigEndian.Uint16(msg[4:6]))
	an := int(binary.BigEndian.Uint16(msg[6:8]))
	off := 12
	var err error
	for i := 0; i < qd; i++ {
		_, off, err = parseDNSName(msg, off)
		if err != nil {
			return nil, 0
		}
		off += 4
	}
	var ips []string
	minTTL := 0
	for i := 0; i < an; i++ {
		_, off, err = parseDNSName(msg, off)
		if err != nil {
			break
		}
		if off+10 > len(msg) {
			break
		}
		rtype := binary.BigEndian.Uint16(msg[off : off+2])
		ttl := int(binary.BigEndian.Uint32(msg[off+4 : off+8]))
		rdlen := int(binary.BigEndian.Uint16(msg[off+8 : off+10]))
		off += 10
		if off+rdlen > len(msg) {
			break
		}
		if rtype == 1 && rdlen == 4 {
			ips = append(ips, net.IPv4(msg[off], msg[off+1], msg[off+2], msg[off+3]).String())
			if minTTL == 0 || ttl < minTTL {
				minTTL = ttl
			}
		}
		off += rdlen
	}
	return ips, minTTL
}

func (s *State) handleDNSQuery(client string, req []byte) []byte {
	q, err := parseDNSQuery(req)
	if err != nil {
		return nil
	}
	cfg := s.config()
	qtypeName := "A"
	if q.QType == 28 {
		qtypeName = "AAAA"
	}
	qname := strings.ToLower(strings.TrimSuffix(q.Name, "."))
	dec := DNSDecision{TS: time.Now().UnixMilli(), Sandbox: client, QName: qname, QType: qtypeName}

	// Cluster DNS forwarding (e.g. *.cluster.local -> CoreDNS)
	for suffix, target := range cfg.ClusterZone {
		if qname == suffix || strings.HasSuffix(qname, "."+suffix) {
			resp, err := forwardDNS(req, target, cfg.UpstreamTimeout)
			if err != nil {
				dec.Rcode = "SERVFAIL"
				dec.Verdict = "forward_error"
				dec.Reason = err.Error()
				if dec.Reason == "" {
					dec.Reason = "error"
				}
				s.logDNSDecision(dec)
				return buildDNSResponse(req, q, nil, 0, 2, false)
			}
			dec.Rcode = rcodeName(resp)
			dec.Verdict = "forwarded"
			dec.Reason = "cluster:" + target
			s.logDNSDecision(dec)
			return resp
		}
	}

	if z, ok := cfg.Zone[qname]; ok {
		if cfg.DNSAllowlist && !cfg.SNIOnly && !s.hostAllowedForAnyPort(client, qname) {
			dec.Rcode = "NXDOMAIN"
			dec.Verdict = "deny"
			dec.Reason = "not_allowlisted"
			s.logDNSDecision(dec)
			return buildDNSResponse(req, q, nil, 0, 3, true)
		}
		if q.QType == 28 { // AAAA: no v6 in testbed zone
			dec.Rcode = "NOERROR"
			dec.Verdict = "empty"
			dec.Reason = "no_aaaa"
			s.logDNSDecision(dec)
			return buildDNSResponse(req, q, nil, 0, 0, true)
		}
		ips := z.A
		if z.RebindAfter > 0 && len(z.A2) > 0 {
			s.rebindMu.Lock()
			first, ok := s.rebindFirst[qname]
			if !ok {
				first = time.Now()
				s.rebindFirst[qname] = first
			}
			s.rebindMu.Unlock()
			if time.Since(first) >= time.Duration(z.RebindAfter)*time.Second {
				ips = z.A2
			}
		}
		for _, ip := range ips {
			s.addBinding(client, qname, ip, z.TTL)
		}
		dec.Rcode = "NOERROR"
		dec.Answers = ips
		dec.Verdict = "allow"
		dec.Reason = "zone"
		s.logDNSDecision(dec)
		return buildDNSResponse(req, q, ips, z.TTL, 0, true)
	}

	// Forward other names upstream.
	if cfg.DNSAllowlist && !cfg.SNIOnly && !s.hostAllowedForAnyPort(client, qname) {
		dec.Rcode = "NXDOMAIN"
		dec.Verdict = "deny"
		dec.Reason = "not_allowlisted"
		s.logDNSDecision(dec)
		return buildDNSResponse(req, q, nil, 0, 3, false)
	}
	resp, err := forwardDNS(req, cfg.Upstream, cfg.UpstreamTimeout)
	if err != nil {
		dec.Rcode = "SERVFAIL"
		dec.Verdict = "forward_error"
		dec.Reason = "upstream_failed"
		s.logDNSDecision(dec)
		return buildDNSResponse(req, q, nil, 0, 2, false)
	}
	ips, ttl := parseAnswers(resp)
	for _, ip := range ips {
		s.addBinding(client, qname, ip, ttl)
	}
	dec.Rcode = rcodeName(resp)
	dec.Answers = ips
	dec.Verdict = "forwarded"
	dec.Reason = "upstream"
	s.logDNSDecision(dec)
	return resp
}

func rcodeName(resp []byte) string {
	if len(resp) < 4 {
		return "SERVFAIL"
	}
	switch binary.BigEndian.Uint16(resp[2:4]) & 0xf {
	case 0:
		return "NOERROR"
	case 2:
		return "SERVFAIL"
	case 3:
		return "NXDOMAIN"
	case 5:
		return "REFUSED"
	}
	return fmt.Sprintf("RCODE%d", binary.BigEndian.Uint16(resp[2:4])&0xf)
}

func forwardDNS(req []byte, addr string, timeoutMS int) ([]byte, error) {
	c, err := net.DialTimeout("udp", addr, time.Duration(timeoutMS)*time.Millisecond)
	if err != nil {
		return nil, err
	}
	defer c.Close()
	c.SetDeadline(time.Now().Add(time.Duration(timeoutMS) * time.Millisecond))
	if _, err := c.Write(req); err != nil {
		return nil, err
	}
	buf := make([]byte, 4096)
	n, err := c.Read(buf)
	if err != nil {
		return nil, err
	}
	return buf[:n], nil
}

func (s *State) serveDNS() error {
	cfg := s.config()
	pc, err := net.ListenPacket("udp", cfg.DNSListen)
	if err != nil {
		return err
	}
	go func() {
		buf := make([]byte, 4096)
		for {
			n, addr, err := pc.ReadFrom(buf)
			if err != nil {
				continue
			}
			req := make([]byte, n)
			copy(req, buf[:n])
			client := clientIP(addr.String())
			go func() {
				resp := s.handleDNSQuery(client, req)
				if resp != nil {
					pc.WriteTo(resp, addr)
				}
			}()
		}
	}()
	// DNS over TCP
	ln, err := net.Listen("tcp", cfg.DNSListen)
	if err == nil {
		go func() {
			for {
				c, err := ln.Accept()
				if err != nil {
					continue
				}
				go func(c net.Conn) {
					defer c.Close()
					c.SetDeadline(time.Now().Add(5 * time.Second))
					var lb [2]byte
					if _, err := io.ReadFull(c, lb[:]); err != nil {
						return
					}
					l := int(binary.BigEndian.Uint16(lb[:]))
					req := make([]byte, l)
					if _, err := io.ReadFull(c, req); err != nil {
						return
					}
					resp := s.handleDNSQuery(clientIP(c.RemoteAddr().String()), req)
					if resp == nil {
						return
					}
					out := make([]byte, 2+len(resp))
					binary.BigEndian.PutUint16(out[0:2], uint16(len(resp)))
					copy(out[2:], resp)
					c.Write(out)
				}(c)
			}
		}()
	}
	return nil
}

func clientIP(hostport string) string {
	h, _, err := net.SplitHostPort(hostport)
	if err != nil {
		return hostport
	}
	return h
}
