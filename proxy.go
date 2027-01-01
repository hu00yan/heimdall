package main

import (
	"bufio"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unsafe"
)

const soOriginalDst = 80

func originalDst(c *net.TCPConn) (ip string, port int, err error) {
	raw, err := c.SyscallConn()
	if err != nil {
		return "", 0, err
	}
	var sa [128]byte
	l := uint32(len(sa))
	var sockErr syscall.Errno
	err = raw.Control(func(fd uintptr) {
		_, _, sockErr = syscall.Syscall6(syscall.SYS_GETSOCKOPT, fd, 0, soOriginalDst,
			uintptr(unsafe.Pointer(&sa[0])), uintptr(unsafe.Pointer(&l)), 0)
	})
	if err != nil {
		return "", 0, err
	}
	if sockErr != 0 {
		return "", 0, sockErr
	}
	family := uint16(sa[0]) | uint16(sa[1])<<8
	if family != syscall.AF_INET {
		return "", 0, errors.New("original_dst_not_ipv4")
	}
	port = int(sa[2])<<8 | int(sa[3])
	ip = net.IPv4(sa[4], sa[5], sa[6], sa[7]).String()
	return ip, port, nil
}

func (s *State) serveProxy() error {
	cfg := s.config()
	ln, err := net.Listen("tcp", cfg.ProxyListen)
	if err != nil {
		return err
	}
	for {
		c, err := ln.Accept()
		if err != nil {
			continue
		}
		go s.handleConn(c)
	}
}

func (s *State) handleConn(c net.Conn) {
	defer c.Close()
	tc, ok := c.(*net.TCPConn)
	if !ok {
		return
	}
	client := clientIP(c.RemoteAddr().String())
	dstIP, dstPort, err := originalDst(tc)
	if err != nil {
		s.logDecision(Decision{TS: time.Now().UnixMilli(), Sandbox: client, Verdict: "deny", Reason: "no_original_dst:" + err.Error()})
		return
	}
	tc.SetReadDeadline(time.Now().Add(5 * time.Second))
	br := bufio.NewReaderSize(tc, 64*1024)

	base := Decision{TS: time.Now().UnixMilli(), Sandbox: client, DstIP: dstIP, DstPort: dstPort}

	if dstPort == 80 {
		host, perr := peekHTTPHost(br)
		if perr != nil {
			base.Verdict = "deny"
			base.Reason = "http_parse_error"
			s.logDecision(base)
			writeHTTP403(c)
			return
		}
		base.SNI = host
		base.Proto = "http"
		s.decideAndForward(c, br, tc, base, host, dstIP, dstPort)
		return
	}

	// Classify the flow: a TLS handshake record (0x16) is parsed for SNI; any
	// other flow on a non-HTTP port is decided at L4 against the DNS binding
	// and the allowlisted port, so an allowlist entry for e.g. 6379 works and
	// its refusal is recorded like any other.
	first, ferr := br.Peek(1)
	if ferr != nil {
		base.Verdict = "deny"
		base.Reason = "no_data"
		s.logDecision(base)
		return
	}
	if dstPort != 443 && first[0] != 0x16 {
		base.Proto = "l4"
		allow, reason, host := s.decideL4(client, dstIP, dstPort)
		base.SNI = host
		if !allow {
			base.Verdict = "deny"
			base.Reason = reason
			s.logDecision(base)
			return
		}
		if s.config().BlockInternal && isInternalIP(dstIP) {
			base.Verdict = "deny"
			base.Reason = "internal_destination"
			s.logDecision(base)
			return
		}
		s.pipe(c, br, tc, base, dstIP, dstPort, host, reason)
		return
	}

	// TLS path: peek enough bytes for a ClientHello.
	base.Proto = "tls"
	var hello helloResult
	for {
		n := br.Buffered()
		if n > 0 {
			peek, _ := br.Peek(n)
			hello = parseTLSClientHello(peek)
			if hello.Err != nil || !hello.NeedMore {
				break
			}
			if n >= 64*1024-1 {
				break
			}
		}
		if _, err := br.Peek(n + 1); err != nil {
			break
		}
	}
	if hello.Err != nil {
		base.Verdict = "deny"
		base.Reason = "clienthello_parse_error:" + hello.Err.Error()
		s.logDecision(base)
		writeTLSAlert(c)
		return
	}
	if hello.NeedMore {
		base.Verdict = "deny"
		base.Reason = "clienthello_incomplete"
		s.logDecision(base)
		writeTLSAlert(c)
		return
	}
	base.SNI = strings.ToLower(strings.TrimSuffix(hello.SNI, "."))
	if hello.ECH {
		base.Verdict = "deny"
		base.Reason = "ech_present"
		s.logDecision(base)
		writeTLSAlert(c)
		return
	}
	if hello.DupSNI {
		base.Verdict = "deny"
		base.Reason = "duplicate_sni"
		s.logDecision(base)
		writeTLSAlert(c)
		return
	}
	s.decideAndForward(c, br, tc, base, base.SNI, dstIP, dstPort)
}

func (s *State) decideAndForward(c net.Conn, br *bufio.Reader, tc *net.TCPConn, base Decision, host, dstIP string, dstPort int) {
	tc.SetReadDeadline(time.Time{})
	cfg := s.config()
	deny := func(reason string) {
		base.Verdict = "deny"
		base.Reason = reason
		s.logDecision(base)
		if base.Proto == "http" {
			writeHTTP403(c)
		} else {
			writeTLSAlert(c)
		}
	}
	if host == "" {
		deny("no_sni")
		return
	}
	if allowed, reason := s.checkPolicy(base.Sandbox, host, dstPort); !allowed {
		deny(reason)
		return
	}
	if !cfg.SNIOnly && !s.hasBinding(base.Sandbox, host, dstIP) {
		deny("no_dns_binding")
		return
	}
	if cfg.BlockInternal && isInternalIP(dstIP) {
		deny("internal_destination")
		return
	}
	if cfg.L7Terminate && base.Proto == "tls" {
		s.forwardL7(c, br, tc, base, host, dstIP, dstPort)
		return
	}
	base.Verdict = "allow"
	base.Reason = "dns+host_binding"
	if cfg.SNIOnly {
		base.Reason = "sni_only"
	}
	s.pipe(c, br, tc, base, dstIP, dstPort, host, base.Reason)
}

// pipe dials the destination, records the allow decision and relays both ways.
func (s *State) pipe(c net.Conn, br *bufio.Reader, tc *net.TCPConn, base Decision, dstIP string, dstPort int, host, reason string) {
	up, err := net.DialTimeout("tcp", net.JoinHostPort(dstIP, strconv.Itoa(dstPort)), 5*time.Second)
	if err != nil {
		base.Verdict = "deny"
		base.Reason = "upstream_dial_failed"
		s.logDecision(base)
		return
	}
	defer up.Close()
	base.Verdict = "allow"
	base.Reason = reason
	s.logDecision(base)
	s.watchConn(c, up, base.Sandbox, host, dstIP, dstPort)
	done := make(chan struct{}, 2)
	go func() {
		io.Copy(up, br)
		if tc, ok := up.(*net.TCPConn); ok {
			tc.CloseWrite()
		}
		done <- struct{}{}
	}()
	go func() {
		io.Copy(c, up)
		if tc, ok := c.(*net.TCPConn); ok {
			tc.CloseWrite()
		}
		done <- struct{}{}
	}()
	<-done
	<-done
}

type prefixConn struct {
	net.Conn
	r *bufio.Reader
}

func (p *prefixConn) Read(b []byte) (int, error) { return p.r.Read(b) }

// watchConn enforces binding expiry and (optionally) policy revocation on live connections.
func (s *State) watchConn(a, b net.Conn, client, host, dstIP string, dstPort int) {
	cfg := s.config()
	if !cfg.EnforceBindExpiry && !cfg.RecheckPolicy {
		return
	}
	go func() {
		t := time.NewTicker(100 * time.Millisecond)
		defer t.Stop()
		for range t.C {
			cfg := s.config()
			if cfg.EnforceBindExpiry && !cfg.SNIOnly && !s.hasBinding(client, host, dstIP) {
				a.Close()
				b.Close()
				return
			}
			if cfg.RecheckPolicy {
				if ok, _ := s.checkPolicy(client, host, dstPort); !ok {
					a.Close()
					b.Close()
					return
				}
			}
		}
	}()
}

// forwardL7 terminates TLS with the lab certificate, enforces HTTP Host == SNI,
// and relays to the origin over a fresh TLS connection.
func (s *State) forwardL7(c net.Conn, br *bufio.Reader, tc *net.TCPConn, base Decision, host, dstIP string, dstPort int) {
	s.l7CertMu.RLock()
	cert := s.l7Cert
	s.l7CertMu.RUnlock()
	if cert == nil {
		base.Verdict = "deny"
		base.Reason = "l7_cert_missing"
		s.logDecision(base)
		writeTLSAlert(c)
		return
	}
	cfg := s.config()
	pc := &prefixConn{Conn: tc, r: br}
	sc := tls.Server(pc, &tls.Config{
		Certificates: []tls.Certificate{*cert},
		NextProtos:   []string{"http/1.1"},
		MinVersion:   tls.VersionTLS12,
	})
	tc.SetDeadline(time.Now().Add(5 * time.Second))
	if err := sc.Handshake(); err != nil {
		base.Verdict = "deny"
		base.Reason = "tls_handshake_failed:" + err.Error()
		s.logDecision(base)
		return
	}
	head, err := readHTTPHead(sc)
	if err != nil {
		base.Verdict = "deny"
		base.Reason = "http_head_error"
		s.logDecision(base)
		return
	}
	effHost := requestHost(head)
	if effHost == "" {
		base.Verdict = "deny"
		base.Reason = "no_host_header"
		s.logDecision(base)
		sc.Write([]byte("HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"))
		sc.Close()
		return
	}
	if normHost(effHost) != normHost(host) {
		base.Verdict = "deny"
		base.Reason = "host_sni_mismatch"
		s.logDecision(base)
		sc.Write([]byte("HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"))
		sc.Close()
		return
	}
	if allowed, reason := s.checkPolicy(base.Sandbox, effHost, dstPort); !allowed {
		base.Verdict = "deny"
		base.Reason = reason
		s.logDecision(base)
		sc.Write([]byte("HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"))
		sc.Close()
		return
	}
	if !cfg.SNIOnly && !s.hasBinding(base.Sandbox, effHost, dstIP) {
		base.Verdict = "deny"
		base.Reason = "no_dns_binding"
		s.logDecision(base)
		sc.Write([]byte("HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"))
		sc.Close()
		return
	}
	up, err := tls.DialWithDialer(&net.Dialer{Timeout: 5 * time.Second}, "tcp",
		net.JoinHostPort(dstIP, strconv.Itoa(dstPort)),
		&tls.Config{ServerName: host, InsecureSkipVerify: true})
	if err != nil {
		base.Verdict = "deny"
		base.Reason = "upstream_dial_failed"
		s.logDecision(base)
		sc.Write([]byte("HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"))
		sc.Close()
		return
	}
	defer up.Close()
	base.Verdict = "allow"
	base.Reason = "dns+host_binding+l7_host_checked"
	s.logDecision(base)
	tc.SetDeadline(time.Time{})
	s.watchConn(sc, up, base.Sandbox, host, dstIP, dstPort)
	if _, err := up.Write(head); err != nil {
		sc.Close()
		return
	}
	done := make(chan struct{}, 2)
	go func() {
		io.Copy(up, sc)
		up.CloseWrite()
		done <- struct{}{}
	}()
	go func() {
		io.Copy(sc, up)
		sc.CloseWrite()
		done <- struct{}{}
	}()
	<-done
	<-done
}

func readHTTPHead(r io.Reader) ([]byte, error) {
	var buf []byte
	tmp := make([]byte, 4096)
	for {
		n, err := r.Read(tmp)
		if n > 0 {
			buf = append(buf, tmp[:n]...)
			if idx := strings.Index(string(buf), "\r\n\r\n"); idx >= 0 {
				return buf[:idx+4], nil
			}
			if len(buf) > 64*1024 {
				return nil, errors.New("head_too_large")
			}
		}
		if err != nil {
			return nil, err
		}
	}
}

func requestHost(head []byte) string {
	lines := strings.Split(string(head), "\r\n")
	if len(lines) == 0 {
		return ""
	}
	// absolute-form request line: METHOD http://host/path HTTP/1.1
	parts := strings.Fields(lines[0])
	if len(parts) >= 2 && strings.HasPrefix(strings.ToLower(parts[1]), "http://") {
		rest := parts[1][7:]
		if i := strings.IndexAny(rest, "/?#"); i >= 0 {
			rest = rest[:i]
		}
		if rest != "" {
			return rest
		}
	}
	for _, l := range lines[1:] {
		if strings.HasPrefix(strings.ToLower(l), "host:") {
			return strings.TrimSpace(l[5:])
		}
	}
	return ""
}

func normHost(h string) string {
	h = strings.ToLower(strings.TrimSpace(h))
	if strings.Contains(h, ":") {
		if host, _, err := net.SplitHostPort(h); err == nil {
			h = host
		}
	}
	return strings.TrimSuffix(h, ".")
}

func isInternalIP(dst string) bool {
	ip := net.ParseIP(dst)
	if ip == nil {
		return true
	}
	if ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsMulticast() || ip.IsUnspecified() {
		return true
	}
	if v4 := ip.To4(); v4 != nil {
		if v4[0] == 0 || (v4[0] == 100 && v4[1] >= 64 && v4[1] <= 127) {
			return true
		}
	}
	return false
}

func peekHTTPHost(br *bufio.Reader) (string, error) {
	for {
		n := br.Buffered()
		if n > 0 {
			b, err := br.Peek(n)
			if err != nil {
				return "", err
			}
			if idx := strings.Index(string(b), "\r\n\r\n"); idx >= 0 || strings.Contains(string(b), "\r\n\r\n") {
				head := string(b)
				if idx >= 0 {
					head = head[:idx]
				}
				for _, line := range strings.Split(head, "\r\n") {
					parts := strings.SplitN(line, ":", 2)
					if len(parts) == 2 && strings.EqualFold(strings.TrimSpace(parts[0]), "host") {
						h := strings.ToLower(strings.TrimSpace(parts[1]))
						if strings.Contains(h, ":") {
							h = strings.Split(h, ":")[0]
						}
						return h, nil
					}
				}
				return "", nil
			}
			if n > 8192 {
				return "", errors.New("header_too_large")
			}
		}
		if _, err := br.Peek(1); err != nil {
			return "", err
		}
	}
}

var tlsAlert = []byte{0x15, 0x03, 0x03, 0x00, 0x02, 0x02, 0x28}

func writeTLSAlert(c net.Conn) { c.Write(tlsAlert) }

func writeHTTP403(c net.Conn) {
	fmt.Fprintf(c, "HTTP/1.1 403 Forbidden\r\nContent-Length: 18\r\nConnection: close\r\n\r\negress_default_deny")
}

func writeHTTP502(c net.Conn) {
	fmt.Fprintf(c, "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 11\r\nConnection: close\r\n\r\nbad_gateway")
}
