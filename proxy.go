package main

import (
	"bufio"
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
	s.decideAndForward(c, br, tc, base, base.SNI, dstIP, dstPort)
}

func (s *State) decideAndForward(c net.Conn, br *bufio.Reader, tc *net.TCPConn, base Decision, host, dstIP string, dstPort int) {
	tc.SetReadDeadline(time.Time{})
	if host == "" {
		base.Verdict = "deny"
		base.Reason = "no_sni"
		s.logDecision(base)
		if base.Proto == "http" {
			writeHTTP403(c)
		} else {
			writeTLSAlert(c)
		}
		return
	}
	allowed, reason := s.checkPolicy(base.Sandbox, host, dstPort)
	if !allowed {
		base.Verdict = "deny"
		base.Reason = reason
		s.logDecision(base)
		if base.Proto == "http" {
			writeHTTP403(c)
		} else {
			writeTLSAlert(c)
		}
		return
	}
	if !s.config().SNIOnly && !s.hasBinding(base.Sandbox, host, dstIP) {
		base.Verdict = "deny"
		base.Reason = "no_dns_binding"
		s.logDecision(base)
		if base.Proto == "http" {
			writeHTTP403(c)
		} else {
			writeTLSAlert(c)
		}
		return
	}
	up, err := net.DialTimeout("tcp", net.JoinHostPort(dstIP, strconv.Itoa(dstPort)), 5*time.Second)
	if err != nil {
		base.Verdict = "deny"
		base.Reason = "upstream_dial_failed"
		s.logDecision(base)
		if base.Proto == "http" {
			writeHTTP502(c)
		} else {
			writeTLSAlert(c)
		}
		return
	}
	defer up.Close()
	base.Verdict = "allow"
	base.Reason = "dns+host_binding"
	if s.config().SNIOnly {
		base.Reason = "sni_only"
	}
	s.logDecision(base)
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
