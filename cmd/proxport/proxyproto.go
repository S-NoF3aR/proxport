package main

import (
	"encoding/binary"
	"fmt"
	"net"
)

// PROXY protocol, see https://www.haproxy.org/download/2.9/doc/proxy-protocol.txt
var proxyV2Signature = []byte{0x0D, 0x0A, 0x0D, 0x0A, 0x00, 0x0D, 0x0A, 0x51, 0x55, 0x49, 0x54, 0x0A}

// proxyHeader builds the PROXY protocol header that tells the backend the
// real client address (src) and the address the client connected to (dst).
func proxyHeader(version string, src, dst net.Addr) ([]byte, error) {
	srcTCP, ok1 := src.(*net.TCPAddr)
	dstTCP, ok2 := dst.(*net.TCPAddr)
	if !ok1 || !ok2 {
		return nil, fmt.Errorf("proxy protocol needs TCP addresses, got %T and %T", src, dst)
	}

	srcIP, dstIP := srcTCP.IP, dstTCP.IP
	ipv4 := srcIP.To4() != nil && dstIP.To4() != nil
	if ipv4 {
		srcIP, dstIP = srcIP.To4(), dstIP.To4()
	} else {
		srcIP, dstIP = srcIP.To16(), dstIP.To16()
	}

	switch version {
	case "v1":
		family := "TCP6"
		if ipv4 {
			family = "TCP4"
		}
		return []byte(fmt.Sprintf("PROXY %s %s %s %d %d\r\n",
			family, srcIP, dstIP, srcTCP.Port, dstTCP.Port)), nil

	case "v2":
		family := byte(0x21) // TCP over IPv6
		if ipv4 {
			family = 0x11 // TCP over IPv4
		}
		addrLen := 2*len(srcIP) + 4

		header := make([]byte, 0, 16+addrLen)
		header = append(header, proxyV2Signature...)
		header = append(header, 0x21, family) // version 2, command PROXY
		header = binary.BigEndian.AppendUint16(header, uint16(addrLen))
		header = append(header, srcIP...)
		header = append(header, dstIP...)
		header = binary.BigEndian.AppendUint16(header, uint16(srcTCP.Port))
		header = binary.BigEndian.AppendUint16(header, uint16(dstTCP.Port))
		return header, nil
	}

	return nil, fmt.Errorf("unknown proxy protocol version %q", version)
}
