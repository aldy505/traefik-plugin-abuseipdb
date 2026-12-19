package abuseipdb

import (
	"fmt"
	"net"
	"net/http"
	"strings"
)

// reservedNets are special-purpose ranges that AbuseIPDB cannot meaningfully
// report on. Skipping them saves quota and avoids depending on the remote API.
var reservedNets = parseNets([]string{
	"0.0.0.0/8",
	"100.64.0.0/10",
	"192.0.0.0/24",
	"192.0.2.0/24",
	"198.18.0.0/15",
	"198.51.100.0/24",
	"203.0.113.0/24",
	"240.0.0.0/4",
	"2001:db8::/32",
})

func ipKey(ip net.IP) string {
	if v4 := ip.To4(); v4 != nil {
		return v4.String()
	}
	return ip.String()
}

func normalizeIP(raw string) net.IP {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return nil
	}
	ip := net.ParseIP(raw)
	if ip == nil {
		return nil
	}
	if v4 := ip.To4(); v4 != nil {
		return v4
	}
	return ip
}

func parseRemoteAddr(address string) net.IP {
	address = strings.TrimSpace(address)
	if address == "" {
		return nil
	}

	host, _, err := net.SplitHostPort(address)
	if err != nil {
		host = strings.Trim(address, "[]")
	}
	return normalizeIP(host)
}

func resolveClientIP(req *http.Request, headerName string, trusted []*net.IPNet) net.IP {
	remote := parseRemoteAddr(req.RemoteAddr)
	if remote == nil {
		return nil
	}

	headerName = strings.TrimSpace(headerName)
	if headerName == "" || len(trusted) == 0 || !isTrusted(remote, trusted) {
		return remote
	}

	value := strings.TrimSpace(req.Header.Get(headerName))
	if value == "" {
		return remote
	}

	if !strings.EqualFold(headerName, "X-Forwarded-For") {
		if ip := normalizeIP(strings.TrimSpace(strings.Split(value, ",")[0])); ip != nil {
			return ip
		}
		return remote
	}

	parts := strings.Split(value, ",")
	chain := make([]net.IP, 0, len(parts)+1)
	for _, part := range parts {
		if ip := normalizeIP(part); ip != nil {
			chain = append(chain, ip)
		}
	}
	chain = append(chain, remote)

	// Walk from the closest hop outwards and return the first address that is
	// not a trusted proxy. This cannot be spoofed by the client when the direct
	// peer is a trusted proxy.
	for index := len(chain) - 1; index >= 0; index-- {
		ip := chain[index]
		if index == len(chain)-1 || isTrusted(ip, trusted) {
			continue
		}
		return ip
	}
	if len(chain) > 0 {
		return chain[0]
	}
	return remote
}

func isTrusted(ip net.IP, networks []*net.IPNet) bool {
	for _, network := range networks {
		if network.Contains(ip) {
			return true
		}
	}
	return false
}

func isNonPublic(ip net.IP) bool {
	if !ip.IsGlobalUnicast() || ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast() {
		return true
	}
	for _, network := range reservedNets {
		if network.Contains(ip) {
			return true
		}
	}
	return false
}

func parseIPNets(name string, values []string, allowIndividual bool) ([]*net.IPNet, error) {
	networks := make([]*net.IPNet, 0, len(values))
	for _, value := range values {
		value = strings.TrimSpace(value)
		if value == "" {
			continue
		}

		if _, network, err := net.ParseCIDR(value); err == nil {
			networks = append(networks, network)
			continue
		}
		if !allowIndividual {
			return nil, fmt.Errorf("abuseipdb: %s entry %q is not a CIDR", name, value)
		}

		ip := normalizeIP(value)
		if ip == nil {
			return nil, fmt.Errorf("abuseipdb: %s entry %q is not an IP or CIDR", name, value)
		}
		bits := 128
		if ip.To4() != nil {
			bits = 32
		}
		networks = append(networks, &net.IPNet{IP: ip, Mask: net.CIDRMask(bits, bits)})
	}
	return networks, nil
}

func parseNets(values []string) []*net.IPNet {
	networks, _ := parseIPNets("networks", values, false)
	return networks
}
