// Copyright 2026 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package transformations

import (
	"net/netip"
)

// Description:
// Replaces an IPv6 address with its /64 network, the least that one customer owns, so that
// a client can't get a new counter by changing its address. An IPv4 address, also one written as
// IPv6 (`::ffff:192.0.2.1`), becomes the plain IPv4 address. Other input is left as it is.
//
// Example:
// ```seclang
// # 2001:db8:1:2:3:4:5:6 becomes 2001:db8:1:2::/64
// SecRule REMOTE_ADDR "@unconditionalMatch" "id:1,phase:1,nolog,pass,t:none,t:ipv6Net64,initcol:ip=%{MATCHED_VAR}"
// ```
func ipv6Net64(input string) (string, bool, error) {
	addr, err := netip.ParseAddr(input)
	if err != nil {
		return input, false, nil
	}
	addr = addr.Unmap().WithZone("")
	output := addr.String()
	if addr.Is6() {
		// The error is only for an invalid length
		prefix, _ := addr.Prefix(64)
		output = prefix.String()
	}
	return output, output != input, nil
}
