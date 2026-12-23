// Copyright 2026 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package transformations

import "testing"

func TestIPv6Net64(t *testing.T) {
	tests := []struct{ input, want string }{
		{"2001:db8:1:2:3:4:5:6", "2001:db8:1:2::/64"},
		{"2001:DB8:1:2::1", "2001:db8:1:2::/64"},
		{"2001:db8::1", "2001:db8::/64"},
		{"fe80::1%eth0", "fe80::/64"},
		{"::1", "::/64"},
		{"192.0.2.1", "192.0.2.1"},
		{"::ffff:192.0.2.1", "192.0.2.1"},
		{"", ""},
		{"no address", "no address"},
		{"2001:db8:1:2::/64", "2001:db8:1:2::/64"},
		{"[2001:db8::1]:443", "[2001:db8::1]:443"},
	}
	for _, tc := range tests {
		t.Run(tc.input, func(t *testing.T) {
			got, changed, err := ipv6Net64(tc.input)
			if err != nil || got != tc.want || changed != (tc.input != tc.want) {
				t.Errorf("got %q, %v, %v, want %q", got, changed, err, tc.want)
			}
		})
	}
}
