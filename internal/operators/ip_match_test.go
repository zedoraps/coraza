// Copyright 2022 Juan Pablo Tosso and the OWASP Coraza contributors
// SPDX-License-Identifier: Apache-2.0

package operators

import (
	"encoding/binary"
	"fmt"
	"math/rand"
	"net"
	"strings"
	"testing"

	"github.com/corazawaf/coraza/v3/experimental/plugins/plugintypes"
)

func TestOneAddress(t *testing.T) {
	addrok := "127.0.0.1"
	addrfail := "127.0.0.2"
	cidr := "127.0.0.1/32"
	opts := plugintypes.OperatorOptions{
		Arguments: cidr,
	}
	ipm, err := newIPMatch(opts)
	if err != nil {
		t.Error("Cannot init ipmatchtest operator")
	}
	if !ipm.Evaluate(nil, addrok) {
		t.Errorf("Invalid result for single CIDR IpMatch")
	}
	if ipm.Evaluate(nil, addrfail) {
		t.Errorf("Invalid result for single CIDR IpMatch")
	}
}

func TestMultipleAddress(t *testing.T) {
	addrok := []string{"127.0.0.1", "192.168.0.1", "192.168.0.253"}
	addrfail := []string{"127.0.0.2", "192.168.1.1"}
	cidr := "127.0.0.1, 192.168.0.0/24"
	opts := plugintypes.OperatorOptions{
		Arguments: cidr,
	}
	ipm, err := newIPMatch(opts)
	if err != nil {
		t.Error("Cannot init ipmatchtest operator")
	}
	for _, ok := range addrok {
		if !ipm.Evaluate(nil, ok) {
			t.Errorf("Invalid result for single CIDR IpMatch: %s", ok)
		}
	}

	for _, fail := range addrfail {
		if ipm.Evaluate(nil, fail) {
			t.Errorf("Invalid result for single CIDR IpMatch: %s", fail)
		}
	}
}

var ipMatchBenchSizes = []int{1_000, 10_000, 100_000, 1_000_000}

// ipMatchBenchList returns a list of n single addresses and, for lookups,
// addresses on the list and addresses between them. Listed addresses are 7
// apart, so no two of them merge into one range and the lookup searches n
// ranges. The list is shuffled, as a block list usually is not sorted.
func ipMatchBenchList(n int, v6 bool) (list string, hits, misses []string) {
	addr := func(i int) string {
		if v6 {
			ip := net.ParseIP("2001:db8::").To16()
			binary.BigEndian.PutUint32(ip[12:], uint32(i))
			return ip.String()
		}
		ip := make(net.IP, 4)
		binary.BigEndian.PutUint32(ip, 0x0a000000+uint32(i))
		return ip.String()
	}
	entries := make([]string, n)
	for i := range entries {
		entries[i] = addr(i * 7)
	}
	r := rand.New(rand.NewSource(1))
	for i := 0; i < 1024; i++ {
		j := r.Intn(n)
		hits = append(hits, addr(j*7))
		misses = append(misses, addr(j*7+3))
	}
	r.Shuffle(len(entries), func(i, j int) { entries[i], entries[j] = entries[j], entries[i] })
	return strings.Join(entries, ","), hits, misses
}

func BenchmarkIPMatch(b *testing.B) {
	for _, family := range []string{"v4", "v6"} {
		for _, n := range ipMatchBenchSizes {
			list, hits, misses := ipMatchBenchList(n, family == "v6")
			op, err := newIPMatch(plugintypes.OperatorOptions{Arguments: list})
			if err != nil {
				b.Fatal(err)
			}
			for _, c := range []struct {
				name   string
				values []string
				want   bool
			}{{"hit", hits, true}, {"miss", misses, false}} {
				b.Run(fmt.Sprintf("%s/%d/%s", family, n, c.name), func(b *testing.B) {
					b.ReportAllocs()
					for i := 0; b.Loop(); i++ {
						if op.Evaluate(nil, c.values[i&1023]) != c.want {
							b.Fatalf("%s: want %v", c.values[i&1023], c.want)
						}
					}
				})
			}
		}
	}
}

// BenchmarkIPMatchLoad measures building the operator from a list, the cost
// paid when the rules are loaded.
func BenchmarkIPMatchLoad(b *testing.B) {
	for _, family := range []string{"v4", "v6"} {
		for _, n := range ipMatchBenchSizes {
			list, _, _ := ipMatchBenchList(n, family == "v6")
			b.Run(fmt.Sprintf("%s/%d", family, n), func(b *testing.B) {
				b.ReportAllocs()
				for b.Loop() {
					if _, err := newIPMatch(plugintypes.OperatorOptions{Arguments: list}); err != nil {
						b.Fatal(err)
					}
				}
			})
		}
	}
}
