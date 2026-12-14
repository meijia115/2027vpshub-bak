package sys

import (
	"net"
	"testing"
)

func TestFilterNetworkInterfaces(t *testing.T) {
	ifaces := []net.Interface{
		{Index: 1, Name: "lo", Flags: net.FlagUp | net.FlagLoopback},
		{Index: 2, Name: "docker0", Flags: net.FlagUp},
		{Index: 3, Name: "veth8a91f", Flags: net.FlagUp},
		{Index: 4, Name: "br-91ab2c", Flags: net.FlagUp},
		{Index: 5, Name: "virbr0", Flags: net.FlagUp},
		{Index: 6, Name: "eth1", Flags: 0}, // down interface should be excluded
		{Index: 7, Name: "wg0", Flags: net.FlagUp},
		{Index: 8, Name: "eth0", Flags: net.FlagUp},
	}

	addrMap := map[string][]net.Addr{
		"wg0": {
			&net.IPNet{IP: net.ParseIP("10.8.0.1"), Mask: net.CIDRMask(24, 32)},
		},
		"eth0": {
			&net.IPNet{IP: net.ParseIP("fe80::1"), Mask: net.CIDRMask(64, 128)},
			&net.IPNet{IP: net.ParseIP("157.228.136.137"), Mask: net.CIDRMask(24, 32)},
			&net.IPNet{IP: net.ParseIP("2001:db8::10"), Mask: net.CIDRMask(64, 128)},
		},
	}

	got := filterNetworkInterfaces(ifaces, "eth0", func(ifi net.Interface) ([]net.Addr, error) {
		return addrMap[ifi.Name], nil
	})

	if len(got) != 2 {
		t.Fatalf("expected 2 interfaces after filtering, got %d: %+v", len(got), got)
	}

	// Default interface should sort first
	if got[0].Name != "eth0" || !got[0].IsDefault {
		t.Fatalf("expected eth0 sorted first as default, got %+v", got[0])
	}
	if got[0].IPv4 != "157.228.136.137" {
		t.Fatalf("expected eth0 IPv4 157.228.136.137, got %q", got[0].IPv4)
	}
	if got[0].IPv6 != "2001:db8::10" {
		t.Fatalf("expected eth0 non-link-local IPv6 2001:db8::10, got %q", got[0].IPv6)
	}

	if got[1].Name != "wg0" || got[1].IsDefault {
		t.Fatalf("expected wg0 sorted second with IsDefault=false, got %+v", got[1])
	}
	if got[1].IPv4 != "10.8.0.1" {
		t.Fatalf("expected wg0 IPv4 10.8.0.1, got %q", got[1].IPv4)
	}
}

func TestIsVirtualNoiseIface(t *testing.T) {
	noise := []string{"", "lo", "docker0", "veth123", "br-abcd", "virbr0", "DOCKER_GW"}
	for _, n := range noise {
		if !isVirtualNoiseIface(n) {
			t.Fatalf("expected %q to be treated as noise interface", n)
		}
	}
	valid := []string{"eth0", "ens3", "enp1s0", "wg0", "tailscale0"}
	for _, v := range valid {
		if isVirtualNoiseIface(v) {
			t.Fatalf("expected %q to be kept as valid interface", v)
		}
	}
}
