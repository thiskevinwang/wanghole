//go:build !darwin && !linux

package tun

import (
	"errors"
	"net/netip"
)

func OpenOS(preferredName string, mtu int) (Device, error) {
	return nil, errors.New("OS TUN is only supported on macOS and Linux; use --userspace mode")
}

func ConfigureOS(ifName string, vip netip.Addr, cidr netip.Prefix, mtu int) error {
	return errors.New("OS TUN configuration is only supported on macOS and Linux")
}
