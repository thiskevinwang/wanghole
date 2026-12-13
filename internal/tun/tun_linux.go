//go:build linux

package tun

import (
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"
)

type linuxTUN struct {
	file *os.File
	name string
	mtu  int
}

func OpenOS(preferredName string, mtu int) (Device, error) {
	if mtu <= 0 {
		mtu = DefaultMTU
	}
	if preferredName == "" {
		preferredName = "wanghole0"
	}
	fd, err := unix.Open("/dev/net/tun", unix.O_RDWR|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, fmt.Errorf("open /dev/net/tun (requires root or CAP_NET_ADMIN): %w", err)
	}
	ifr, err := unix.NewIfreq(preferredName)
	if err != nil {
		_ = unix.Close(fd)
		return nil, err
	}
	ifr.SetUint16(unix.IFF_TUN | unix.IFF_NO_PI)
	if err := unix.IoctlIfreq(fd, unix.TUNSETIFF, ifr); err != nil {
		_ = unix.Close(fd)
		return nil, fmt.Errorf("TUNSETIFF %s: %w", preferredName, err)
	}
	if err := unix.SetNonblock(fd, true); err != nil {
		_ = unix.Close(fd)
		return nil, err
	}
	name := ifr.Name()
	return &linuxTUN{
		file: os.NewFile(uintptr(fd), name),
		name: name,
		mtu:  mtu,
	}, nil
}

func ConfigureOS(ifName string, vip netip.Addr, cidr netip.Prefix, mtu int) error {
	if mtu <= 0 {
		mtu = DefaultMTU
	}
	addrCIDR := fmt.Sprintf("%s/%d", vip.String(), cidr.Bits())
	if out, err := exec.Command("ip", "addr", "replace", addrCIDR, "dev", ifName).CombinedOutput(); err != nil {
		return fmt.Errorf("ip addr replace %s dev %s: %w (%s)", addrCIDR, ifName, err, strings.TrimSpace(string(out)))
	}
	if out, err := exec.Command("ip", "link", "set", "dev", ifName, "mtu", strconv.Itoa(mtu), "up").CombinedOutput(); err != nil {
		return fmt.Errorf("ip link set %s up: %w (%s)", ifName, err, strings.TrimSpace(string(out)))
	}
	return nil
}

func (l *linuxTUN) Name() string               { return l.name }
func (l *linuxTUN) MTU() int                   { return l.mtu }
func (l *linuxTUN) Read(buf []byte) (int, error) { return l.file.Read(buf) }
func (l *linuxTUN) Write(pkt []byte) (int, error) { return l.file.Write(pkt) }
func (l *linuxTUN) Close() error               { return l.file.Close() }
