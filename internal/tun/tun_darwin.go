//go:build darwin

package tun

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"sync"

	"golang.org/x/sys/unix"
)

const (
	utunControlName = "com.apple.net.utun_control"
	sysprotoControl = 2
	utunOptIfname   = 2
)

type darwinTUN struct {
	file *os.File
	name string
	mtu  int
	rmu  sync.Mutex
	rbuf []byte
	wmu  sync.Mutex
	wbuf []byte
}

func OpenOS(preferredName string, mtu int) (Device, error) {
	if mtu <= 0 {
		mtu = DefaultMTU
	}
	fd, err := unix.Socket(unix.AF_SYSTEM, unix.SOCK_DGRAM, sysprotoControl)
	if err != nil {
		return nil, fmt.Errorf("open AF_SYSTEM utun socket (requires root/sudo): %w", err)
	}
	unix.CloseOnExec(fd)

	var ctlInfo unix.CtlInfo
	copy(ctlInfo.Name[:], utunControlName)
	if err := unix.IoctlCtlInfo(fd, &ctlInfo); err != nil {
		_ = unix.Close(fd)
		return nil, fmt.Errorf("CTLIOCGINFO %s: %w", utunControlName, err)
	}

	var unit uint32
	if strings.HasPrefix(preferredName, "utun") {
		if n, err := strconv.ParseUint(strings.TrimPrefix(preferredName, "utun"), 10, 32); err == nil {
			unit = uint32(n) + 1
		}
	}
	if err := unix.Connect(fd, &unix.SockaddrCtl{ID: ctlInfo.Id, Unit: unit}); err != nil {
		_ = unix.Close(fd)
		return nil, fmt.Errorf("connect utun socket (requires root/sudo): %w", err)
	}

	ifName, err := unix.GetsockoptString(fd, sysprotoControl, utunOptIfname)
	if err != nil {
		_ = unix.Close(fd)
		return nil, fmt.Errorf("get utun interface name: %w", err)
	}
	ifName = strings.TrimRight(ifName, "\x00")

	if err := unix.SetNonblock(fd, true); err != nil {
		_ = unix.Close(fd)
		return nil, fmt.Errorf("set utun nonblocking: %w", err)
	}

	return &darwinTUN{
		file: os.NewFile(uintptr(fd), ifName),
		name: ifName,
		mtu:  mtu,
		rbuf: make([]byte, 4+65536),
		wbuf: make([]byte, 4+65536),
	}, nil
}

func ConfigureOS(ifName string, vip netip.Addr, cidr netip.Prefix, mtu int) error {
	if mtu <= 0 {
		mtu = DefaultMTU
	}
	mask := prefixToIPv4MaskString(cidr.Bits())
	ifconfigArgs := []string{
		ifName, "inet", vip.String(), vip.String(),
		"netmask", mask,
		"mtu", strconv.Itoa(mtu), "up",
	}
	if out, err := exec.Command("/sbin/ifconfig", ifconfigArgs...).CombinedOutput(); err != nil {
		return fmt.Errorf("ifconfig %s: %w (%s)", ifName, err, strings.TrimSpace(string(out)))
	}
	routeArgs := []string{"-n", "add", "-net", cidr.Masked().String(), "-interface", ifName}
	if out, err := exec.Command("/sbin/route", routeArgs...).CombinedOutput(); err != nil {
		// Ignore "File exists" if route already points to utun.
		if !strings.Contains(string(out), "File exists") {
			return fmt.Errorf("route add %s: %w (%s)", cidr, err, strings.TrimSpace(string(out)))
		}
	}
	return nil
}

func (d *darwinTUN) Name() string { return d.name }
func (d *darwinTUN) MTU() int     { return d.mtu }

func (d *darwinTUN) Read(buf []byte) (int, error) {
	d.rmu.Lock()
	defer d.rmu.Unlock()
	for {
		n, err := d.file.Read(d.rbuf)
		if err != nil {
			return 0, err
		}
		if n <= 4 {
			continue
		}
		return copy(buf, d.rbuf[4:n]), nil
	}
}

func (d *darwinTUN) Write(pkt []byte) (int, error) {
	if len(pkt) == 0 {
		return 0, nil
	}
	var family uint32
	switch pkt[0] >> 4 {
	case 4:
		family = unix.AF_INET
	case 6:
		family = unix.AF_INET6
	default:
		return 0, errors.New("unsupported IP version")
	}

	d.wmu.Lock()
	defer d.wmu.Unlock()
	if 4+len(pkt) > len(d.wbuf) {
		d.wbuf = make([]byte, 4+len(pkt))
	}
	binary.BigEndian.PutUint32(d.wbuf[0:4], family)
	copy(d.wbuf[4:], pkt)
	n, err := d.file.Write(d.wbuf[:4+len(pkt)])
	if err != nil {
		return 0, err
	}
	if n <= 4 {
		return 0, nil
	}
	return n - 4, nil
}

func (d *darwinTUN) Close() error {
	return d.file.Close()
}

func prefixToIPv4MaskString(bits int) string {
	m := net.CIDRMask(bits, 32)
	return net.IP(m).String()
}
