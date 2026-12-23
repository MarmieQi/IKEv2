//go:build !windows

package pptp

import (
	"os"
	"strconv"
	"strings"
	"syscall"
)

func terminatePID(pid int) error {
	if pid <= 1 {
		return nil
	}
	err := syscall.Kill(pid, syscall.SIGTERM)
	if err == syscall.ESRCH {
		return nil
	}
	return err
}

func readInterfaceTraffic(iface string) (upload, download uint64, ok bool) {
	if iface == "" || strings.ContainsAny(iface, "/\\") {
		return 0, 0, false
	}
	rxRaw, err := os.ReadFile("/sys/class/net/" + iface + "/statistics/rx_bytes")
	if err != nil {
		return 0, 0, false
	}
	txRaw, err := os.ReadFile("/sys/class/net/" + iface + "/statistics/tx_bytes")
	if err != nil {
		return 0, 0, false
	}
	rx, err1 := strconv.ParseUint(strings.TrimSpace(string(rxRaw)), 10, 64)
	tx, err2 := strconv.ParseUint(strings.TrimSpace(string(txRaw)), 10, 64)
	if err1 != nil || err2 != nil {
		return 0, 0, false
	}
	// From the server's pppX interface perspective, rx is client upload and tx is client download.
	return rx, tx, true
}

func interfaceExists(iface string) bool {
	if iface == "" || strings.ContainsAny(iface, "/\\") {
		return false
	}
	_, err := os.Stat("/sys/class/net/" + iface)
	return err == nil
}
