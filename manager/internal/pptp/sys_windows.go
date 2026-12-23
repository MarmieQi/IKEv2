//go:build windows

package pptp

func terminatePID(int) error { return nil }

func readInterfaceTraffic(string) (uint64, uint64, bool) { return 0, 0, false }

func interfaceExists(string) bool { return true }
