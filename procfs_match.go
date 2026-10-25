package libexclavecore

import (
	"slices"
	"strings"
)

func rankProcNetSocket(isUDP bool, source string, destination string, local string, remote string, zeroAddrs []string) int {
	switch {
	case strings.EqualFold(source, local) && strings.EqualFold(destination, remote):
		return 3
	case !isUDP:
		return 0
	case strings.EqualFold(source, local):
		return 2
	case slices.ContainsFunc(zeroAddrs, func(zeroAddr string) bool {
		return strings.EqualFold(local, zeroAddr)
	}):
		return 1
	default:
		return 0
	}
}
