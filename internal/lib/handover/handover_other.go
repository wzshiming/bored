//go:build !darwin

package handover

import "net"

func share(listener net.Listener) net.Listener { return listener }
