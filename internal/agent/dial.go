package agent

import (
	"errors"
	"net"
	"syscall"
	"time"
)

// Dialer returns a dialer that refuses private addresses unless they are allowed. The address is checked after the
// name was looked up, so a name that points to an inner address does not help.
func Dialer(allowPrivate bool, timeout time.Duration) *net.Dialer {
	d := &net.Dialer{Timeout: timeout}
	if !allowPrivate {
		d.Control = func(_, addr string, _ syscall.RawConn) error {
			host, _, err := net.SplitHostPort(addr)
			if err != nil {
				return err
			}
			if !publicIP(net.ParseIP(host)) {
				return errPrivate
			}
			return nil
		}
	}
	return d
}

// IsPrivate tells whether a connection failed because the address is not public.
func IsPrivate(err error) bool { return errors.Is(err, errPrivate) }
