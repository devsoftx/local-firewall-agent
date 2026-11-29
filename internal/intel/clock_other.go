//go:build !linux

package intel

import "errors"

// ClockStatus cannot ask the kernel outside Linux; the dialer then
// connects without waiting and logs that once.
func ClockStatus() (bool, error) {
	return false, errors.New("clock status is only known on Linux")
}
