//go:build linux

package intel

import "golang.org/x/sys/unix"

// ClockStatus reports whether the kernel considers the system clock
// synchronized: adjtimex(2) in read-only mode returns TIME_ERROR while it
// is not (STA_UNSYNC). NTP clients such as systemd-timesyncd clear that
// once they have set the clock, which matters on the RTC-less Pi (SPEC
// section 15).
func ClockStatus() (bool, error) {
	var t unix.Timex // Modes 0: read only, no privilege needed
	state, err := unix.Adjtimex(&t)
	if err != nil {
		return false, err
	}
	return state != unix.TIME_ERROR, nil
}
