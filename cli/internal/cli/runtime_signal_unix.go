//go:build !windows

package cli

import (
	"os"

	"golang.org/x/sys/unix"
)

// inTerminalForeground reports whether a Ctrl-C in the controlling terminal
// reaches this process group, which the child shares.
func inTerminalForeground() bool {
	tty, err := os.Open("/dev/tty")
	if err != nil {
		return false
	}
	defer tty.Close()
	group, err := unix.IoctlGetInt(int(tty.Fd()), unix.TIOCGPGRP)
	return err == nil && group == unix.Getpgrp()
}
