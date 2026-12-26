//go:build windows

package cli

// Windows delivers Ctrl-C to every process attached to the console.
func inTerminalForeground() bool {
	return true
}
