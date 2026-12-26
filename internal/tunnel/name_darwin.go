//go:build darwin

package tunnel

// NetworkName is empty on macOS: the kernel names utun devices.
func NetworkName(string) string { return "" }
