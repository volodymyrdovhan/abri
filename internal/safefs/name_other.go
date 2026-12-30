//go:build !darwin

package safefs

// nameOnDisk is "" where names are compared byte by byte, so an entry has only the name it is
// found by.
func nameOnDisk(string) string { return "" }
