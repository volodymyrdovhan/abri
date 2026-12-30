//go:build !race

package report

// raceSlowdown is 1 without the race detector: the cost checks use the requirement limits as
// they stand.
const raceSlowdown = 1
