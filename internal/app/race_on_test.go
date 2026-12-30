//go:build race

package app_test

// raceSlowdown widens the time limits of the cost checks when the race detector is on. A race
// build runs several times slower than the release build, and on a shared CI runner every package
// runs at once; the requirement limits hold for the release build.
const raceSlowdown = 3
