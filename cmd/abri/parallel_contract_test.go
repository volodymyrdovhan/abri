package main

import (
	"runtime"
	"sync"
	"testing"
)

// forEachParallel calls fn(t, i) for every i below n on at most GOMAXPROCS goroutines and returns
// when all are done. Each call writes only its own result slot, so the results keep the order of
// the inputs whatever the completion order. A t.Fatal inside fn ends that call's goroutine only;
// the test is already failed, and the slot stays empty. The producers use it for runs that share
// nothing: each lays its own folders under t.TempDir.
func forEachParallel(t *testing.T, n int, fn func(t *testing.T, i int)) {
	t.Helper()
	var wg sync.WaitGroup
	slots := make(chan struct{}, runtime.GOMAXPROCS(0))
	for i := range n {
		slots <- struct{}{}
		wg.Add(1)
		go func() {
			defer func() {
				<-slots
				wg.Done()
			}()
			fn(t, i)
		}()
	}
	wg.Wait()
}
