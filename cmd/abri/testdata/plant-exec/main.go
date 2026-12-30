// Command plant-exec links a process-start package. TestBinaryDependencies uses it to prove that
// the dependency check fails when it should. It sits under testdata, so ./... never builds it.
package main

import _ "os/exec"

func main() {}
