// Command plant-net links a network package. TestBinaryDependencies uses it to prove that the
// dependency check fails when it should. It sits under testdata, so ./... never builds it.
package main

import _ "net/http"

func main() {}
