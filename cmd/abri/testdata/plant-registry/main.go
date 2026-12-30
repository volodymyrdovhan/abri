// Command plant-registry imports the networking package from somewhere other than cmd/abri.
// TestNetworkStaysBehindOneDoor uses it to prove that the check fails when it should. It sits under
// testdata, so ./... never builds it.
package main

import _ "github.com/volodymyrdovhan/abri/internal/registry"

func main() {}
