// Command plant-bypass reaches the network through a standard library package that no import rule
// names. TestNetworkStaysBehindOneDoor uses it to prove that the check follows the whole graph. It
// sits under testdata, so ./... never builds it.
package main

import _ "net/textproto"

func main() {}
