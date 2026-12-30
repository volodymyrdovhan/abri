module example.test/p2

go 1.27

require (
	example.test/a v0.0.0
	example.test/c v0.0.0
)

replace (
	example.test/a => ../a
	example.test/c => ../c
)
