module example.test/p1

go 1.27

require (
	example.test/a v0.0.0
	example.test/b v0.0.0
)

replace (
	example.test/a => ../a
	example.test/b => ../b
)
