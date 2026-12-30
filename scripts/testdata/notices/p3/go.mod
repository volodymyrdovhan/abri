module example.test/p3

go 1.27

require (
	example.test/a v0.0.0
	example.test/d v0.0.0
)

replace (
	example.test/a => ../a
	example.test/d => ../d
)
