module tabbymobile/devbridge

go 1.26.4

replace tabbymobile/sshcore => ../sshcore

require (
	golang.org/x/net v0.63.0
	tabbymobile/sshcore v0.0.0-00010101000000-000000000000
)

require (
	github.com/kayrus/putty v1.0.5 // indirect
	golang.org/x/crypto v0.59.0 // indirect
	golang.org/x/sys v0.50.0 // indirect
)
