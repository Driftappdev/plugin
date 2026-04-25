module github.com/driftappdev/plugin/servicemesh

go 1.23.0

require github.com/driftappdev/plugin/common v0.0.0

require (
	go.uber.org/multierr v1.10.0 // indirect
	go.uber.org/zap v1.27.0 // indirect
)

replace github.com/driftappdev/plugin/common => ../common
