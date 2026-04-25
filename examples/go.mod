module github.com/driftappdev/plugin/examples

go 1.23.0

require (
	github.com/driftappdev/plugin/common v0.0.0
	github.com/driftappdev/plugin/distlock v0.0.0
	github.com/driftappdev/plugin/featureflag v0.0.0
	github.com/driftappdev/plugin/plugin v0.0.0
	github.com/driftappdev/plugin/policy v0.0.0
	github.com/driftappdev/plugin/ratelimit v0.0.0
	github.com/driftappdev/plugin/servicemesh v0.0.0
	github.com/driftappdev/plugin/workflow v0.0.0
	github.com/go-redis/redis/v8 v8.11.5
)

require (
	github.com/cespare/xxhash/v2 v2.1.2 // indirect
	github.com/dgryski/go-rendezvous v0.0.0-20200823014737-9f7001d12a5f // indirect
	github.com/google/uuid v1.6.0 // indirect
	go.uber.org/multierr v1.10.0 // indirect
	go.uber.org/zap v1.27.0 // indirect
)

replace github.com/driftappdev/plugin/common => ../common

replace github.com/driftappdev/plugin/distlock => ../distlock

replace github.com/driftappdev/plugin/featureflag => ../featureflag

replace github.com/driftappdev/plugin/plugin => ../plugin

replace github.com/driftappdev/plugin/policy => ../policy

replace github.com/driftappdev/plugin/ratelimit => ../ratelimit

replace github.com/driftappdev/plugin/servicemesh => ../servicemesh

replace github.com/driftappdev/plugin/workflow => ../workflow
