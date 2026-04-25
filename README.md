# Drift Plugin Packages

This repository is a multi-module Go workspace. Each package can be installed separately with its own module path under `github.com/driftappdev/plugin/...`.

## Install Separately

- `common`: `go get github.com/driftappdev/plugin/common@latest`
- `distlock`: `go get github.com/driftappdev/plugin/distlock@latest`
- `featureflag`: `go get github.com/driftappdev/plugin/featureflag@latest`
- `plugin`: `go get github.com/driftappdev/plugin/plugin@latest`
- `policy`: `go get github.com/driftappdev/plugin/policy@latest`
- `ratelimit`: `go get github.com/driftappdev/plugin/ratelimit@latest`
- `servicemesh`: `go get github.com/driftappdev/plugin/servicemesh@latest`
- `workflow`: `go get github.com/driftappdev/plugin/workflow@latest`

## Module Paths

- `common/go.mod`: `github.com/driftappdev/plugin/common`
- `distlock/go.mod`: `github.com/driftappdev/plugin/distlock`
- `featureflag/go.mod`: `github.com/driftappdev/plugin/featureflag`
- `plugin/go.mod`: `github.com/driftappdev/plugin/plugin`
- `policy/go.mod`: `github.com/driftappdev/plugin/policy`
- `ratelimit/go.mod`: `github.com/driftappdev/plugin/ratelimit`
- `servicemesh/go.mod`: `github.com/driftappdev/plugin/servicemesh`
- `workflow/go.mod`: `github.com/driftappdev/plugin/workflow`
- `examples/go.mod`: `github.com/driftappdev/plugin/examples`

## Workspace Layout

```text
plugin/
|-- go.work
|-- common/
|-- distlock/
|-- examples/
|-- featureflag/
|-- plugin/
|-- policy/
|-- ratelimit/
|-- servicemesh/
`-- workflow/
```

`go.work` exists only to make local development easier inside this repository. Downstream users can install any module directly from GitHub without using the workspace file.

## Import Example

```go
import (
	"github.com/driftappdev/plugin/common"
	"github.com/driftappdev/plugin/featureflag"
)
```

## Local Development

Run the example application:

```bash
make run
```

Run validation across all modules:

```bash
make test
```

If you want to work on one package only, run commands inside that package folder, for example:

```bash
cd featureflag
go test ./...
```
