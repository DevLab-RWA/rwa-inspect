# Contributing

Before opening a pull request, run:

```
gofmt -l .
go mod tidy -diff
go vet ./...
go test -race ./...
make e2e
```

`gofmt` must print nothing. `make e2e` needs [Foundry](https://getfoundry.sh); it downloads rwa-platform-evm and the
contract libraries into `.deps`.

A new detector needs a test on a sample contract. If the output for a saved token changes, record it again and explain
the difference in the pull request:

```
RECORD=1 RPC_URL_1=<url> RPC_URL_8453=<url> go test ./pkg/engine -run 'TestGolden$'
```
