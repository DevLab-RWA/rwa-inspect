# Saved reports

`golden/*.rpc.json` holds the answers a node gave at one block. `golden/*.report.json` is the report built from
them. The tests build each report again and compare the bytes.

The tokens were chosen for their different access schemes. A report shows what the tool read at that block and is not an
opinion about the token or its issuer. Where the node did not give the full
event history, some rights are `undetermined`.

To compare with an archive node:

```
LIVE=1 RPC_URL_1=<url> RPC_URL_8453=<url> go test ./pkg/engine -run TestGoldenLive
```
