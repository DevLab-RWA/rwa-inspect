# rwa-inspect

A command-line tool that shows who can mint, burn, freeze, seize, pause and upgrade a token on an EVM chain.
It works with any ERC-20 token and needs only the address and access to a node.

The tool reads the chain and nothing else: it holds no keys, sends no transactions and contacts no address
except the node you choose. It gives facts with evidence, not a score.

## Quick start

You need no programming experience, only a terminal: Terminal on macOS and Linux, PowerShell on Windows.

**1. Download the program** for your system and the file `SHA256SUMS` from the
[releases](https://github.com/DevLab-RWA/rwa-inspect/releases). Most Macs since 2020 need `macos_arm64`, older ones
`macos_amd64`. To make sure that the file is genuine, [check it](#checking-a-release) before you rename it.

**2. Prepare the file.** On macOS, run these lines in the terminal, with the name of the file you downloaded:

```
cd ~/Downloads
mv rwa-inspect_v1.1.0_macos_arm64 rwa-inspect
chmod +x rwa-inspect
xattr -c rwa-inspect
```

The last line is needed because the program is not notarized by Apple, and macOS blocks such files from a browser. On
Linux, do the same without the last line.

On Windows, run in PowerShell:

```
cd ~\Downloads
ren rwa-inspect_v1.1.0_windows_amd64.exe rwa-inspect.exe
```

Windows can warn about an unknown publisher, because the program is not signed with a Windows certificate.

**3. Get a free key.** The program reads the blockchain through a node, and services such as
[Infura](https://www.infura.io) give access to one. Create an account, open the list of API keys and copy the API key. If the
service also shows an API key secret, the program does not need it. The key does not control any money. Do not publish it,
because others could use up your limit.

**4. Give the key to the program.** Start the setup, paste the key and press Enter. You do this once. On macOS and Linux:

```
./rwa-inspect setup
```

On Windows:

```
.\rwa-inspect.exe setup
```

The program tries the key and saves it on your computer. It prints where; delete that file to remove the key.

**5. Inspect a token.** Copy its address from a block explorer or the issuer's site. This example inspects USDC. On macOS and
Linux:

```
./rwa-inspect token 0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48 --network ethereum
```

On Windows:

```
.\rwa-inspect.exe token 0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48 --network ethereum
```

With a free key this takes from a few seconds to a few minutes. [Output](#output) explains the result.

An Infura key works for `ethereum`, `base`, `arbitrum`, `optimism`, `polygon`, `avalanche`, `bsc`, `linea` and
`sepolia`, if these networks are turned on for the key in your Infura account.

### Another service instead of Infura

Any service that gives an address of a node works, and so does your own node. In your account, choose the network and copy the
address that starts with `https://`. It is often called "HTTP endpoint" or "RPC URL" and usually already contains the key.
Run `setup` and paste the whole address. The program finds out which network it is and prints the command to use next. One
address serves one network, so run `setup` again for each network you need.

For a single run without saving anything, use `--rpc <url>`, or put an Infura key into the `INFURA_API_KEY` variable.

The service you choose sees which token you inspect. None of them is connected with this project.

### If some holders are missing

Some tokens keep the list of holders only in old events. USDC does this for its minters. Services give events in small
pieces, and free plans give them slowly, so the program does not read a long history by default. It then says so and
leaves these rights `undetermined`. Everything else in the report still holds.

`--full-history` reads all the pieces. For an old token that is thousands of requests, which takes hours on a free Infura key
and can fail. Use it with your own archive node or a paid plan.

### Installing with Go

With Go 1.26.12 or later you can install the program this way:

```
go install github.com/devlab-rwa/rwa-inspect/cmd/rwa-inspect@latest
```

## Output

Part of the output for a token of [rwa-platform-evm](https://github.com/DevLab-RWA/rwa-platform-evm) on a
local chain:

```
Gold Bar Token (GBT)
token     0x440C0fCDC317D69606eabc35C0F676D1a8251Ee1, chain 31337
block     6, 2026-12-24T17:41:27Z
supply    0 (smallest units, 18 decimals)
paused    false
patterns  erc-20, erc-7943, ownable, access-control, access-control-enumerable, access-control-default-admin-rules, pausable, devlab-rwa-platform

ACTION           STATUS     DELAY  WHO
mint             confirmed  -      auditor signature checked by SupplyController
                                     0x70997970C51812dc3A010C7d01b50e0d17dc79C8 eoa
pause            confirmed  -      PAUSER_ROLE
                                     0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266 eoa
allowlist        confirmed  -      COMPLIANCE_ROLE
                                     0x3C44CdDdB6a900fa2b585dd299e03d12FA4293BC eoa
blocklist        not_found  -      -
upgrade          not_found  -      -
auditor_change   confirmed  7d     DEFAULT_ADMIN_ROLE
                                     0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266 eoa
```

For the full report with evidence, use JSON:

```
./rwa-inspect token <address> --network ethereum --format json --out report.json
```

The report is read at one block, the last finalized one unless you pass `--block`. The same tool version, block and node
answers give the same bytes. The format is in [REPORT.md](REPORT.md) and
[schema/report.v0.schema.json](schema/report.v0.schema.json).

| Exit status | Meaning |
| --- | --- |
| 0 | report built |
| 1 | failed, for example the node did not answer |
| 2 | wrong arguments, including an endpoint of another chain |

## How it decides

Every answer has one of three states:

| State | Meaning |
| --- | --- |
| `confirmed` | the chain shows it, and the evidence is in the report |
| `not_found` | the check ran and found no sign of it |
| `undetermined` | the check could not tell |

A role name proves nothing, so the tool simulates the call with `eth_call`. If a known address passes the check
that stops a stranger, the right is `confirmed`. If the function exists but nobody known can call it, the answer is
`undetermined`, not "nobody can".

Holders are followed further: a Safe with its threshold and modules, an older multisig, a timelock with its delay and
proposers, or a contract with its owner.

## What it recognizes

- ERC-7943, ERC-3643, ERC-1400, `Ownable`, `AccessControl` with and without enumeration, OpenZeppelin default admin
  rules, the `masterMinter` scheme of stablecoins and DevLab platform tokens;
- ERC-1967 transparent, UUPS and beacon proxies, ERC-2535 diamonds, ERC-3643, ERC-1822 and ZeppelinOS proxies, ERC-1167 clones;
- a token that can be upgraded in two ways: by the admin of its proxy and by a function of its own;
- EIP-7702: when the token runs the code of an account with a key, the key can replace the code;
- price feeds linked from the token or its price strategy, and the disclosure link of the ERC-8104 draft.

## Checking a release

Each release has a `SHA256SUMS` file with the checksum of every program. On macOS, run
these lines and check that the line of your file ends with `OK`:

```
cd ~/Downloads
shasum -a 256 -c SHA256SUMS --ignore-missing
```

On Linux:

```
cd ~/Downloads
sha256sum -c SHA256SUMS --ignore-missing
```

On Windows, run these lines and compare the hash with the one in the list; capital letters do not matter:

```
cd ~\Downloads
Get-Content SHA256SUMS
Get-FileHash rwa-inspect_v1.1.0_windows_amd64.exe
```

The release workflow also signs the files with a GitHub build attestation. With the [GitHub CLI](https://cli.github.com):

```
gh attestation verify SHA256SUMS --repo DevLab-RWA/rwa-inspect
```

## Go package

```go
backend, err := collect.NewHTTPBackend(url)
if err != nil {
	return err
}
rep, err := engine.Inspect(ctx, backend, engine.Options{Token: token})
if err != nil {
	return err
}
fmt.Println(rep.Upgradeability.Status)
```

## Limitations

- The tool sees only the chain. Agreements, custody and the law are outside it. The report is not a security review or
  legal advice.
- It knows a list of function names. A name is not proof of behaviour: a function called `transfer` can do anything.
  Selectors without a known name are listed in `unrecognizedFunctions`, and then missing actions are
  `undetermined`.
- Holders are the addresses the tool found. There can be others.
- If a known address passes the check that stops a stranger but the call fails later, the right still counts as
  `confirmed`. A contract that checks something else first can mislead this rule.
- A contract can detect a simulated call and answer it differently from a real one.
- Members of some roles are only in the event history. If the node does not give all of it, they are
  `undetermined`. Free
  plans usually do not.
- Rights kept in a separate contract, such as OpenZeppelin AccessManager, are `undetermined`.
- Safes, timelocks and DevLab platform tokens are recognized by their functions, not by their code. A contract can imitate them.
- If an upgradeable token also passes calls to a further contract, functions of that contract can be missed.
- Not every dependency on oracles and bridges is found.
- A diamond lists its functions itself and can leave some out, so its missing actions are `undetermined`.
- If contracts answer with more than 8 MB in total, or 128 KB at once, the tool stops with an error.
- ERC-1400 and diamonds are covered by unit tests only, not by a deployed sample.
- The answers are as good as the RPC endpoint.
- The code has not had an external security review.

## License

Apache-2.0. See [LICENSE](LICENSE).
