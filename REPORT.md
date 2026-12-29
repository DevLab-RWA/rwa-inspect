# Report format v0

[schema/report.v0.schema.json](schema/report.v0.schema.json) defines the structure. This page explains the meaning. The
`schema` field is `rwa-inspect/report/v0`; v0 can still change between versions of the tool.

Strings from the chain (`name`, `symbol`, `uri`) are untrusted. JSON keeps them as they are, up to 2048 characters; escape
them before you show them. The text output replaces non-printable characters with `?`.

## controls

Every action appears at least once. An action has several entries when different functions have different holders.

| `action` | Power |
| --- | --- |
| `mint` | create tokens |
| `burn` | destroy tokens |
| `pause` | stop transfers |
| `freeze` | block tokens of one account |
| `forced_transfer` | move tokens without the holder |
| `allowlist` | decide who may hold the token |
| `blocklist` | decide who may not |
| `upgrade` | replace the code |
| `role_admin` | give rights to others |
| `auditor_change` | replace the auditor of a DevLab platform token |

The names describe the function, not its legal effect. ERC-8319 (draft) separates seizure, confiscation and recovery;
on the chain all three can be the same forced transfer, so the report does not use those terms.

| `mechanism` | Who has the right |
| --- | --- |
| `owner` | the owner of the contract |
| `role` | members of an AccessControl role |
| `agent` | agents of an ERC-3643 token or controllers of an ERC-1400 token |
| `address` | an address the contract names, such as `pauser()` |
| `auditor_signature` | the auditor whose signature the DevLab SupplyController checks |
| `proxy_admin` | the admin of the proxy, or the key of an account whose code the token runs (EIP-7702) |
| `token_holder` | each holder, for their own balance |
| `anyone` | any address |

`via` is the role or the getter. When the contract does not name the role it requires, `via` is how the tool found the
address.

`holders` is empty when the role has no members. In an `undetermined` entry the listed holders have the right, but the list can
be incomplete. `delaySeconds` is the wait built into the function itself; it is set only for
`auditor_change`. The delay of a timelock is on the holder.

## holders

| `kind` | Meaning |
| --- | --- |
| `eoa` | an address without code, or a key that runs the code in `delegatedTo` (EIP-7702) |
| `safe` | a Safe: `threshold` of `owners`; `modules` can act without the threshold |
| `multisig` | an older multisig wallet |
| `timelock` | `delaySeconds` before an action |
| `contract` | another contract |
| `renounced` | the zero address or `0x...dEaD` |

`controllers` are the proposers or admin of a timelock, or the owner of a contract.

## evidence

| `kind` | `input` | `output` |
| --- | --- | --- |
| `call` | call data | returned data, or the revert data when `reverted` is true |
| `storage` | slot | value |
| `code` | empty | Keccak-256 of the code |
| `log` | topics | data |

`from` is the simulated sender; without it the sender is the zero address. A right is usually shown by two calls with
the same `input`: one from a made-up address, which is refused, and one from the holder.
