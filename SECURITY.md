# Security policy

## Reporting a vulnerability

Report vulnerabilities privately through GitHub: open the repository's **Security** tab and choose
**Report a vulnerability**. Do not open a public issue, pull request or discussion for a security
problem.

Include the version, the chain, the token address, the block, the result you got and the result you expected.
You should get a first response within a week. Fixes go into the next release; older releases do not get
backported fixes.

## What counts as a vulnerability

- The report says `confirmed` for an address that cannot perform the action, or `not_found` for an action that a
  function known to the tool performs.
- Text from a contract reaches the terminal without cleaning.
- A contract makes the tool crash or use unbounded time or memory.
- The RPC address, which may contain an access key, appears in the output.
- The saved key or address can be read by other users of the computer.
- The tool contacts any address other than the RPC endpoint.

The cases listed under Limitations in the README are known.
A problem in an inspected token belongs to the token's issuer, not here.
