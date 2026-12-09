# RISE Trade — fork tests (worker E, pass-1 TERBATAS)

White-hat only. All tests run against a **local mainnet fork** of RISE Chain
(`https://rpc.risechain.com`, pinned to latest-minus-32). No live funds, no
mainnet transactions, no accounts, no contact with the team, no submit.

Scope (worker C hypotheses, `worker-c-docs.md`):
- H-C-01 revoke signer vs OperatorHub allowance (on-chain, Authorization)
- H-C-03 nonce bitmap 208–255 on the register path (D1)
- H-C-04 `expiration = 0` on registerSenderSigner
- Reads: H-C-09 Max OI vs live OI, H-C-11 builder-fee cap, H-C-13 stale feed,
  H-C-15 funding sampling prereqs
- H-C-20 crossZeroPrice: algebra only in this round (mark is Stork-anchored;
  see worker report for the fork-construction recipe)

Run: Actions → `RISE Trade fork tests (worker E)` → Run workflow.
The run log (`forge.log` artifact) is the evidence; the verdicts live in
`worker-e-fork.md` in the pass-1 scratch notes.
