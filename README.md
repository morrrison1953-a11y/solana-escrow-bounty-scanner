# solana-escrow-bounty-scanner

Public read-only Solana SPL escrow balance verifier (`getTokenAccountBalance`) and anti-trap bounty board scanner (`make.fun`, `Gibwork`, `Superteam Earn`) built on Python 3.11+ standard library.

## Problem

Open bounty boards and task aggregators frequently mix real funded on-chain pools with unfunded repository promises, paid-entry contests, passport KYC traps, CAPTCHA walls, and expired listings. Manually checking each SPL token vault and filtering disqualifying terms wastes engineering time before a single line of code is written.

## Architecture

1. **Strict HTTPS & Public Read-Only RPC (`verify_solana_spl_vault_balance`):** Queries public Solana mainnet RPC endpoints (`api.mainnet-beta.solana.com`, `solana-rpc.publicnode.com`) with `http.client.HTTPSConnection` and automatic failover, parsing raw SPL amounts using exact `decimal.Decimal` scaling. Zero private keys, seed phrases, wallet addresses, or auth tokens are used or stored.
2. **Anti-Trap Candidate Filter (`evaluate_bounty_candidate`):** Rejects paid entries (`entry_fee_usd > 0`), unfunded raw GitHub/Opire repos (`EMPTY_REPO_NO_ESCROW`), KYC/verification restrictions, CAPTCHA challenges, commission-only bait, expired deadlines, unsupported tokens, and SPL vaults covering less than `95%` of the advertised pool.
3. **Public Feed Scanners (`scan_makefun_bounties`, `scan_gibwork_tasks`, `scan_superteam_listings`):** Inspect public read-only JSON endpoints and rank accepted tasks by verified escrow coverage and competition count.

## Verification

Compile and run the completely offline `unittest` suite (uses deterministic mocked RPC and board feeds):

```bash
python -B -X utf8 -W error -m py_compile scanner.py tests/testscanner.py
python -B -X utf8 -W error tests/testscanner.py
```

Or with `pytest`:

```bash
pytest
```

Verified checks cover:
- Solana SPL `getTokenAccountBalance` decimal parsing and secondary RPC failover
- Strict rejection of invalid Base58 addresses and non-HTTPS RPC URLs
- Anti-trap rejection of unfunded GitHub issues, paid entry pools, KYC gates, and social paywalls
- Offline `--sample` CLI execution producing structured JSON output

## Quickstart

Run the offline anti-trap evaluation over the bundled sample candidates:

```bash
python -B -X utf8 -W error scanner.py --sample
```

Verify a live public Solana SPL escrow token account (read-only):

```bash
python -B -X utf8 -W error scanner.py --verify-vault <SPL_TOKEN_ACCOUNT_ADDRESS>
```

Run a live read-only scan across public bounty endpoints:

```bash
python -B -X utf8 -W error scanner.py --scan --min-usd 25.00
```

## License

MIT License - see [LICENSE](LICENSE).
