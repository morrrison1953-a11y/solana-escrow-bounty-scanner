# -*- coding: utf-8 -*-
"""Offline unit test suite for the Solana escrow bounty scanner (mocked RPC and public feeds)."""

from __future__ import annotations

import json
import sys
import tempfile
import unittest
from datetime import datetime, timezone
from decimal import Decimal
from pathlib import Path

ROOT_DIR = Path(__file__).resolve().parent.parent
if str(ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(ROOT_DIR))

import scanner  # noqa: E402


class TestSolanaEscrowScanner(unittest.TestCase):
    def setUp(self) -> None:
        self.fixed_now = datetime(2026, 12, 29, 12, 0, tzinfo=timezone.utc)

    def test_solana_spl_balance_failover_and_decimal_precision(self) -> None:
        calls: list[str] = []

        def mock_req(url: str, method: str = "GET", payload=None, headers=None, timeout: int = 15):
            calls.append(url)
            if "mainnet-beta" in url:
                raise RuntimeError("429 Too Many Requests")
            return {"jsonrpc": "2.0", "id": 1, "result": {"value": {"amount": "250500000", "decimals": 6}}}

        ok, bal, src = scanner.verify_solana_spl_vault_balance(
            "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v",
            requester=mock_req,
        )
        self.assertTrue(ok)
        self.assertEqual(bal, Decimal("250.5"))
        self.assertEqual(len(calls), 2)
        self.assertIn("publicnode", src)

    def test_invalid_vault_and_non_https_rejected(self) -> None:
        ok, bal, err = scanner.verify_solana_spl_vault_balance("bad-addr")
        self.assertFalse(ok)
        self.assertEqual(bal, Decimal("0"))
        self.assertEqual(err, "INVALID_VAULT_ADDRESS")

        with self.assertRaises(ValueError):
            scanner.validate_https_url("http://api.mainnet-beta.solana.com")

    def test_public_scan_filters_traps_and_verifies_escrow(self) -> None:
        def mock_feed(url: str, method: str = "GET", payload=None, headers=None, timeout: int = 15):
            if "make.fun/api/competitions?status=open" in url:
                return {
                    "items": [
                        {
                            "slug": "funded-round",
                            "title": "Funded Coding Pool",
                            "deadline": "2027-01-10T00:00:00Z",
                            "entryFeeUsd": 0,
                            "potUsd": 100,
                            "submissionCount": 3,
                        },
                        {
                            "slug": "paid-round",
                            "title": "Paid Entry Round",
                            "deadline": "2027-01-10T00:00:00Z",
                            "entryFeeUsd": 5,
                            "potUsd": 200,
                        },
                    ]
                }
            if "make.fun/api/competitions/funded-round" in url:
                return {
                    "escrowLock": {
                        "vault": "7xKpSafe111111111111111111111111111111111111",
                        "mint": scanner.SOLANA_STABLE_MINTS["USDC"],
                        "status": "open",
                        "held_base_units": 100000000,
                    }
                }
            if "solana" in url and method == "POST":
                return {"result": {"value": {"amount": "100000000", "decimals": 6}}}
            if "api.gib.work/explore" in url:
                return [
                    {
                        "id": "gib-ok",
                        "title": "Open Solana SPL Task",
                        "content": "Build CLI parser",
                        "isOpen": True,
                        "isHidden": False,
                        "allowOnlyVerifiedSubmissions": False,
                        "deadline": "2027-01-15T00:00:00Z",
                        "remainingAmount": 50,
                        "asset": {"mintAddress": scanner.SOLANA_STABLE_MINTS["USDC"], "amount": 50000000},
                    },
                    {
                        "id": "gib-kyc",
                        "title": "Verified Only Task",
                        "isOpen": True,
                        "allowOnlyVerifiedSubmissions": True,
                        "remainingAmount": 100,
                        "asset": {"mintAddress": scanner.SOLANA_STABLE_MINTS["USDC"], "amount": 100000000},
                    },
                ]
            if "earn.superteam.fun/api/listings" in url:
                return [
                    {
                        "slug": "st-ok",
                        "title": "Open Global Bounty",
                        "status": "OPEN",
                        "region": "Global",
                        "rewardAmount": 500,
                        "token": "USDC",  # nosec B105
                        "deadline": "2027-01-20T00:00:00Z",
                        "_count": {"Submission": 12},
                        "sponsor": {"slug": "solana-dev"},
                    },
                    {
                        "slug": "st-paywall",
                        "title": "X Article Giveaway",
                        "status": "OPEN",
                        "region": "Global",
                        "rewardAmount": 100,
                        "token": "USDC",  # nosec B105
                        "deadline": "2027-01-20T00:00:00Z",
                    },
                ]
            raise AssertionError(f"Unexpected URL in mock test: {url}")

        report = scanner.run_public_scan(requester=mock_feed, now_utc=self.fixed_now)
        self.assertEqual(report["summary"]["accepted_count"], 3)
        self.assertEqual(report["summary"]["rejected_count"], 3)
        self.assertEqual(report["summary"]["accepted_pool_total_usd"], 650.0)

    def test_sample_cli_and_raw_repo_rejection(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            out_json = Path(tmp) / "scan-sample.json"
            rc = scanner.main(["--sample", "--json-out", str(out_json)])
            self.assertEqual(rc, 0)
            data = json.loads(out_json.read_text(encoding="utf-8"))
            self.assertEqual(len(data["accepted"]), 1)
            self.assertEqual(data["accepted"][0]["task_id"], "SAMPLE-FUNDED-01")
            rej_codes = {r["task_id"]: r["reason_code"] for r in data["rejected"]}
            self.assertEqual(rej_codes["SAMPLE-EMPTY-REPO-02"], "EMPTY_REPO_NO_ESCROW")
            self.assertEqual(rej_codes["SAMPLE-PAID-ENTRY-03"], "PAID_ENTRY_REJECTED")
            self.assertEqual(rej_codes["SAMPLE-KYC-TRAP-04"], "KYC_OR_ANTIFRAUD")


if __name__ == "__main__":
    unittest.main(verbosity=2)
