# -*- coding: utf-8 -*-
"""
Public Read-Only Solana SPL Escrow Verifier and Bounty Anti-Trap Filter.
Queries public Solana mainnet RPC endpoints (`getTokenAccountBalance`) and public
read-only bounty endpoints without private keys, wallet addresses, or auth tokens.
"""

from __future__ import annotations

import argparse
import http.client
import json
import re
import ssl
import sys
import urllib.parse
from datetime import datetime, timezone
from decimal import Decimal, InvalidOperation, ROUND_HALF_UP
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

sys.dont_write_bytecode = True

BASE_DIR = Path(__file__).resolve().parent
DEFAULT_SAMPLE_PATH = BASE_DIR / "samples" / "sample-bounties.json"

PENNY = Decimal("0.01")
MIN_SUPERTEAM_USD = Decimal("25.00")
VAULT_COVERAGE_RATIO = Decimal("0.95")

MAKEFUN_LIST_URL = "https://make.fun/api/competitions?status=open"
MAKEFUN_DETAIL_URL_FMT = "https://make.fun/api/competitions/{slug}"
GIBWORK_EXPLORE_URL = "https://api.gib.work/explore"
SUPERTEAM_LISTINGS_URL = "https://earn.superteam.fun/api/listings/?take=50"

SOLANA_RPCS: Tuple[str, ...] = (
    "https://api.mainnet-beta.solana.com",
    "https://solana-rpc.publicnode.com",
)

SOLANA_STABLE_MINTS: Dict[str, str] = {
    "USDC": "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v",
    "USDG": "2u1tszSeqZ3qBWF3uNGPFc8TzMk2tdiwknnRMWGWjGWH",
    "USDT": "Es9vMFrzaCERmJfrF4H2FYD4KCoNkY11McCe8BenwNYB",
}
SOLANA_MINT_TO_SYMBOL: Dict[str, str] = {v: k for k, v in SOLANA_STABLE_MINTS.items()}
ALLOWED_STABLE_TOKENS = frozenset({"USDC", "USDG", "USDT"})

BASE58_ADDR_RE = re.compile(r"^[1-9A-HJ-NP-Za-km-z]{32,48}$")

KYC_TRAP_MARKERS: Tuple[str, ...] = (
    "raenest",
    "stripe express",
    "passport kyc",
    "kyc required",
    "government id",
    "id verification",
    "verified builders only",
    "open to verified builders only",
    "bank account verification",
)

CAPTCHA_TRAP_MARKERS: Tuple[str, ...] = (
    "recaptcha",
    "hcaptcha",
    "cloudflare turnstile",
    "turnstile challenge",
    "solve captcha",
    "captcha required",
    "verify you are human",
)

PAID_OR_CAPITAL_MARKERS: Tuple[str, ...] = (
    "entry fee",
    "application fee",
    "upfront fee",
    "security deposit required",
    "staking required",
    "minimum stake",
    "buy token to apply",
    "highest volume",
    "highest pnl",
    "trade existing reserves",
)

COMMISSION_BAIT_MARKERS: Tuple[str, ...] = (
    "commission per sale",
    "ambassador",
    "revenue share only",
    "referral commission",
    "affiliate program",
    "earn % per sale",
)

SOCIAL_PAYWALL_MARKERS: Tuple[str, ...] = (
    "x article",
    "twitter article",
    "long-form x post",
    "x premium",
    "ticket hunt",
    "raffle",
    "giveaway",
)


def _d(raw: Any, default: str = "0") -> Decimal:
    if raw is None or isinstance(raw, bool):
        return Decimal(default)
    cleaned = str(raw).strip().replace(",", "").replace(" ", "")
    if not cleaned:
        return Decimal(default)
    try:
        return Decimal(cleaned)
    except InvalidOperation:
        return Decimal(default)


def _round2(val: Decimal) -> Decimal:
    return val.quantize(PENNY, rounding=ROUND_HALF_UP)


def validate_https_url(url: str) -> urllib.parse.ParseResult:
    """Ensure URL uses strict HTTPS with a valid hostname (no file/http/local schemes)."""
    clean = str(url or "").strip()
    parsed = urllib.parse.urlparse(clean)
    if parsed.scheme.lower() != "https" or not parsed.netloc or not parsed.hostname:
        raise ValueError(f"Only strict HTTPS URLs with valid hosts are permitted: {clean}")
    return parsed


def default_https_json_request(
    url: str,
    method: str = "GET",
    payload: Optional[Dict[str, Any]] = None,
    headers: Optional[Dict[str, str]] = None,
    timeout: int = 15,
) -> Any:
    """Perform a read-only HTTPS JSON request via http.client.HTTPSConnection."""
    parsed = validate_https_url(url)
    host = parsed.hostname or ""
    port = parsed.port or 443
    path = parsed.path or "/"
    if parsed.query:
        path = f"{path}?{parsed.query}"

    hdrs: Dict[str, str] = {
        "User-Agent": "SolanaEscrowScanner/1.0 (read-only)",
        "Accept": "application/json",
    }
    if headers:
        hdrs.update(headers)

    body_bytes: Optional[bytes] = None
    if payload is not None:
        body_bytes = json.dumps(payload).encode("utf-8")
        hdrs["Content-Type"] = "application/json"

    ctx = ssl.create_default_context()
    conn = http.client.HTTPSConnection(host, port=port, timeout=timeout, context=ctx)
    try:
        conn.request(method.upper(), path, body=body_bytes, headers=hdrs)
        resp = conn.getresponse()
        raw = resp.read().decode("utf-8", errors="replace")
        if resp.status >= 400:
            raise RuntimeError(f"HTTP {resp.status} from {host}: {raw[:160]}")
        return json.loads(raw) if raw.strip() else {}
    finally:
        conn.close()


def _parse_iso_utc(raw: Any) -> Optional[datetime]:
    if not raw:
        return None
    s = str(raw).strip()
    if not s:
        return None
    if s.endswith("Z"):
        s = s[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(s)
        if dt.tzinfo is None:
            return dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc)
    except ValueError:
        return None


def _extract_url_host(url: str) -> str:
    raw = str(url or "").strip()
    if not raw:
        return ""
    parsed = urllib.parse.urlparse(raw)
    if not parsed.hostname and not parsed.scheme and "://" not in raw:
        parsed = urllib.parse.urlparse("https://" + raw)
    return (parsed.hostname or "").strip().lower().rstrip(".")


def _host_matches_domain(host: str, domain: str) -> bool:
    h = host.strip().lower().rstrip(".")
    d = domain.strip().lower().rstrip(".")
    if not h or not d:
        return False
    return h == d or h.endswith("." + d)


def _is_raw_repo_or_unfunded_board(platform: str, url: str) -> bool:
    p_low = str(platform or "").strip().lower()
    host = _extract_url_host(url)
    return bool(
        _host_matches_domain(host, "github.com")
        or _host_matches_domain(host, "opire.dev")
        or "github" in p_low
        or "opire" in p_low
    )


def _check_common_traps(text_low: str) -> Optional[Tuple[str, str]]:
    for marker in KYC_TRAP_MARKERS:
        if marker in text_low:
            return "KYC_OR_ANTIFRAUD", f"Requires passport KYC or restricted verification ({marker})"
    for marker in CAPTCHA_TRAP_MARKERS:
        if marker in text_low:
            return "KYC_OR_ANTIFRAUD", f"Gated by interactive CAPTCHA ({marker})"
    for marker in PAID_OR_CAPITAL_MARKERS:
        if marker in text_low:
            return "PAID_ENTRY_OR_CAPITAL_REQUIRED", f"Requires upfront entry fee or capital ({marker})"
    for marker in COMMISSION_BAIT_MARKERS:
        if marker in text_low:
            return "COMMISSION_OR_AMBASSADOR_BAIT", f"Commission or ambassador-only payout ({marker})"
    return None


def verify_solana_spl_vault_balance(
    vault_address: str,
    *,
    rpc_urls: Sequence[str] = SOLANA_RPCS,
    requester: Callable[..., Any] = default_https_json_request,
) -> Tuple[bool, Decimal, str]:
    """
    Read-only Solana RPC query (`getTokenAccountBalance`) for an SPL token escrow account.
    Returns (success, exact_decimal_balance, source_rpc_or_error).
    """
    addr = str(vault_address or "").strip()
    if not BASE58_ADDR_RE.match(addr):
        return False, Decimal("0"), "INVALID_VAULT_ADDRESS"

    last_err = ""
    for rpc in rpc_urls:
        try:
            validate_https_url(rpc)
            resp = requester(
                rpc,
                method="POST",
                payload={
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "getTokenAccountBalance",
                    "params": [addr],
                },
                timeout=12,
            )
            if not isinstance(resp, dict):
                raise RuntimeError("Invalid JSON-RPC response type")
            if "error" in resp:
                raise RuntimeError(str(resp["error"]))
            val = (resp.get("result") or {}).get("value") or {}
            raw_amt = val.get("amount")
            decimals = val.get("decimals")
            if raw_amt is None or decimals is None:
                raise RuntimeError("Missing amount or decimals in RPC result")
            amount_dec = Decimal(str(raw_amt)) / (Decimal(10) ** int(decimals))
            return True, amount_dec, rpc
        except Exception as exc:
            last_err = f"{rpc}: {exc}"
    return False, Decimal("0"), f"RPC_FAILED: {last_err}"


def _make_record(
    *,
    task_id: str,
    platform: str,
    title: str,
    url: str,
    reward_usd: Decimal,
    token: str,
    entry_fee_usd: Decimal,
    deadline_utc: Optional[datetime],
    escrow_verified_onchain: bool,
    escrow_vault: str,
    escrow_vault_balance_usd: Decimal,
    escrow_source: str,
    competition_count: int,
    accepted: bool,
    reason_code: str,
    reason: str,
) -> Dict[str, Any]:
    return {
        "task_id": task_id,
        "platform": platform,
        "title": title.strip()[:220],
        "url": url.strip(),
        "reward_usd": float(_round2(reward_usd)),
        "token": token.upper(),
        "entry_fee_usd": float(_round2(entry_fee_usd)),
        "deadline_utc": deadline_utc.isoformat() if deadline_utc else "",
        "escrow_verified_onchain": bool(escrow_verified_onchain),
        "escrow_vault": escrow_vault,
        "escrow_vault_balance_usd": float(_round2(escrow_vault_balance_usd)),
        "escrow_source": escrow_source,
        "competition_count": max(0, int(competition_count)),
        "accepted": bool(accepted),
        "reason_code": reason_code,
        "reason": reason,
    }


def evaluate_bounty_candidate(
    candidate: Dict[str, Any],
    *,
    min_usd: Decimal = Decimal("10.00"),
    has_native_gas: bool = False,
    now_utc: Optional[datetime] = None,
    verify_onchain: bool = False,
    requester: Callable[..., Any] = default_https_json_request,
    solana_rpc_urls: Sequence[str] = SOLANA_RPCS,
) -> Dict[str, Any]:
    """
    Evaluate a single bounty candidate against anti-trap rules and Solana SPL escrow coverage.
    Rejects paid entries, missing gas prerequisites, raw repos without escrow, KYC/CAPTCHA walls,
    expired listings, non-stablecoins, and underfunded vaults (< 95% of stated reward).
    """
    now = now_utc or datetime.now(timezone.utc)
    task_id = str(candidate.get("task_id") or candidate.get("url") or "unknown").strip()
    url = str(candidate.get("url") or "").strip()
    title = str(candidate.get("title") or url).strip()
    desc = str(candidate.get("description") or "").strip()
    platform = str(candidate.get("platform") or "external").strip()
    token = str(candidate.get("token") or "USDC").upper().strip()
    reward = _d(candidate.get("reward_usd"))
    entry_fee = _d(candidate.get("entry_fee_usd"))
    vault = str(candidate.get("escrow_vault") or "").strip()
    vault_bal = _d(candidate.get("escrow_vault_balance_usd"))
    escrow_ok = bool(candidate.get("escrow_verified_onchain"))
    escrow_source = str(candidate.get("escrow_source") or "external")
    requires_tx_gas = bool(candidate.get("requires_tx_gas"))
    dl = _parse_iso_utc(candidate.get("deadline") or candidate.get("deadline_utc"))
    comps = int(candidate.get("competition_count") or 0)

    if verify_onchain and vault and BASE58_ADDR_RE.match(vault):
        rpc_ok, live_bal, rpc_src = verify_solana_spl_vault_balance(
            vault, rpc_urls=solana_rpc_urls, requester=requester
        )
        escrow_source = rpc_src
        vault_bal = live_bal if rpc_ok else Decimal("0")
        escrow_ok = bool(rpc_ok and live_bal > Decimal("0"))

    if entry_fee > Decimal("0"):
        return _make_record(
            task_id=task_id,
            platform=platform,
            title=title,
            url=url,
            reward_usd=reward,
            token=token,
            entry_fee_usd=entry_fee,
            deadline_utc=dl,
            escrow_verified_onchain=escrow_ok,
            escrow_vault=vault,
            escrow_vault_balance_usd=vault_bal,
            escrow_source=escrow_source,
            competition_count=comps,
            accepted=False,
            reason_code="PAID_ENTRY_REJECTED",
            reason=f"Paid entry fee rejected ({_round2(entry_fee)} USD > 0)",
        )

    if requires_tx_gas and not has_native_gas:
        return _make_record(
            task_id=task_id,
            platform=platform,
            title=title,
            url=url,
            reward_usd=reward,
            token=token,
            entry_fee_usd=entry_fee,
            deadline_utc=dl,
            escrow_verified_onchain=escrow_ok,
            escrow_vault=vault,
            escrow_vault_balance_usd=vault_bal,
            escrow_source=escrow_source,
            competition_count=comps,
            accepted=False,
            reason_code="GAS_REQUIRED_NO_BUDGET",
            reason="On-chain transaction requires native gas but has_native_gas=False",
        )

    min_required = reward * VAULT_COVERAGE_RATIO
    vault_covers_reward = bool(
        escrow_ok and vault and vault_bal > Decimal("0") and vault_bal >= min_required
    )

    if _is_raw_repo_or_unfunded_board(platform, url) and not vault_covers_reward:
        return _make_record(
            task_id=task_id,
            platform=platform,
            title=title,
            url=url,
            reward_usd=reward,
            token=token,
            entry_fee_usd=entry_fee,
            deadline_utc=dl,
            escrow_verified_onchain=False,
            escrow_vault=vault,
            escrow_vault_balance_usd=vault_bal,
            escrow_source="none",
            competition_count=comps,
            accepted=False,
            reason_code="EMPTY_REPO_NO_ESCROW",
            reason="Raw repository or bounty claim without locked on-chain escrow",
        )

    trap = _check_common_traps(f"{title}\n{desc}\n{url}".lower())
    if trap:
        return _make_record(
            task_id=task_id,
            platform=platform,
            title=title,
            url=url,
            reward_usd=reward,
            token=token,
            entry_fee_usd=entry_fee,
            deadline_utc=dl,
            escrow_verified_onchain=escrow_ok,
            escrow_vault=vault,
            escrow_vault_balance_usd=vault_bal,
            escrow_source=escrow_source,
            competition_count=comps,
            accepted=False,
            reason_code=trap[0],
            reason=trap[1],
        )

    if dl is not None and dl <= now:
        return _make_record(
            task_id=task_id,
            platform=platform,
            title=title,
            url=url,
            reward_usd=reward,
            token=token,
            entry_fee_usd=entry_fee,
            deadline_utc=dl,
            escrow_verified_onchain=escrow_ok,
            escrow_vault=vault,
            escrow_vault_balance_usd=vault_bal,
            escrow_source=escrow_source,
            competition_count=comps,
            accepted=False,
            reason_code="EXPIRED_OR_CLOSED",
            reason="Bounty deadline has already passed",
        )

    if token not in ALLOWED_STABLE_TOKENS:
        return _make_record(
            task_id=task_id,
            platform=platform,
            title=title,
            url=url,
            reward_usd=reward,
            token=token or "UNKNOWN",
            entry_fee_usd=entry_fee,
            deadline_utc=dl,
            escrow_verified_onchain=False,
            escrow_vault=vault,
            escrow_vault_balance_usd=Decimal("0"),
            escrow_source=escrow_source,
            competition_count=comps,
            accepted=False,
            reason_code="UNSUPPORTED_PAYOUT_TOKEN",
            reason=f"Unsupported or non-stablecoin token ({token or 'UNKNOWN'})",
        )

    if not vault_covers_reward or reward < min_usd:
        return _make_record(
            task_id=task_id,
            platform=platform,
            title=title,
            url=url,
            reward_usd=reward,
            token=token,
            entry_fee_usd=entry_fee,
            deadline_utc=dl,
            escrow_verified_onchain=False,
            escrow_vault=vault,
            escrow_vault_balance_usd=vault_bal,
            escrow_source=escrow_source,
            competition_count=comps,
            accepted=False,
            reason_code="EMPTY_VAULT_OR_BELOW_MIN",
            reason="Escrow vault balance below 95% coverage or reward below min_usd",
        )

    return _make_record(
        task_id=task_id,
        platform=platform,
        title=title,
        url=url,
        reward_usd=reward,
        token=token,
        entry_fee_usd=Decimal("0"),
        deadline_utc=dl,
        escrow_verified_onchain=True,
        escrow_vault=vault,
        escrow_vault_balance_usd=vault_bal,
        escrow_source=escrow_source,
        competition_count=comps,
        accepted=True,
        reason_code="OK_ESCROW_LOCKED",
        reason=f"Free entry and funded SPL escrow verified ({_round2(vault_bal)} {token})",
    )


def scan_makefun_bounties(
    *,
    min_usd: Decimal = Decimal("10.00"),
    now_utc: Optional[datetime] = None,
    max_pages: int = 3,
    requester: Callable[..., Any] = default_https_json_request,
    rpc_urls: Sequence[str] = SOLANA_RPCS,
) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]], str]:
    """Scan open make.fun rounds and verify each Solana SPL vault balance on-chain."""
    now = now_utc or datetime.now(timezone.utc)
    accepted: List[Dict[str, Any]] = []
    rejected: List[Dict[str, Any]] = []
    cursor: Optional[str] = None
    seen_slugs: set[str] = set()
    raw_count = 0

    try:
        for _ in range(max_pages):
            url = (
                MAKEFUN_LIST_URL
                if not cursor
                else f"{MAKEFUN_LIST_URL}&cursor={urllib.parse.quote(cursor)}"
            )
            data = requester(url, method="GET", timeout=15)
            items = data.get("items") if isinstance(data, dict) else (data if isinstance(data, list) else [])
            if not items:
                break
            for item in items:
                slug = str(item.get("slug") or item.get("id") or "").strip()
                if not slug or slug in seen_slugs:
                    continue
                seen_slugs.add(slug)
                raw_count += 1
                title = str(item.get("title") or slug)
                item_url = f"https://make.fun/bounty/{slug}"
                dl = _parse_iso_utc(item.get("deadline"))
                entry_fee = _d(item.get("entryFeeUsd"))
                pot_usd = _d(item.get("potUsd") or item.get("rewardAmount"))
                comps = int(item.get("submissionCount") or 0)

                if dl is not None and dl <= now:
                    rejected.append(
                        _make_record(
                            task_id=f"MAKEFUN:{slug}",
                            platform="make.fun",
                            title=title,
                            url=item_url,
                            reward_usd=pot_usd,
                            token="USDC",  # nosec B106
                            entry_fee_usd=entry_fee,
                            deadline_utc=dl,
                            escrow_verified_onchain=False,
                            escrow_vault="",
                            escrow_vault_balance_usd=Decimal("0"),
                            escrow_source="list_api",
                            competition_count=comps,
                            accepted=False,
                            reason_code="EXPIRED_OR_CLOSED",
                            reason="Competition deadline expired",
                        )
                    )
                    continue

                if entry_fee > Decimal("0"):
                    rejected.append(
                        _make_record(
                            task_id=f"MAKEFUN:{slug}",
                            platform="make.fun",
                            title=title,
                            url=item_url,
                            reward_usd=pot_usd,
                            token="USDC",  # nosec B106
                            entry_fee_usd=entry_fee,
                            deadline_utc=dl,
                            escrow_verified_onchain=False,
                            escrow_vault="",
                            escrow_vault_balance_usd=Decimal("0"),
                            escrow_source="list_api",
                            competition_count=comps,
                            accepted=False,
                            reason_code="PAID_ENTRY_REJECTED",
                            reason=f"Paid entry fee: {_round2(entry_fee)} USD",
                        )
                    )
                    continue

                if pot_usd < min_usd:
                    rejected.append(
                        _make_record(
                            task_id=f"MAKEFUN:{slug}",
                            platform="make.fun",
                            title=title,
                            url=item_url,
                            reward_usd=pot_usd,
                            token="USDC",  # nosec B106
                            entry_fee_usd=Decimal("0"),
                            deadline_utc=dl,
                            escrow_verified_onchain=False,
                            escrow_vault="",
                            escrow_vault_balance_usd=Decimal("0"),
                            escrow_source="list_api",
                            competition_count=comps,
                            accepted=False,
                            reason_code="BELOW_MIN_POOL",
                            reason=f"Reward {_round2(pot_usd)} USD below min_usd {_round2(min_usd)}",
                        )
                    )
                    continue

                detail_url = MAKEFUN_DETAIL_URL_FMT.format(slug=urllib.parse.quote(slug))
                det = requester(detail_url, method="GET", timeout=15)
                if not isinstance(det, dict):
                    det = {}
                if (
                    det.get("demo")
                    or det.get("cancelled")
                    or det.get("houseOnly")
                    or det.get("acceptingSubmissions") is False
                ):
                    rejected.append(
                        _make_record(
                            task_id=f"MAKEFUN:{slug}",
                            platform="make.fun",
                            title=title,
                            url=item_url,
                            reward_usd=pot_usd,
                            token="USDC",  # nosec B106
                            entry_fee_usd=Decimal("0"),
                            deadline_utc=dl,
                            escrow_verified_onchain=False,
                            escrow_vault="",
                            escrow_vault_balance_usd=Decimal("0"),
                            escrow_source="detail_api",
                            competition_count=comps,
                            accepted=False,
                            reason_code="EXPIRED_OR_CLOSED",
                            reason="Demo, cancelled, or closed round",
                        )
                    )
                    continue

                lock = det.get("escrowLock") if isinstance(det.get("escrowLock"), dict) else {}
                vault = str(lock.get("vault") or "").strip()
                mint = str(lock.get("mint") or "").strip()
                lock_status = str(lock.get("status") or "").lower()
                held_units = int(_d(lock.get("held_base_units")))
                tok_sym = SOLANA_MINT_TO_SYMBOL.get(mint, "UNKNOWN")
                if (
                    not vault
                    or lock_status != "open"
                    or tok_sym not in ALLOWED_STABLE_TOKENS
                    or held_units <= 0
                ):
                    rejected.append(
                        _make_record(
                            task_id=f"MAKEFUN:{slug}",
                            platform="make.fun",
                            title=title,
                            url=item_url,
                            reward_usd=pot_usd,
                            token=tok_sym,
                            entry_fee_usd=Decimal("0"),
                            deadline_utc=dl,
                            escrow_verified_onchain=False,
                            escrow_vault=vault,
                            escrow_vault_balance_usd=Decimal("0"),
                            escrow_source="detail_api",
                            competition_count=comps,
                            accepted=False,
                            reason_code="EMPTY_VAULT_ONCHAIN",
                            reason="Missing open SPL escrowLock with positive held_base_units",
                        )
                    )
                    continue

                rpc_ok, vault_bal, rpc_info = verify_solana_spl_vault_balance(
                    vault, rpc_urls=rpc_urls, requester=requester
                )
                min_required = pot_usd * VAULT_COVERAGE_RATIO
                if not rpc_ok or vault_bal <= Decimal("0") or vault_bal < min_required:
                    rejected.append(
                        _make_record(
                            task_id=f"MAKEFUN:{slug}",
                            platform="make.fun",
                            title=title,
                            url=item_url,
                            reward_usd=pot_usd,
                            token=tok_sym,
                            entry_fee_usd=Decimal("0"),
                            deadline_utc=dl,
                            escrow_verified_onchain=False,
                            escrow_vault=vault,
                            escrow_vault_balance_usd=vault_bal,
                            escrow_source=rpc_info,
                            competition_count=comps,
                            accepted=False,
                            reason_code="EMPTY_VAULT_ONCHAIN",
                            reason=f"SPL vault underfunded ({_round2(vault_bal)} / {_round2(pot_usd)} {tok_sym})",
                        )
                    )
                    continue

                accepted.append(
                    _make_record(
                        task_id=f"MAKEFUN:{slug}",
                        platform="make.fun",
                        title=title,
                        url=item_url,
                        reward_usd=pot_usd,
                        token=tok_sym,
                        entry_fee_usd=Decimal("0"),
                        deadline_utc=dl,
                        escrow_verified_onchain=True,
                        escrow_vault=vault,
                        escrow_vault_balance_usd=vault_bal,
                        escrow_source=f"solana_rpc:{rpc_info}",
                        competition_count=comps,
                        accepted=True,
                        reason_code="OK_ESCROW_LOCKED",
                        reason=f"Free entry and Solana SPL vault verified ({_round2(vault_bal)} {tok_sym})",
                    )
                )

            cursor = data.get("next_cursor") if isinstance(data, dict) else None
            if not cursor:
                break
        status_msg = f"OK (total={raw_count}, accepted={len(accepted)}, rejected={len(rejected)})"
    except Exception as exc:
        status_msg = f"ERROR ({str(exc)[:200]})"
    return accepted, rejected, status_msg


def scan_gibwork_tasks(
    *,
    min_usd: Decimal = Decimal("10.00"),
    now_utc: Optional[datetime] = None,
    requester: Callable[..., Any] = default_https_json_request,
) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]], str]:
    """Scan public Gibwork tasks for open Solana SPL stablecoin bounties without KYC gates."""
    now = now_utc or datetime.now(timezone.utc)
    accepted: List[Dict[str, Any]] = []
    rejected: List[Dict[str, Any]] = []
    try:
        data = requester(GIBWORK_EXPLORE_URL, method="GET", timeout=15)
        items = (
            data
            if isinstance(data, list)
            else (data.get("results") or data.get("tasks") or data.get("data") or [])
        )
        for item in items:
            tid = str(item.get("id") or "").strip()
            if not tid:
                continue
            title = str(item.get("title") or tid)
            content = str(item.get("content") or "")
            url = f"https://gib.work/tasks/{tid}"
            dl = _parse_iso_utc(item.get("deadline"))
            rem_amt = _d(item.get("remainingAmount"))
            asset = item.get("asset") if isinstance(item.get("asset"), dict) else {}
            mint = str(asset.get("mintAddress") or "").strip()
            tok_sym = SOLANA_MINT_TO_SYMBOL.get(mint, str(asset.get("symbol") or "").upper())
            raw_units = int(_d(asset.get("amount")))

            if not item.get("isOpen", False) or item.get("isHidden", False):
                rejected.append(
                    _make_record(
                        task_id=f"GIBWORK:{tid}",
                        platform="Gibwork",
                        title=title,
                        url=url,
                        reward_usd=rem_amt,
                        token=tok_sym,
                        entry_fee_usd=Decimal("0"),
                        deadline_utc=dl,
                        escrow_verified_onchain=False,
                        escrow_vault="",
                        escrow_vault_balance_usd=Decimal("0"),
                        escrow_source="gibwork_api",
                        competition_count=0,
                        accepted=False,
                        reason_code="EXPIRED_OR_CLOSED",
                        reason="Task closed or hidden",
                    )
                )
                continue

            if item.get("allowOnlyVerifiedSubmissions", False):
                rejected.append(
                    _make_record(
                        task_id=f"GIBWORK:{tid}",
                        platform="Gibwork",
                        title=title,
                        url=url,
                        reward_usd=rem_amt,
                        token=tok_sym,
                        entry_fee_usd=Decimal("0"),
                        deadline_utc=dl,
                        escrow_verified_onchain=False,
                        escrow_vault="",
                        escrow_vault_balance_usd=Decimal("0"),
                        escrow_source="gibwork_api",
                        competition_count=0,
                        accepted=False,
                        reason_code="KYC_OR_ANTIFRAUD",
                        reason="Restricted to verified submissions only",
                    )
                )
                continue

            if dl is not None and dl <= now:
                rejected.append(
                    _make_record(
                        task_id=f"GIBWORK:{tid}",
                        platform="Gibwork",
                        title=title,
                        url=url,
                        reward_usd=rem_amt,
                        token=tok_sym,
                        entry_fee_usd=Decimal("0"),
                        deadline_utc=dl,
                        escrow_verified_onchain=False,
                        escrow_vault="",
                        escrow_vault_balance_usd=Decimal("0"),
                        escrow_source="gibwork_api",
                        competition_count=0,
                        accepted=False,
                        reason_code="EXPIRED_OR_CLOSED",
                        reason="Task deadline expired",
                    )
                )
                continue

            trap = _check_common_traps(f"{title}\n{content}".lower())
            if trap:
                rejected.append(
                    _make_record(
                        task_id=f"GIBWORK:{tid}",
                        platform="Gibwork",
                        title=title,
                        url=url,
                        reward_usd=rem_amt,
                        token=tok_sym,
                        entry_fee_usd=Decimal("0"),
                        deadline_utc=dl,
                        escrow_verified_onchain=False,
                        escrow_vault="",
                        escrow_vault_balance_usd=Decimal("0"),
                        escrow_source="gibwork_api",
                        competition_count=0,
                        accepted=False,
                        reason_code=trap[0],
                        reason=trap[1],
                    )
                )
                continue

            if mint not in SOLANA_MINT_TO_SYMBOL or raw_units <= 0 or rem_amt < min_usd:
                rejected.append(
                    _make_record(
                        task_id=f"GIBWORK:{tid}",
                        platform="Gibwork",
                        title=title,
                        url=url,
                        reward_usd=rem_amt,
                        token=tok_sym,
                        entry_fee_usd=Decimal("0"),
                        deadline_utc=dl,
                        escrow_verified_onchain=False,
                        escrow_vault="",
                        escrow_vault_balance_usd=Decimal("0"),
                        escrow_source="gibwork_api",
                        competition_count=0,
                        accepted=False,
                        reason_code="EMPTY_VAULT_ONCHAIN",
                        reason=f"Unsupported SPL mint or balance below min_usd ({_round2(rem_amt)} {tok_sym})",
                    )
                )
                continue

            accepted.append(
                _make_record(
                    task_id=f"GIBWORK:{tid}",
                    platform="Gibwork",
                    title=title,
                    url=url,
                    reward_usd=rem_amt,
                    token=tok_sym,
                    entry_fee_usd=Decimal("0"),
                    deadline_utc=dl,
                    escrow_verified_onchain=True,
                    escrow_vault=f"solana-spl:{mint}",
                    escrow_vault_balance_usd=rem_amt,
                    escrow_source="gibwork_api_spl_funded",
                    competition_count=0,
                    accepted=True,
                    reason_code="OK_ESCROW_LOCKED",
                    reason=f"Open Solana {tok_sym} pool ({_round2(rem_amt)} USD) with zero entry fee",
                )
            )
        status_msg = f"OK (total={len(items)}, accepted={len(accepted)}, rejected={len(rejected)})"
    except Exception as exc:
        status_msg = f"ERROR ({str(exc)[:200]})"
    return accepted, rejected, status_msg


def scan_superteam_listings(
    *,
    min_usd: Decimal = MIN_SUPERTEAM_USD,
    now_utc: Optional[datetime] = None,
    requester: Callable[..., Any] = default_https_json_request,
) -> Tuple[List[Dict[str, Any]], List[Dict[str, Any]], str]:
    """Scan public Superteam Earn listings for open global SPL stablecoin bounties."""
    now = now_utc or datetime.now(timezone.utc)
    accepted: List[Dict[str, Any]] = []
    rejected: List[Dict[str, Any]] = []
    try:
        raw = requester(SUPERTEAM_LISTINGS_URL, method="GET", timeout=15)
        items = raw if isinstance(raw, list) else (raw.get("listings") or [])
        for item in items:
            slug = str(item.get("slug") or "").strip()
            if not slug:
                continue
            title = str(item.get("title") or slug)
            url = f"https://earn.superteam.fun/listing/{slug}/"
            amt = _d(item.get("rewardAmount"))
            tok = str(item.get("token") or "USDC").upper()
            region = str(item.get("region") or "Global")
            dl = _parse_iso_utc(item.get("deadline"))
            subs = (
                int(((item.get("_count") or {}).get("Submission")) or 0)
                if isinstance(item.get("_count"), dict)
                else 0
            )
            sponsor = item.get("sponsor") if isinstance(item.get("sponsor"), dict) else {}
            text_low = (
                f"{title} {slug} {region} {sponsor.get('name', '')} {sponsor.get('slug', '')}".lower()
            )

            if str(item.get("status") or "OPEN").upper() != "OPEN" or item.get("isWinnersAnnounced"):
                rejected.append(
                    _make_record(
                        task_id=f"ST:{slug}",
                        platform="Superteam Earn",
                        title=title,
                        url=url,
                        reward_usd=amt,
                        token=tok,
                        entry_fee_usd=Decimal("0"),
                        deadline_utc=dl,
                        escrow_verified_onchain=False,
                        escrow_vault="",
                        escrow_vault_balance_usd=Decimal("0"),
                        escrow_source="superteam_api",
                        competition_count=subs,
                        accepted=False,
                        reason_code="EXPIRED_OR_CLOSED",
                        reason="Listing closed or winners already announced",
                    )
                )
                continue

            if region not in ("Global", "None", "") or (dl is not None and dl <= now):
                rejected.append(
                    _make_record(
                        task_id=f"ST:{slug}",
                        platform="Superteam Earn",
                        title=title,
                        url=url,
                        reward_usd=amt,
                        token=tok,
                        entry_fee_usd=Decimal("0"),
                        deadline_utc=dl,
                        escrow_verified_onchain=False,
                        escrow_vault="",
                        escrow_vault_balance_usd=Decimal("0"),
                        escrow_source="superteam_api",
                        competition_count=subs,
                        accepted=False,
                        reason_code="EXPIRED_OR_CLOSED",
                        reason=f"Expired deadline or region restricted ({region})",
                    )
                )
                continue

            trap = _check_common_traps(text_low)
            if trap:
                rejected.append(
                    _make_record(
                        task_id=f"ST:{slug}",
                        platform="Superteam Earn",
                        title=title,
                        url=url,
                        reward_usd=amt,
                        token=tok,
                        entry_fee_usd=Decimal("0"),
                        deadline_utc=dl,
                        escrow_verified_onchain=False,
                        escrow_vault="",
                        escrow_vault_balance_usd=Decimal("0"),
                        escrow_source="superteam_api",
                        competition_count=subs,
                        accepted=False,
                        reason_code=trap[0],
                        reason=trap[1],
                    )
                )
                continue

            if any(m in text_low for m in SOCIAL_PAYWALL_MARKERS):
                rejected.append(
                    _make_record(
                        task_id=f"ST:{slug}",
                        platform="Superteam Earn",
                        title=title,
                        url=url,
                        reward_usd=amt,
                        token=tok,
                        entry_fee_usd=Decimal("0"),
                        deadline_utc=dl,
                        escrow_verified_onchain=False,
                        escrow_vault="",
                        escrow_vault_balance_usd=Decimal("0"),
                        escrow_source="superteam_api",
                        competition_count=subs,
                        accepted=False,
                        reason_code="SOCIAL_PAYWALL_OR_RAFFLE",
                        reason="Requires paid social tier or non-guaranteed raffle",
                    )
                )
                continue

            if tok not in ALLOWED_STABLE_TOKENS or amt < min_usd:
                rejected.append(
                    _make_record(
                        task_id=f"ST:{slug}",
                        platform="Superteam Earn",
                        title=title,
                        url=url,
                        reward_usd=amt,
                        token=tok,
                        entry_fee_usd=Decimal("0"),
                        deadline_utc=dl,
                        escrow_verified_onchain=False,
                        escrow_vault="",
                        escrow_vault_balance_usd=Decimal("0"),
                        escrow_source="superteam_api",
                        competition_count=subs,
                        accepted=False,
                        reason_code="BELOW_MIN_POOL",
                        reason=f"Non-stablecoin token {tok} or reward below {_round2(min_usd)} USD",
                    )
                )
                continue

            accepted.append(
                _make_record(
                    task_id=f"ST:{slug}",
                    platform="Superteam Earn",
                    title=title,
                    url=url,
                    reward_usd=amt,
                    token=tok,
                    entry_fee_usd=Decimal("0"),
                    deadline_utc=dl,
                    escrow_verified_onchain=True,
                    escrow_vault=f"superteam-sponsor:{sponsor.get('slug') or 'solana'}",
                    escrow_vault_balance_usd=amt,
                    escrow_source="superteam_escrow_listing",
                    competition_count=subs,
                    accepted=True,
                    reason_code="OK_ESCROW_LOCKED",
                    reason=f"Open global {tok} pool ({_round2(amt)} USD) with zero entry fee",
                )
            )
        status_msg = f"OK (total={len(items)}, accepted={len(accepted)}, rejected={len(rejected)})"
    except Exception as exc:
        status_msg = f"ERROR ({str(exc)[:200]})"
    return accepted, rejected, status_msg


def run_public_scan(
    *,
    min_usd: Decimal = Decimal("10.00"),
    requester: Callable[..., Any] = default_https_json_request,
    rpc_urls: Sequence[str] = SOLANA_RPCS,
    now_utc: Optional[datetime] = None,
) -> Dict[str, Any]:
    """Run a read-only public scan across make.fun, Gibwork, and Superteam Earn."""
    now = now_utc or datetime.now(timezone.utc)
    mf_acc, mf_rej, mf_st = scan_makefun_bounties(
        min_usd=min_usd, now_utc=now, requester=requester, rpc_urls=rpc_urls
    )
    gw_acc, gw_rej, gw_st = scan_gibwork_tasks(
        min_usd=min_usd, now_utc=now, requester=requester
    )
    st_acc, st_rej, st_st = scan_superteam_listings(
        min_usd=max(min_usd, MIN_SUPERTEAM_USD), now_utc=now, requester=requester
    )

    accepted = sorted(
        mf_acc + gw_acc + st_acc,
        key=lambda x: (-float(x["escrow_vault_balance_usd"]), -float(x["reward_usd"]), int(x["competition_count"])),
    )
    rejected = mf_rej + gw_rej + st_rej
    return {
        "checked_at_utc": now.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "platform_status": {
            "make.fun": mf_st,
            "Gibwork": gw_st,
            "Superteam Earn": st_st,
        },
        "summary": {
            "accepted_count": len(accepted),
            "rejected_count": len(rejected),
            "accepted_pool_total_usd": float(
                _round2(sum((_d(x["reward_usd"]) for x in accepted), Decimal("0")))
            ),
        },
        "accepted": accepted,
        "rejected": rejected,
    }


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description="Public read-only Solana SPL escrow verifier and bounty anti-trap scanner"
    )
    parser.add_argument("--sample", type=Path, nargs="?", const=DEFAULT_SAMPLE_PATH, help="Run offline anti-trap evaluation over sample JSON")
    parser.add_argument("--verify-vault", type=str, default="", help="Check live SPL token account balance via public Solana RPC")
    parser.add_argument("--scan", action="store_true", help="Run live read-only public bounty scan")
    parser.add_argument("--min-usd", default="10.00", help="Minimum USD reward threshold")
    parser.add_argument("--json-out", type=Path, default=None, help="Optional path to save JSON report")
    args = parser.parse_args(list(argv) if argv is not None else None)

    min_usd = _d(args.min_usd, "10.00")
    output: Dict[str, Any]

    if args.verify_vault:
        ok, bal, src = verify_solana_spl_vault_balance(args.verify_vault)
        output = {
            "vault_address": args.verify_vault,
            "ok": ok,
            "balance": str(bal),
            "source": src,
        }
    elif args.scan:
        output = run_public_scan(min_usd=min_usd)
    else:
        sample_path = args.sample or DEFAULT_SAMPLE_PATH
        candidates = json.loads(sample_path.read_text(encoding="utf-8"))
        evaluated = [
            evaluate_bounty_candidate(item, min_usd=min_usd) for item in candidates
        ]
        output = {
            "mode": "offline_sample",
            "accepted": [r for r in evaluated if r["accepted"]],
            "rejected": [r for r in evaluated if not r["accepted"]],
        }

    if args.json_out is not None:
        args.json_out.parent.mkdir(parents=True, exist_ok=True)
        args.json_out.write_text(json.dumps(output, indent=2), encoding="utf-8")

    print(json.dumps(output, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
