"""Explainable mule-account heuristics built over a directed transfer graph."""

from collections import defaultdict
from datetime import timedelta

import networkx as nx

from app.schemas import MuleAnalysisRequest, SuspiciousAccount

MIN_CHAIN_AMOUNT = 10_000.0
MAX_CHAIN_DELAY = timedelta(minutes=60)
MIN_RETAINED_AMOUNT_RATIO = 0.70
HIGH_VALUE_AMOUNT = 50_000.0
HIGH_TOTAL_INCOMING = 100_000.0


def analyze_mule_activity(request: MuleAnalysisRequest) -> list[SuspiciousAccount]:
    """Flag multi-source recipients and rapid, high-retention transfer chains."""
    graph = nx.DiGraph()
    transfers_by_account: dict[str, list] = defaultdict(list)

    for transfer in request.transfers:
        graph.add_node(transfer.fromAccountId)
        graph.add_node(transfer.toAccountId)
        if graph.has_edge(transfer.fromAccountId, transfer.toAccountId):
            edge = graph[transfer.fromAccountId][transfer.toAccountId]
            edge["count"] += 1
            edge["total_amount"] += transfer.amount
        else:
            graph.add_edge(
                transfer.fromAccountId,
                transfer.toAccountId,
                count=1,
                total_amount=transfer.amount,
            )
        transfers_by_account[transfer.fromAccountId].append(transfer)

    reasons: dict[str, list[str]] = defaultdict(list)
    risk: dict[str, str] = {}

    def flag(account_id: str, level: str, reason: str) -> None:
        if level == "HIGH" or (level == "MEDIUM" and risk.get(account_id) != "HIGH"):
            risk[account_id] = level
        else:
            risk.setdefault(account_id, level)
        if reason not in reasons[account_id]:
            reasons[account_id].append(reason)

    # Multi-source incoming activity is the direct fan-in indicator.
    for account_id in graph.nodes:
        incoming = list(graph.in_edges(account_id, data=True))
        if not incoming:
            continue
        distinct_sources = len({source for source, _, _ in incoming})
        incoming_count = sum(data["count"] for _, _, data in incoming)
        incoming_total = sum(data["total_amount"] for _, _, data in incoming)
        if distinct_sources >= 2:
            high_risk = (
                distinct_sources >= 3
                or incoming_count >= 4
                or incoming_total >= HIGH_TOTAL_INCOMING
            )
            flag(
                account_id,
                "HIGH" if high_risk else "MEDIUM",
                "Multiple suspicious incoming transfers",
            )

    # A rapid onward transfer that retains most of the incoming value forms a
    # suspicious path. Flag its intermediary and connected receiving account.
    for transfer in request.transfers:
        intermediary = transfer.toAccountId
        for onward in transfers_by_account.get(intermediary, []):
            delay = onward.timestamp - transfer.timestamp
            retained_ratio = onward.amount / transfer.amount
            if (
                timedelta(0) <= delay <= MAX_CHAIN_DELAY
                and transfer.amount >= MIN_CHAIN_AMOUNT
                and retained_ratio >= MIN_RETAINED_AMOUNT_RATIO
            ):
                high_risk = (
                    transfer.amount >= HIGH_VALUE_AMOUNT
                    and retained_ratio >= 0.90
                )
                flag(
                    intermediary,
                    "HIGH" if high_risk else "MEDIUM",
                    "Rapid onward transfer of incoming funds",
                )
                flag(
                    onward.toAccountId,
                    "MEDIUM",
                    "Connected to suspicious transfer chain",
                )

    return [
        SuspiciousAccount(
            accountId=account_id,
            riskLevel=risk[account_id],
            reasons=reasons[account_id],
        )
        for account_id in sorted(reasons)
    ]
