"""Business data and cloud resources. Identifiers only; no personal data is ever generated."""

from __future__ import annotations

from dataclasses import dataclass

from emitter.config import OrganisationConfig
from emitter.ids import stable_uuid

RESTRICTED_TXN_EVERY = 20  # one in twenty transactions is restricted (payroll, M&A, ...)


@dataclass(frozen=True, slots=True)
class Database:
    name: str
    host: str
    tables: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class Resources:
    customers: int
    transactions: int
    subscription_id: str
    resource_groups: tuple[str, ...]
    key_vaults: tuple[str, ...]
    sharepoint_sites: tuple[str, ...]
    databases: dict[str, Database]

    def customer(self, number: int) -> str:
        return f"customer_{(number % self.customers) + 1:05d}"

    def transaction(self, number: int) -> str:
        return f"txn_{(number % self.transactions) + 1:06d}"

    def restricted_transaction(self, number: int) -> str:
        restricted = self.transactions // RESTRICTED_TXN_EVERY
        return f"txn_{((number % restricted) + 1) * RESTRICTED_TXN_EVERY:06d}"

    def resource_group_id(self, group: str) -> str:
        return f"/subscriptions/{self.subscription_id}/resourceGroups/{group}"


_GROUP_FAMILIES = ("app", "data", "net", "shared", "ops")


def build_resources(organisation: OrganisationConfig) -> Resources:
    groups = tuple(
        f"rg-{_GROUP_FAMILIES[i % len(_GROUP_FAMILIES)]}-{i + 1:02d}"
        for i in range(organisation.azure_resource_groups)
    )
    return Resources(
        customers=organisation.customers,
        transactions=organisation.financial_transactions,
        subscription_id=stable_uuid("subscription", organisation.domain),
        resource_groups=groups,
        key_vaults=tuple(f"kv-{family}-prod" for family in _GROUP_FAMILIES),
        sharepoint_sites=tuple(f"site-{i + 1:02d}" for i in range(organisation.sharepoint_sites)),
        databases={
            "crm": Database("crm_prod", "crm-db.corp.example", ("customer_records",)),
            "finance": Database(
                "finance_data",
                "finance-db.corp.example",
                ("financial_transactions", "restricted_financial_records"),
            ),
            "operations": Database("operations", "ops-db.corp.example", ("work_orders",)),
        },
    )
