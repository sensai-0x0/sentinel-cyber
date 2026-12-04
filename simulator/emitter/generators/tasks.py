"""Units of work inside a session. Each task returns a short, causally ordered burst of records
across several sources (proxy → app sign-in → data access → audit), which is what real activity
looks like to a SIEM and what the reference dataset lacked.
"""

from __future__ import annotations

from collections.abc import Callable
from dataclasses import dataclass
from datetime import datetime, timedelta

from emitter.config import Activity
from emitter.generators import business, cloud, database, endpoint, network
from emitter.generators.authentication import SignIn, SignInCategory, entra_sign_in
from emitter.generators.base import Actor, Context, Emission
from emitter.generators.business import Workload
from emitter.world import World
from emitter.world.applications import App
from emitter.world.endpoints import internet_address

BENIGN_WEB = (
    ("docs.vendor.example", 21),
    ("news.example", 22),
    ("status.saas.example", 23),
    ("packages.registry.example", 24),
    ("weather.example", 25),
    ("support.vendor.example", 26),
)
PRIVILEGED_WRITE_PROBABILITY = 0.03
MAIL_SEND_PROBABILITY = 0.2
TEAMS_MEETING_PROBABILITY = 0.4
SHAREPOINT_DOWNLOAD_PROBABILITY = 0.25


@dataclass(frozen=True)
class TaskEnv:
    ctx: Context
    world: World
    actor: Actor
    processes: dict[str, endpoint.Process]

    @property
    def netbios(self) -> str:
        return self.world.organisation.netbios

    def browser(self) -> endpoint.Process:
        return self.processes.get("browser") or next(iter(self.processes.values()))

    def gap(self, at: datetime, low: float, high: float) -> datetime:
        return at + timedelta(seconds=self.ctx.rng.uniform(low, high))


def visit(env: TaskEnv, at: datetime, app: App, path: str = "/") -> list[Emission]:
    """DNS lookup (Windows) then the proxied HTTPS request to an application's front door."""
    application = env.world.applications[app]
    out: list[Emission] = []
    dns = network.dns_query(
        env.ctx, at, env.actor, env.browser(), application.domain, application.address
    )
    if dns is not None:
        out.append(dns)
    out.append(
        network.proxy_request(
            env.ctx,
            at + timedelta(milliseconds=180),
            env.actor,
            domain=application.domain,
            destination=application.address,
            path=path,
        )
    )
    return out


def crm_case(env: TaskEnv, at: datetime) -> list[Emission]:
    rng, res = env.ctx.rng, env.world.resources
    case = f"case_{rng.randrange(1, 200000):06d}"
    out = visit(env, at, App.CRM, f"/cases/{case}")
    t = env.gap(at, 2, 8)
    out.append(
        business.workflow(
            env.ctx,
            t,
            env.actor,
            "customer_case.assigned",
            "customer_case",
            case,
            application="crm",
        )
    )
    crm = res.databases["crm"]
    for _ in range(rng.randint(2, 10)):
        t = env.gap(t, 10, 90)
        customer = res.customer(rng.randrange(res.customers))
        out.append(
            database.select_row(
                env.ctx,
                t,
                env.actor,
                crm,
                "customer_records",
                "customer_id",
                customer,
                application="crm-web",
            )
        )
    out.append(
        business.workflow(
            env.ctx,
            env.gap(t, 20, 120),
            env.actor,
            "case.updated",
            "customer_case",
            case,
            application="crm",
        )
    )
    return out


def txn_review(env: TaskEnv, at: datetime) -> list[Emission]:
    rng, res = env.ctx.rng, env.world.resources
    out = visit(env, at, App.FINANCE, "/transactions")
    finance = res.databases["finance"]
    t = at
    for _ in range(rng.randint(3, 15)):
        t = env.gap(t, 8, 75)
        txn = res.transaction(rng.randrange(res.transactions))
        out.append(
            database.select_row(
                env.ctx,
                t,
                env.actor,
                finance,
                "financial_transactions",
                "txn_id",
                txn,
                application="finance-portal",
            )
        )
    return out


def invoice_approval(env: TaskEnv, at: datetime) -> list[Emission]:
    rng = env.ctx.rng
    invoice = f"inv_{rng.randrange(1, 90000):06d}"
    out = visit(env, at, App.WORKFLOW, f"/invoices/{invoice}")
    out.append(
        business.workflow(
            env.ctx, env.gap(at, 30, 240), env.actor, "invoice.approved", "invoice", invoice
        )
    )
    return out


def purchase_order(env: TaskEnv, at: datetime) -> list[Emission]:
    order = f"po_{env.ctx.rng.randrange(1, 40000):06d}"
    out = visit(env, at, App.WORKFLOW, f"/orders/{order}")
    out.append(
        business.workflow(
            env.ctx, env.gap(at, 3, 20), env.actor, "purchase_order.viewed", "purchase_order", order
        )
    )
    return out


def mail(env: TaskEnv, at: datetime) -> list[Emission]:
    rng = env.ctx.rng
    out: list[Emission] = []
    t = at
    for _ in range(rng.randint(1, 4)):
        operation = "Send" if rng.random() < MAIL_SEND_PROBABILITY else "MailItemsAccessed"
        out.append(
            business.m365(
                env.ctx,
                t,
                env.actor,
                Workload.EXCHANGE,
                operation,
                f"mailbox/{env.actor.identity.upn}",
            )
        )
        t = env.gap(t, 20, 300)
    return out


def teams(env: TaskEnv, at: datetime) -> list[Emission]:
    meeting = env.ctx.rng.random() < TEAMS_MEETING_PROBABILITY
    operation = "MeetingParticipantDetail" if meeting else "MessageSent"
    return [
        business.m365(
            env.ctx,
            at,
            env.actor,
            Workload.TEAMS,
            operation,
            f"teams/{env.actor.identity.department}",
        )
    ]


def sharepoint(env: TaskEnv, at: datetime) -> list[Emission]:
    rng, res = env.ctx.rng, env.world.resources
    site = rng.choice(res.sharepoint_sites)
    document = (
        f"https://corp.sharepoint.saas.example/sites/{site}/doc_{rng.randrange(1, 5000):04d}.docx"
    )
    out = [business.m365(env.ctx, at, env.actor, Workload.SHAREPOINT, "FileAccessed", document)]
    if rng.random() < SHAREPOINT_DOWNLOAD_PROBABILITY:
        t = env.gap(at, 5, 60)
        out.append(
            business.m365(env.ctx, t, env.actor, Workload.SHAREPOINT, "FileDownloaded", document)
        )
        path = endpoint.user_document(env.actor, document.rsplit("/", 1)[-1])
        out.append(
            endpoint.file_create(
                env.ctx, env.gap(t, 1, 4), env.actor, env.browser(), path, env.netbios
            )
        )
    return out


def onedrive(env: TaskEnv, at: datetime) -> list[Emission]:
    name = f"notes_{env.ctx.rng.randrange(1, 900):03d}.xlsx"
    return [
        business.m365(
            env.ctx,
            at,
            env.actor,
            Workload.ONEDRIVE,
            "FileModified",
            f"onedrive/{env.actor.identity.sam}/{name}",
        )
    ]


def web(env: TaskEnv, at: datetime) -> list[Emission]:
    domain, slot = env.ctx.rng.choice(BENIGN_WEB)
    address = internet_address(slot)
    out: list[Emission] = []
    dns = network.dns_query(env.ctx, at, env.actor, env.browser(), domain, address)
    if dns is not None:
        out.append(dns)
    out.append(
        network.proxy_request(
            env.ctx, at + timedelta(milliseconds=150), env.actor, domain=domain, destination=address
        )
    )
    return out


def code(env: TaskEnv, at: datetime) -> list[Emission]:
    rng = env.ctx.rng
    verb = rng.choice(("pull", "status", "commit -m wip", "push", "fetch"))
    start, git = endpoint.process_start(env.ctx, at, env.actor, "git", verb, env.netbios)
    out = [start]
    if verb in {"pull", "push", "fetch"}:
        artifacts = env.world.applications[App.DEV_PORTAL]
        connect = network.network_connect(
            env.ctx, env.gap(at, 0.1, 0.5), env.actor, git, artifacts.address, 443
        )
        if connect is not None:
            out.append(connect)
        out.extend(visit(env, env.gap(at, 0.2, 1), App.DEV_PORTAL, "/repos"))
    if verb.startswith("commit"):
        path = endpoint.user_document(env.actor, f"src/module_{rng.randrange(1, 300):03d}.py")
        out.append(
            endpoint.file_create(env.ctx, env.gap(at, 0.5, 2), env.actor, git, path, env.netbios)
        )
    out.append(endpoint.process_end(env.ctx, env.gap(at, 1, 6), env.actor, git, env.netbios))
    return out


def azure_ops(env: TaskEnv, at: datetime) -> list[Emission]:
    rng, res = env.ctx.rng, env.world.resources
    portal = env.world.applications[App.AZURE_PORTAL]
    out = [entra_sign_in(env.ctx, at, env.actor, SignIn(portal, SignInCategory.NON_INTERACTIVE))]
    t = at
    subscription = f"/subscriptions/{res.subscription_id}"
    for _ in range(rng.randint(2, 6)):
        t = env.gap(t, 5, 60)
        group = res.resource_group_id(rng.choice(res.resource_groups))
        operation = rng.choice(
            (cloud.READ_GROUP, cloud.LIST_RESOURCES, cloud.READ_DEPLOYMENT, cloud.READ_CONFIG)
        )
        out.append(
            cloud.activity(
                env.ctx,
                t,
                env.actor,
                operation,
                subscription if operation == cloud.LIST_RESOURCES else group,
            )
        )
    if env.actor.identity.privileged and rng.random() < PRIVILEGED_WRITE_PROBABILITY:
        group = res.resource_group_id(rng.choice(res.resource_groups))
        out.append(
            cloud.activity(
                env.ctx,
                env.gap(t, 30, 300),
                env.actor,
                cloud.WRITE_ROLE_ASSIGNMENT,
                f"{group}/providers/Microsoft.Authorization/roleAssignments/{env.ctx.native_id('ra')}",
            )
        )
    return out


TASKS: dict[Activity, Callable[[TaskEnv, datetime], list[Emission]]] = {
    Activity.CRM_CASE: crm_case,
    Activity.TXN_REVIEW: txn_review,
    Activity.INVOICE_APPROVAL: invoice_approval,
    Activity.PURCHASE_ORDER: purchase_order,
    Activity.MAIL: mail,
    Activity.TEAMS: teams,
    Activity.SHAREPOINT: sharepoint,
    Activity.ONEDRIVE: onedrive,
    Activity.WEB: web,
    Activity.CODE: code,
    Activity.AZURE_OPS: azure_ops,
}
