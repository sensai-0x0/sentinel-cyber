"""Enterprise applications people sign in to, with their (reserved) network front doors."""

from __future__ import annotations

from dataclasses import dataclass
from enum import StrEnum

from emitter.ids import stable_uuid
from emitter.world.endpoints import internet_address


class App(StrEnum):
    EXCHANGE = "Office 365 Exchange Online"
    TEAMS = "Microsoft Teams"
    SHAREPOINT = "Office 365 SharePoint Online"
    ONEDRIVE = "OneDrive SyncEngine"
    AZURE_PORTAL = "Azure Portal"
    WINDOWS_SIGN_IN = "Windows Sign In"
    CRM = "Customer Relationship Hub"
    FINANCE = "Finance Data Portal"
    WORKFLOW = "Enterprise Workflow"
    DEV_PORTAL = "Developer Portal"
    ARTIFACT_STORE = "Artifact Store"
    ADMIN_DASHBOARD = "Admin Dashboard"
    CLOUD_CONSOLE = "Cloud Console"


@dataclass(frozen=True, slots=True)
class Application:
    app: App
    app_id: str
    domain: str
    address: str


_DOMAINS = {
    App.EXCHANGE: "outlook.office.saas.example",
    App.TEAMS: "teams.saas.example",
    App.SHAREPOINT: "corp.sharepoint.saas.example",
    App.ONEDRIVE: "corp-my.sharepoint.saas.example",
    App.AZURE_PORTAL: "portal.azure.saas.example",
    App.WINDOWS_SIGN_IN: "login.identity.saas.example",
    App.CRM: "crm.corp.example",
    App.FINANCE: "finance.corp.example",
    App.WORKFLOW: "workflow.corp.example",
    App.DEV_PORTAL: "dev.corp.example",
    App.ARTIFACT_STORE: "artifacts.corp.example",
    App.ADMIN_DASHBOARD: "admin.corp.example",
    App.CLOUD_CONSOLE: "console.cloud.saas.example",
}


def build_applications() -> dict[App, Application]:
    return {
        app: Application(app, stable_uuid("app", app.value), domain, internet_address(index + 10))
        for index, (app, domain) in enumerate(_DOMAINS.items())
    }
