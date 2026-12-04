"""The few names whose meaning ADR 0015 fixes, and the name shapes it reasons about.

Every other flag name comes from the registry. These are composed from parts on purpose: the
flags gate (ADR 0015 §6.5) counts `packages/` as shared code for every owner, so a literal here
would count as a read of a `reserved` entry (the environment switch, the stage flags, the
synthetic host list) and would mask the gate's "unused" check for every active one. Instead,
`registry.check_roles` proves at load that each composed name is registered with the type the
ADR gives it, so a rename in the registry fails loudly rather than silently.
"""

from __future__ import annotations

from typing import Final


def _name(*parts: str) -> str:
    return "_".join(parts)


_SENTINEL: Final = "SENTINEL"
_OPENCTI: Final = "OPENCTI"

# §1: the one environment switch.
ENV_FLAG: Final = _name(_SENTINEL, "ENV")
# §2: the dev escape hatch; true in dev is the warning insecure_dev_transport.
DEV_INSECURE_FLAG: Final = _name(_SENTINEL, "DEV", "INSECURE", "TLS")
# §3: the three keys for synthetic publishing in test.
SYNTHETIC_FLAG: Final = _name(_OPENCTI, "ALLOW", "SYNTHETIC")
OPENCTI_URL_FLAG: Final = _name(_OPENCTI, "URL")
TEST_HOSTS_FLAG: Final = _name(_SENTINEL, "TEST", _OPENCTI, "HOSTS")
# §7: a stage flag is this prefix plus its stage (the schema fixes both).
STAGE_PREFIX: Final = _name(_SENTINEL, "STAGE", "")
STAGES: Final = ("S1", "S2", "S3")

# §2, §6.2: an unregistered name with one of these prefixes, in any casing, is unknown_prefixed.
REGISTERED_PREFIXES: Final = tuple(
    _name(p, "") for p in (_SENTINEL, _OPENCTI, "RABBITMQ", "OPENSEARCH", "CONNECTOR")
)
# §4: a secret's file form.
FILE_SUFFIX: Final = "_FILE"
# §3, invariant 10: any path that resolves under a directory of this name is refused.
RESTRICTED_DIR: Final = "restricted_ground_truth"
# A finding about the whole snapshot (snapshot_incomplete, non-UTF-8 names) has this name.
WHOLE_SNAPSHOT: Final = "*"
ENVIRONMENTS: Final = ("dev", "test", "prod")
