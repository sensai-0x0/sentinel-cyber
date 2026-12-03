# sentinel-cti (OpenCTI connector)

Consumes CloudEvents `IncidentMessage`s of type `incident.analysed.v2` from
`sentinel.analysed.opencti` (`schemas/bus-topology.v2.json`), admits them and publishes them to
OpenCTI as STIX 2.1 via `pycti` (pinned to the OpenCTI server version).

| Module | What |
|---|---|
| `sentinel_cti.admission` | `admit(body, headers, settings, content_type=...)`: accept, or dead-letter with a reason |
| `sentinel_cti.settings` | `OPENCTI_*` / `RABBITMQ_*` settings (`SecretStr` tokens, size limit, synthetic policy) |
| `sentinel_cti.client` | The only place an `OpenCTIApiClient` is built |

Admission order: size limit (`OPENCTI_MAX_MESSAGE_BYTES`, default 8 MiB), `x-udm-version`
header, CloudEvents content type, `IncidentMessage` parse, event type and envelope consistency,
`check_wire` (High/Critical only; other violations become warnings), origin policy. Synthetic
data is rejected unless `OPENCTI_ALLOW_SYNTHETIC=true` (test instances only).

The model, IDs and integrity checks come from `sentinel-udm` (`packages/sentinel-udm`).

```bash
uv run --package sentinel-cti pytest threat-intel/connector
uv run mypy --strict threat-intel/connector/src
```
