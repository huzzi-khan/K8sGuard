"""Versioned local API for inspecting a normalized workload replay report."""
from datetime import datetime, timezone
from hashlib import sha256
from typing import Annotated, Literal

from fastapi import APIRouter, File, HTTPException, Request, UploadFile
from pydantic import AfterValidator, BaseModel, Field, StringConstraints, ValidationError, model_validator

from .audit_replay import counts_as_permission_use, timestamp
from .evidence_store import configured_path, encoded, get, put, transaction

router = APIRouter(prefix='/api/baselines', tags=['runtime baseline'])
MAX_REPORT_BYTES = 2 * 1024 * 1024
Text = Annotated[str, StringConstraints(min_length=1)]
Count = Annotated[int, Field(ge=0, strict=True)]
Confidence = Literal['verified', 'uncertain']


def instant_text(value: str) -> str:
    timestamp(value)
    return value


TimeText = Annotated[Text, AfterValidator(instant_text)]


class Window(BaseModel):
    start_inclusive: datetime
    end_exclusive: datetime

    @model_validator(mode='after')
    def valid_bounds(self):
        if (self.start_inclusive.utcoffset() is None or self.end_exclusive.utcoffset() is None
                or self.start_inclusive >= self.end_exclusive):
            raise ValueError('Expected a non-empty observation window with timezone offsets')
        return self


class Identity(BaseModel):
    kind: Literal['Pod', 'Job', 'CronJob']
    namespace: Text
    name: Text
    uid: Text


class AuditEvidence(BaseModel):
    audit_id: Text
    timestamp: TimeText
    stage: Literal['RequestReceived', 'ResponseStarted', 'ResponseComplete', 'Panic']
    username: Text | None
    attribution: Text
    api_group: str | None
    resource: Text | None
    subresource: Text | None
    namespace: Text | None
    name: Text | None
    verb: Text | None
    outcome: Literal['allowed', 'denied', 'unknown']
    status_code: int | None


class AuditLink(BaseModel):
    audit_id: Text
    stage: Text
    status: Confidence
    reason: Text
    pod: Identity | None = None
    job: Identity | None = None
    cronjob: Identity | None = None

    def workload(self):
        if self.status == 'verified' or (self.pod and self.reason == 'no_controller'):
            return self.cronjob or self.job or self.pod
        return None


class LinkedAudit(BaseModel):
    event: AuditEvidence
    attribution: AuditLink
    counts_as_permission_use: bool


class Opportunity(BaseModel):
    time: TimeText
    run_observed: bool


class Schedule(BaseModel):
    cronjob: Identity
    schedule: str | None
    time_zone: str | None
    suspended_at_capture: bool
    opportunity_status: Text
    scheduled_opportunities: list[Opportunity]


class Run(BaseModel):
    job: Identity
    cronjob: Identity | None
    owner_status: Text
    started_at: TimeText
    scheduled_at: TimeText | None


class Scheduling(BaseModel):
    configuration: Schedule | None
    observed_runs: list[Run]


class ScheduleContext(BaseModel):
    snapshot_captured_at: TimeText
    coverage: Text
    event_attribution: list[AuditLink]


class AuditReplay(BaseModel):
    source: Text
    observation_window: Window
    coverage: dict[str, str | int]
    observed_permission_uses: Count
    denied_requests: Count
    events: list[AuditEvidence]
    schedule_context: ScheduleContext


class FalcoLink(BaseModel):
    status: Confidence
    reason: Text
    pod: Identity | None = None
    workload: Identity | None = None


class FalcoEvidence(BaseModel):
    timestamp: TimeText
    type: Literal['process_exec', 'tcp_connect']
    source: Text
    rule: Text
    namespace: Text | None
    pod_name: Text | None
    container_id: Text | None
    container_name: Text | None
    syscall: Text | None
    process_name: Text | None = None
    destination_ip: Text | None = None
    destination_port: int | None = None
    protocol: Text | None = None
    result: Text | None = None
    missing_fields: list[Text]
    attribution: FalcoLink


class FalcoReplay(BaseModel):
    source: Text
    coverage: dict[str, str | int]
    events: list[FalcoEvidence]


class WorkloadSummary(BaseModel):
    workload: Identity
    service_accounts: list[Text]
    api_permission_uses: Count
    api_denied_requests: Count
    process_observations: Count
    tcp_connect_observations: Count
    scheduling: Scheduling


class WorkloadBaseline(WorkloadSummary):
    audit: list[LinkedAudit] = Field(default_factory=list)
    process: list[FalcoEvidence] = Field(default_factory=list)
    tcp: list[FalcoEvidence] = Field(default_factory=list)


class ReplayReport(BaseModel):
    observation_window: Window
    audit: AuditReplay
    falco: FalcoReplay
    workloads: list[WorkloadSummary]


class Baseline(BaseModel):
    schema_version: Literal[1] = 1
    audit_source: Text
    falco_source: Text
    observation_window: Window
    snapshot_captured_at: TimeText
    snapshot_coverage: Text
    audit_coverage: dict[str, str | int]
    falco_coverage: dict[str, str | int]
    coverage_limits: list[Text]
    observed_permission_uses: Count
    denied_requests: Count
    workloads: list[WorkloadBaseline]
    unattributed_audit: list[LinkedAudit]
    unattributed_falco: list[FalcoEvidence]


def inspect_replay(report: ReplayReport) -> Baseline:
    audit = report.audit
    if audit.observation_window != report.observation_window:
        raise ValueError('Report and audit observation windows differ')
    workloads = {row.workload.uid: WorkloadBaseline(**row.model_dump()) for row in report.workloads}
    if len(workloads) != len(report.workloads):
        raise ValueError('Duplicate workload UID')
    events = {(row.audit_id, row.stage): row for row in audit.events}
    links = {(row.audit_id, row.stage): row for row in audit.schedule_context.event_attribution}
    if (len(events) != len(audit.events) or len(links) != len(audit.schedule_context.event_attribution)
            or events.keys() != links.keys()):
        raise ValueError('Expected one attribution record per audit event and stage')

    def workload_for(identity):
        entry = workloads.get(identity.uid)
        if entry is None or entry.workload != identity:
            raise ValueError('Attribution references an unknown workload')
        return entry

    unattributed_audit = []
    unattributed_falco = []
    for key, event in events.items():
        link = links[key]
        evidence = LinkedAudit(event=event, attribution=link,
                               counts_as_permission_use=counts_as_permission_use(event.model_dump()))
        target = link.workload()
        if link.status == 'verified' and target is None:
            raise ValueError('Verified audit event requires a workload identity')
        (workload_for(target).audit if target else unattributed_audit).append(evidence)

    for event in report.falco.events:
        if event.source != report.falco.source:
            raise ValueError('Falco event source does not match the report')
        if event.attribution.status == 'uncertain':
            unattributed_falco.append(event)
            continue
        if event.attribution.workload is None:
            raise ValueError('Verified Falco event requires a workload identity')
        entry = workload_for(event.attribution.workload)
        (entry.process if event.type == 'process_exec' else entry.tcp).append(event)

    for entry in workloads.values():
        recorded = (entry.api_permission_uses, entry.api_denied_requests,
                    entry.process_observations, entry.tcp_connect_observations)
        computed = (sum(row.counts_as_permission_use for row in entry.audit),
                    sum(row.event.outcome == 'denied' for row in entry.audit),
                    sum(not row.missing_fields for row in entry.process),
                    sum(not row.missing_fields for row in entry.tcp))
        if recorded != computed:
            raise ValueError('Workload counts do not match the evidence')
    all_audit = unattributed_audit + [row for entry in workloads.values() for row in entry.audit]
    if (sum(row.counts_as_permission_use for row in all_audit) != audit.observed_permission_uses
            or sum(row.event.outcome == 'denied' for row in all_audit) != audit.denied_requests):
        raise ValueError('Audit totals do not match the evidence')

    return Baseline(
        audit_source=audit.source, falco_source=report.falco.source,
        observation_window=report.observation_window,
        snapshot_captured_at=audit.schedule_context.snapshot_captured_at,
        snapshot_coverage=audit.schedule_context.coverage,
        audit_coverage=audit.coverage, falco_coverage=report.falco.coverage,
        coverage_limits=[
            'Audit and Falco capture completeness is unknown.',
            'The schedule snapshot can miss deleted Jobs and earlier schedule changes.',
            'Falco coverage is limited to the lab process rule and outbound IPv4 TCP connect rule on port 8080.',
        ],
        observed_permission_uses=audit.observed_permission_uses, denied_requests=audit.denied_requests,
        workloads=list(workloads.values()), unattributed_audit=unattributed_audit,
        unattributed_falco=unattributed_falco,
    )


@router.get('/current', response_model=Baseline | None)
def current_baseline(request: Request):
    if path := configured_path():
        with transaction(path) as db:
            value = get(db, 'baseline', 'current')
        return Baseline.model_validate(value) if value else None
    return getattr(request.app.state, 'runtime_baseline', None)


def store_baseline(request, baseline, db=None):
    if db is not None:
        value = baseline.model_dump(mode='json')
        identifier = sha256(encoded(value).encode()).hexdigest()
        if get(db, 'baseline_history', identifier) is None:
            put(db, 'baseline_history', identifier,
                {'baseline': value, 'stored_at': datetime.now(timezone.utc).isoformat()})
        db.execute("DELETE FROM artifacts WHERE kind='baseline_history' AND seq NOT IN "
                   "(SELECT seq FROM artifacts WHERE kind='baseline_history' ORDER BY seq DESC LIMIT 32)")
        db.execute("DELETE FROM artifacts WHERE kind='baseline' AND id='current'")
        put(db, 'baseline', 'current', value)
    elif path := configured_path():
        with transaction(path) as connection:
            store_baseline(request, baseline, connection)
    else:
        request.app.state.runtime_baseline = baseline


@router.post('/materialize', response_model=Baseline)
async def materialize_baseline(request: Request, snapshot: UploadFile = File(...)):
    from fastapi.concurrency import run_in_threadpool

    from .live_ingest import materialize

    path = configured_path()
    if not path:
        raise HTTPException(status_code=503, detail='Persistent evidence storage is disabled.')
    content = await snapshot.read(MAX_REPORT_BYTES + 1)
    if len(content) > MAX_REPORT_BYTES:
        raise HTTPException(status_code=413, detail='Workload snapshot exceeds the 2 MiB upload limit.')

    def build():
        envelope = Materialization.model_validate_json(content)
        with transaction(path) as db:
            report = materialize(db, envelope.audit_source, envelope.falco_source,
                                 envelope.window.start_inclusive, envelope.window.end_exclusive,
                                 envelope.snapshot)
            baseline = inspect_replay(ReplayReport.model_validate(report))
            store_baseline(request, baseline, db)
            return baseline

    try:
        return await run_in_threadpool(build)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail='Invalid observation window or workload snapshot.') from exc


class Materialization(BaseModel):
    audit_source: Text
    falco_source: Text
    window: Window
    snapshot: dict


def storage_required():
    path = configured_path()
    if not path:
        raise HTTPException(status_code=503, detail='Persistent evidence storage is disabled.')
    return path


@router.get('/history')
def baseline_history():
    with transaction(storage_required()) as db:
        rows = [(identifier, get(db, 'baseline_history', identifier)) for (identifier,) in db.execute(
            "SELECT id FROM artifacts WHERE kind='baseline_history' ORDER BY seq DESC",
        )]
    return {'schema_version': 1, 'baselines': [
        {'id': identifier, 'stored_at': row['stored_at'], 'observation_window': row['baseline']['observation_window'],
         'audit_source': row['baseline']['audit_source'], 'falco_source': row['baseline']['falco_source']}
        for identifier, row in rows
    ]}


@router.get('/history/{identifier}', response_model=Baseline)
def historical_baseline(identifier: str):
    with transaction(storage_required()) as db:
        row = get(db, 'baseline_history', identifier)
    if row is None:
        raise HTTPException(status_code=404, detail='Baseline unavailable or no longer retained.')
    return row['baseline']


@router.get('/deviations')
def deviations(reference: str, observed: str):
    prior, current = (Baseline.model_validate(historical_baseline(key)) for key in (reference, observed))
    a, b = prior.observation_window, current.observation_window
    if ((prior.audit_source, prior.falco_source) != (current.audit_source, current.falco_source)
            or a.end_exclusive > b.start_inclusive
            or a.end_exclusive - a.start_inclusive != b.end_exclusive - b.start_inclusive):
        raise HTTPException(status_code=409, detail='Use ordered, nonoverlapping windows of equal length from the same sources.')
    earlier = {row.workload.uid: row for row in prior.workloads}
    comparisons = []
    counts = ('api_permission_uses', 'api_denied_requests', 'process_observations', 'tcp_connect_observations')
    for row in current.workloads:
        old = earlier.get(row.workload.uid)
        schedule = row.scheduling.configuration
        comparisons.append({
            'workload': row.workload,
            'count_deltas': {key: getattr(row, key) - getattr(old, key) for key in counts}
            if old and old.workload == row.workload else None,
            'nominal_slots_without_retained_run': [slot.time for slot in schedule.scheduled_opportunities
                                                  if not slot.run_observed] if schedule else [],
        })
    return {'schema_version': 1, 'method': 'observed_count_delta', 'reference': reference, 'observed': observed,
            'workloads': comparisons, 'reference_coverage': {'audit': prior.audit_coverage, 'falco': prior.falco_coverage},
            'observed_coverage': {'audit': current.audit_coverage, 'falco': current.falco_coverage},
            'interpretation': 'Observed count differences and nominal slots are bounded by capture and snapshot coverage.'}


@router.post('', response_model=Baseline)
async def import_baseline(request: Request, file: UploadFile = File(...)):
    content = await file.read(MAX_REPORT_BYTES + 1)
    if len(content) > MAX_REPORT_BYTES:
        raise HTTPException(status_code=413, detail='Baseline report exceeds the 2 MiB upload limit')
    try:
        report = ReplayReport.model_validate_json(content)
    except ValidationError as exc:
        raise HTTPException(status_code=422, detail='Expected a normalized Falco baseline JSON report') from exc
    try:
        baseline = inspect_replay(report)
    except ValueError as exc:
        raise HTTPException(status_code=422, detail=str(exc)) from exc
    store_baseline(request, baseline)
    return baseline
