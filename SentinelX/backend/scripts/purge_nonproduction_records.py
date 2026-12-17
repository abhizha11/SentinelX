"""Remove explicitly synthetic rows and the known unit-test agent fixture."""
from __future__ import annotations

import json

from sqlalchemy import and_, delete, or_, select

from app.main import Agent, Alert, AuditRecord, Event, IngestBatch, Note, SessionLocal


def main() -> None:
    with SessionLocal.begin() as session:
        events = session.scalars(
            select(Event).where(
                or_(
                    Event.source_type.like("synthetic%"),
                    and_(Event.source_type == "agent_linux", Event.hostname == "unit-test-host"),
                )
            )
        ).all()
        event_ids = {event.id for event in events}

        affected_alert_ids = []
        for alert in session.scalars(select(Alert)).all():
            try:
                evidence_ids = set(json.loads(alert.evidence_ids))
            except (TypeError, json.JSONDecodeError):
                continue
            if event_ids.intersection(evidence_ids):
                affected_alert_ids.append(alert.id)

        test_agents = session.scalars(
            select(Agent).where(Agent.hostname == "unit-test-host", Agent.operating_system == "linux")
        ).all()
        test_agent_ids = [agent.id for agent in test_agents]

        if affected_alert_ids:
            session.execute(delete(Note).where(Note.alert_id.in_(affected_alert_ids)))
            session.execute(delete(Alert).where(Alert.id.in_(affected_alert_ids)))
        if event_ids:
            session.execute(delete(Event).where(Event.id.in_(event_ids)))
        if test_agent_ids:
            batch_count = session.execute(
                delete(IngestBatch).where(IngestBatch.agent_id.in_(test_agent_ids))
            ).rowcount or 0
            session.execute(delete(Agent).where(Agent.id.in_(test_agent_ids)))
        else:
            batch_count = 0

        session.add(
            AuditRecord(
                actor="local-maintenance",
                action="nonproduction_event_cleanup",
                target="synthetic and unit-test-host records",
                outcome=f"deleted_events={len(event_ids)}; deleted_alerts={len(affected_alert_ids)}; deleted_test_agents={len(test_agent_ids)}; deleted_batches={batch_count}",
            )
        )

    print(
        f"Deleted {len(event_ids)} synthetic/test events, {len(affected_alert_ids)} dependent alerts, "
        f"{len(test_agent_ids)} unit-test agents, and {batch_count} test batches."
    )


if __name__ == "__main__":
    main()
