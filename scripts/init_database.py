import os
from datetime import datetime

from werkzeug.security import generate_password_hash

from data.models.models import Base, engine, get_session, Analyst, ExternalIOC


def initialize_schema() -> None:
    Base.metadata.create_all(bind=engine)


ANALYST_SEED_DATA = []


IOC_SEED_DATA = [
    {
        "id": 1,
        "indicator_type": "ip",
        "indicator_value": "185.220.101.45",
        "source": "test_data",
        "severity": "CRITICAL",
        "threat_actor": "APT28",
        "campaign": "Spear Phishing Campaign",
        "retrieved_at": "2026-04-04 05:01:25.018003+01",
        "expires_at": "2026-05-04 05:01:25.01451+01",
        "ioc_metadata": {
            "malware_family": None,
            "populated_at": "2026-04-04T04:01:25.016499+00:00",
        },
    },
    {
        "id": 2,
        "indicator_type": "domain",
        "indicator_value": "updates.legitimatecorp.ru",
        "source": "test_data",
        "severity": "CRITICAL",
        "threat_actor": "APT28",
        "campaign": "",
        "retrieved_at": "2026-04-04 05:01:25.020687+01",
        "expires_at": "2026-05-04 05:01:25.01451+01",
        "ioc_metadata": {
            "malware_family": None,
            "populated_at": "2026-04-04T04:01:25.020104+00:00",
        },
    },
    {
        "id": 3,
        "indicator_type": "ip",
        "indicator_value": "78.142.19.0",
        "source": "test_data",
        "severity": "ERROR",
        "threat_actor": "APT28",
        "campaign": "",
        "retrieved_at": "2026-04-04 05:01:25.0228+01",
        "expires_at": "2026-05-04 05:01:25.01451+01",
        "ioc_metadata": {
            "malware_family": None,
            "populated_at": "2026-04-04T04:01:25.022231+00:00",
        },
    },
    {
        "id": 4,
        "indicator_type": "domain",
        "indicator_value": "secure-updates.windowsdefender.info",
        "source": "test_data",
        "severity": "ERROR",
        "threat_actor": "Lazarus_Group",
        "campaign": "",
        "retrieved_at": "2026-04-04 05:01:25.024745+01",
        "expires_at": "2026-05-04 05:01:25.01451+01",
        "ioc_metadata": {
            "malware_family": None,
            "populated_at": "2026-04-04T04:01:25.024228+00:00",
        },
    },
    {
        "id": 5,
        "indicator_type": "ip",
        "indicator_value": "45.142.120.91",
        "source": "test_data",
        "severity": "CRITICAL",
        "threat_actor": "APT41",
        "campaign": "",
        "retrieved_at": "2026-04-04 05:01:25.026764+01",
        "expires_at": "2026-05-04 05:01:25.01451+01",
        "ioc_metadata": {
            "malware_family": None,
            "populated_at": "2026-04-04T04:01:25.026223+00:00",
        },
    },
    {
        "id": 6,
        "indicator_type": "ip",
        "indicator_value": "103.145.23.156",
        "source": "test_data",
        "severity": "CRITICAL",
        "threat_actor": "Emotet_Operators",
        "campaign": "",
        "retrieved_at": "2026-04-04 05:01:25.028675+01",
        "expires_at": "2026-05-04 05:01:25.01451+01",
        "ioc_metadata": {
            "malware_family": "Emotet",
            "populated_at": "2026-04-04T04:01:25.028159+00:00",
        },
    },
    {
        "id": 7,
        "indicator_type": "domain",
        "indicator_value": "adobe-update-manager.com",
        "source": "test_data",
        "severity": "ERROR",
        "threat_actor": "Turla",
        "campaign": "",
        "retrieved_at": "2026-04-04 05:01:25.030216+01",
        "expires_at": "2026-05-04 05:01:25.01451+01",
        "ioc_metadata": {
            "malware_family": None,
            "populated_at": "2026-04-04T04:01:25.029825+00:00",
        },
    },
    {
        "id": 8,
        "indicator_type": "ip",
        "indicator_value": "162.125.18.14",
        "source": "test_data",
        "severity": "ERROR",
        "threat_actor": "DarkSide",
        "campaign": "",
        "retrieved_at": "2026-04-04 05:01:25.031617+01",
        "expires_at": "2026-05-04 05:01:25.01451+01",
        "ioc_metadata": {
            "malware_family": None,
            "populated_at": "2026-04-04T04:01:25.031226+00:00",
        },
    },
    {
        "id": 9,
        "indicator_type": "domain",
        "indicator_value": "payment-processing-api.dataservices.net",
        "source": "test_data",
        "severity": "CRITICAL",
        "threat_actor": "FIN7",
        "campaign": "",
        "retrieved_at": "2026-04-04 05:01:25.032914+01",
        "expires_at": "2026-05-04 05:01:25.01451+01",
        "ioc_metadata": {
            "malware_family": None,
            "populated_at": "2026-04-04T04:01:25.032535+00:00",
        },
    },
    {
        "id": 10,
        "indicator_type": "ip",
        "indicator_value": "198.211.121.99",
        "source": "test_data",
        "severity": "ERROR",
        "threat_actor": "Carbanak",
        "campaign": "",
        "retrieved_at": "2026-04-04 05:01:25.034481+01",
        "expires_at": "2026-05-04 05:01:25.01451+01",
        "ioc_metadata": {
            "malware_family": None,
            "populated_at": "2026-04-04T04:01:25.033917+00:00",
        },
    },
    {
        "id": 11,
        "indicator_type": "domain",
        "indicator_value": "metrics-us-west.analytics-relay.net",
        "source": "test_data",
        "severity": "CRITICAL",
        "threat_actor": "Wizard_Spider",
        "campaign": "",
        "retrieved_at": "2026-04-04 05:01:25.036037+01",
        "expires_at": "2026-05-04 05:01:25.01451+01",
        "ioc_metadata": {
            "malware_family": None,
            "populated_at": "2026-04-04T04:01:25.035719+00:00",
        },
    },
]


def parse_datetime(value: str | None) -> datetime | None:
    if value is None:
        return None
    return datetime.fromisoformat(value)


def upsert_analysts() -> int:
    session = get_session()
    upserted_count = 0
    try:
        for row in ANALYST_SEED_DATA:
            analyst = session.query(Analyst).filter_by(id=row["id"]).first()
            if analyst is None:
                analyst = session.query(Analyst).filter_by(email=row["email"]).first()

            if analyst is None:
                analyst = Analyst(id=row["id"])
                session.add(analyst)

            analyst.id = row["id"]
            analyst.name = row["name"]
            analyst.email = row["email"]
            analyst.role = row["role"]
            analyst.active = row["active"]
            analyst.notification_threshold = row["notification_threshold"]
            analyst.created_at = parse_datetime(row["created_at"])
            analyst.updated_at = parse_datetime(row["updated_at"])
            analyst.password_hash = row["password_hash"]
            analyst.last_login = parse_datetime(row["last_login"])
            analyst.must_change_password = row["must_change_password"]
            upserted_count += 1

        session.commit()
        return upserted_count
    finally:
        session.close()

def bootstrap_admin() -> bool:
    email = os.getenv("DEFAULT_ADMIN_EMAIL", "").strip()
    password = os.getenv("DEFAULT_ADMIN_PASSWORD", "")
    name = os.getenv("DEFAULT_ADMIN_NAME", "").strip() or "Admin"

    if not email or not password:
        return False

    session = get_session()
    try:
        if session.query(Analyst).count() > 0:
            return False

        if len(password) < 12:
            print("[init_database] DEFAULT_ADMIN_PASSWORD is shorter than 12 characters; admin NOT created")
            return False

        session.add(
            Analyst(
                name=name,
                email=email,
                role="admin",
                active=True,
                password_hash=generate_password_hash(password),
                must_change_password=True,
                notification_threshold="medium",
            )
        )
        session.commit()
        print(f"[init_database] Created first admin account: {email}")
        return True
    finally:
        session.close()

def upsert_external_iocs() -> int:
    session = get_session()
    upserted_count = 0
    try:
        for row in IOC_SEED_DATA:
            ioc = session.query(ExternalIOC).filter_by(id=row["id"]).first()
            if ioc is None:
                ioc = (
                    session.query(ExternalIOC)
                    .filter_by(indicator_value=row["indicator_value"])
                    .first()
                )

            if ioc is None:
                ioc = ExternalIOC(id=row["id"])
                session.add(ioc)

            ioc.id = row["id"]
            ioc.indicator_type = row["indicator_type"]
            ioc.indicator_value = row["indicator_value"]
            ioc.source = row["source"]
            ioc.severity = row["severity"]
            ioc.threat_actor = row["threat_actor"]
            ioc.campaign = row["campaign"]
            ioc.retrieved_at = parse_datetime(row["retrieved_at"])
            ioc.expires_at = parse_datetime(row["expires_at"])
            ioc.ioc_metadata = row["ioc_metadata"]
            upserted_count += 1

        session.commit()
        return upserted_count
    finally:
        session.close()


def main() -> None:
    initialize_schema()
    bootstrap_admin()

    if os.getenv("SKIP_DB_SEED", "false").lower() in {"1", "true", "yes"}:
        print("[init_database] SKIP_DB_SEED enabled; skipping seed data")
        print("[init_database] Schema initialization complete")
        return

    analysts_count = upsert_analysts()
    iocs_count = upsert_external_iocs()
    print(f"[init_database] Seeded analysts rows: {analysts_count}")
    print(f"[init_database] Seeded external_iocs rows: {iocs_count}")
    print("[init_database] Schema initialization complete")


if __name__ == "__main__":
    main()
