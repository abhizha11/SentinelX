import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

import app.main as main

@pytest.fixture(autouse=True)
def isolated_database(tmp_path, monkeypatch):
    # FTS availability belongs to the main engine; this fixture uses a fresh SQLite database.
    monkeypatch.setattr(main, "EVENT_SEARCH_FTS_AVAILABLE", False)
    engine = create_engine(f"sqlite:///{tmp_path / 'test.db'}", connect_args={"check_same_thread":False})
    monkeypatch.setattr(main, "engine", engine)
    factory = sessionmaker(bind=engine, expire_on_commit=False)
    monkeypatch.setattr(main, "SessionLocal", factory)
    main.Base.metadata.create_all(engine)
    with factory() as session:
        for row in main.DEFAULT_RULES:
            session.add(main.Rule(id=row[0],name=row[1],description=row[2],severity=row[3],threshold=row[4],window_minutes=row[5]))
        session.commit()
    monkeypatch.setenv("SENTINELX_BOOTSTRAP_TOKEN", "unit-test-bootstrap-secret")
    main.LOGIN_FAILURES.clear()
    yield
    engine.dispose()

@pytest.fixture
def client():
    with TestClient(main.app) as c:
        yield c

@pytest.fixture
def admin_client(client):
    created = client.post("/api/v1/auth/bootstrap", headers={"X-Setup-Token":"unit-test-bootstrap-secret"}, json={"username":"test-admin","password":"correct-horse-battery-staple"})
    assert created.status_code == 201, created.text
    logged = client.post("/api/v1/auth/login", json={"username":"test-admin","password":"correct-horse-battery-staple"})
    assert logged.status_code == 200, logged.text
    return client, {"Authorization":"Bearer " + logged.json()["access_token"]}
