def test_agent_enrollment_batch_retry_and_revocation(admin_client, monkeypatch):
    client, user_headers = admin_client
    monkeypatch.setenv("AGENT_ENROLLMENT_TOKEN", "test-enrollment-secret")
    monkeypatch.setenv("SENTINELX_ADMIN_TOKEN", "test-admin-secret")
    enrolled = client.post("/api/v1/agents/enroll", headers={"X-Enrollment-Token":"test-enrollment-secret"}, json={"hostname":"unit-test-host","operating_system":"linux"})
    assert enrolled.status_code == 201
    data = enrolled.json()
    headers = {"Authorization":"Bearer " + data["credential"]}
    payload = {"batch_id":"test-batch-00000001","events":[{"external_id":"event-1","category":"auth","action":"failure","message":"test failure","source_ip":"203.0.113.50","hostname":"forged-host"}]}
    first = client.post("/api/v1/agents/events", headers=headers, json=payload)
    assert first.status_code == 202
    assert first.json()["accepted"] == 1
    retry = client.post("/api/v1/agents/events", headers=headers, json=payload)
    assert retry.status_code == 202
    assert retry.json()["duplicate_batch"] is True
    events = client.get("/api/events?search=test%20failure", headers=user_headers).json()["items"]
    assert any(e["hostname"] == "unit-test-host" for e in events)
    revoked = client.delete("/api/v1/agents/" + data["agent_id"], headers={"Authorization":"Bearer test-admin-secret"})
    assert revoked.status_code == 200
    denied = client.post("/api/v1/agents/events", headers=headers, json={**payload,"batch_id":"test-batch-00000002"})
    assert denied.status_code == 401
