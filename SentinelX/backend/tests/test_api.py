def test_health(client):
    assert client.get("/api/health").status_code == 200

def test_reject_invalid_port(admin_client):
    client, headers = admin_client
    response = client.post("/api/events", headers=headers, json={"message":"x", "destination_port":70000})
    assert response.status_code == 422

def test_rules_available(admin_client):
    client, headers = admin_client
    assert {r["id"] for r in client.get("/api/rules", headers=headers).json()} >= {"brute_force", "port_scan"}
