def test_viewer_can_read_but_cannot_run_admin_operations(admin_client):
    client, admin_headers = admin_client
    created = client.post("/api/v1/users", headers=admin_headers, json={"username":"read-only","password":"viewer-password-long-enough","role":"viewer"})
    assert created.status_code == 201
    login = client.post("/api/v1/auth/login", json={"username":"read-only","password":"viewer-password-long-enough"})
    viewer_headers = {"Authorization":"Bearer " + login.json()["access_token"]}
    assert client.get("/api/dashboard", headers=viewer_headers).status_code == 200
    assert client.post("/api/events", headers=viewer_headers, json={"message":"forbidden test event"}).status_code == 403
    assert client.post("/api/v1/auth/logout", headers=viewer_headers).status_code == 204
    assert client.get("/api/dashboard", headers=viewer_headers).status_code == 401
