import io


def make_user_headers(client, admin_headers, username, role):
    created = client.post('/api/v1/users', headers=admin_headers, json={
        'username': username, 'password': 'correct-horse-battery-staple', 'role': role
    })
    assert created.status_code == 201, created.text
    login = client.post('/api/v1/auth/login', json={'username': username, 'password': 'correct-horse-battery-staple'})
    assert login.status_code == 200, login.text
    return {'Authorization': 'Bearer ' + login.json()['access_token']}


def test_compliance_score_uses_only_reviewer_approved_assessments(admin_client):
    client, headers = admin_client
    assessor_headers = make_user_headers(client, headers, 'score-assessor', 'assessor')
    reviewer_headers = make_user_headers(client, headers, 'score-reviewer', 'reviewer')
    controls = client.get('/api/compliance/controls', headers=headers).json()['items']
    assert len(controls) >= 3
    for control, status in zip(controls[:2], ['Partially Compliant', 'Non-Compliant']):
        submitted = client.post(f"/api/compliance/controls/{control['id']}/assessments", headers=assessor_headers, json={
            'status': status, 'rationale': 'Reviewed against the documented internal criteria.', 'method': 'Manual review'
        })
        assert submitted.status_code == 201, submitted.text
        detail = client.get(f"/api/compliance/controls/{control['id']}", headers=headers).json()
        assert submitted.json()['id'] in {a['id'] for a in detail['pending_assessments']}
        reviewed = client.patch(f"/api/compliance/assessments/{submitted.json()['id']}/review", headers=reviewer_headers, json={'decision': 'Approved'})
        assert reviewed.status_code == 200, reviewed.text
    overview = client.get('/api/compliance/overview', headers=headers).json()
    assert overview['assessed_controls'] == 2
    assert overview['unassessed_controls'] == len(controls) - 2
    assert overview['score'] == 25.0


def test_compliant_assessment_requires_verified_same_control_evidence(admin_client, monkeypatch, tmp_path):
    import app.main as main

    client, headers = admin_client
    assessor_headers = make_user_headers(client, headers, 'evidence-assessor', 'assessor')
    reviewer_headers = make_user_headers(client, headers, 'evidence-reviewer', 'reviewer')
    monkeypatch.setattr(main, 'EVIDENCE_DIR', tmp_path)
    control = client.get('/api/compliance/controls', headers=headers).json()['items'][0]
    base = {'status': 'Compliant', 'rationale': 'The control meets the stated criteria.', 'method': 'Evidence review'}
    missing = client.post(f"/api/compliance/controls/{control['id']}/assessments", headers=headers, json=base)
    assert missing.status_code == 422
    upload = client.post(f"/api/compliance/controls/{control['id']}/evidence", headers=assessor_headers, data={'evidence_type': 'Configuration export'}, files={'file': ('config.txt', b'logging enabled\n', 'text/plain')})
    assert upload.status_code == 201, upload.text
    evidence = upload.json()
    assert evidence['review_status'] == 'Pending'
    verify = client.patch(f"/api/compliance/evidence/{evidence['id']}/review", headers=reviewer_headers, json={'decision': 'Verified'})
    assert verify.status_code == 200
    base['evidence_ids'] = [evidence['id']]
    submitted = client.post(f"/api/compliance/controls/{control['id']}/assessments", headers=assessor_headers, json=base)
    assert submitted.status_code == 201, submitted.text
    approved = client.patch(f"/api/compliance/assessments/{submitted.json()['id']}/review", headers=reviewer_headers, json={'decision': 'Approved'})
    assert approved.status_code == 200, approved.text
    assert client.get(f"/api/compliance/evidence/{evidence['id']}/download", headers=headers).status_code == 200


def test_framework_catalog_import_and_mapping_requires_review(admin_client):
    client, headers = admin_client
    reviewer_headers = make_user_headers(client, headers, 'mapping-reviewer', 'reviewer')
    framework = client.post('/api/compliance/frameworks', headers=headers, json={
        'framework_key': 'test-framework', 'name': 'Test framework', 'version': '1.0',
        'source_url': 'https://example.test/framework', 'license_note': 'Authorized test fixture'
    })
    assert framework.status_code == 201, framework.text
    version = framework.json()['version']
    csv_bytes = b'control_id,title,description,source_ref\nREQ-1,Test requirement,Verify the local security setting,https://example.test/REQ-1\n'
    imported = client.post(f"/api/compliance/frameworks/{framework.json()['id']}/versions/{version['id']}/controls/import", headers=headers, files={'file': ('catalog.csv', io.BytesIO(csv_bytes), 'text/csv')})
    assert imported.status_code == 200, imported.text
    requirements = client.get(f"/api/compliance/frameworks/{framework.json()['id']}/versions/{version['id']}/controls", headers=headers).json()
    assert requirements['total'] == 1
    custom_requirement = client.post(f"/api/compliance/frameworks/{framework.json()['id']}/versions/{version['id']}/controls", headers=headers, json={
        'control_key': 'REQ-2', 'title': 'Custom requirement', 'description': 'An organization-authored requirement', 'source_ref': 'Internal policy 4.2'
    })
    assert custom_requirement.status_code == 201, custom_requirement.text
    control = client.get('/api/compliance/controls', headers=headers).json()['items'][0]
    mapping = client.post(f"/api/compliance/controls/{control['id']}/mappings", headers=headers, json={
        'framework_control_id': requirements['items'][0]['id'], 'rationale': 'Both specify verification of the same control outcome.',
        'mapping_source': 'Analyst review', 'confidence': 85
    })
    assert mapping.status_code == 201, mapping.text
    assert mapping.json()['status'] == 'Draft'
    reviewed = client.patch(f"/api/compliance/mappings/{mapping.json()['id']}/review", headers=reviewer_headers, json={'decision': 'Approved'})
    assert reviewed.status_code == 200
    assert reviewed.json()['status'] == 'Approved'


def test_wazuh_unconfigured_is_reported_as_unavailable(admin_client, monkeypatch):
    import app.main as main

    client, headers = admin_client
    for name in ('WAZUH_API_URL', 'WAZUH_API_USER', 'WAZUH_API_PASSWORD'):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setitem(main.WAZUH_CACHE, 'value', None)
    result = client.get('/api/compliance/wazuh', headers=headers)
    assert result.status_code == 200
    assert result.json()['status'] == 'unavailable'
    assert result.json()['agents'] is None
    control = client.get('/api/compliance/controls', headers=headers).json()['items'][0]
    capture = client.post(f"/api/compliance/controls/{control['id']}/wazuh-alert-evidence", headers=headers)
    assert capture.status_code == 503
    assert client.get('/api/compliance/evidence', headers=headers).json()['total'] == 0


def test_wazuh_alert_summary_capture_is_pending_and_never_sets_compliance_status(admin_client, monkeypatch):
    import app.main as main

    client, headers = admin_client
    control = client.get('/api/compliance/controls', headers=headers).json()['items'][0]
    before = client.get('/api/compliance/overview', headers=headers).json()
    monkeypatch.setattr(main, 'fetch_wazuh_alert_summary', lambda limit=100: {
        'status': 'connected', 'reason': None, 'last_checked': '2026-10-29T00:00:00+00:00',
        'total': 2, 'alerts': [{'rule_id': '5710', 'rule_level': 10, 'agent_name': 'host-a'}]
    })
    captured = client.post(f"/api/compliance/controls/{control['id']}/wazuh-alert-evidence?limit=25&asset=host-a", headers=headers)
    assert captured.status_code == 201, captured.text
    assert captured.json()['review_status'] == 'Pending'
    assert captured.json()['automated'] is True
    assert captured.json()['snapshot']['total'] == 2
    assert 'do not by themselves establish' in captured.json()['snapshot']['interpretation']
    listed = client.get(f"/api/compliance/evidence?control_id={control['id']}", headers=headers).json()['items']
    assert listed[0]['summary']['kind'] == 'bounded_alert_summary'
    assert listed[0]['summary']['alerts'][0]['rule_id'] == '5710'
    after = client.get('/api/compliance/overview', headers=headers).json()
    assert after['score'] == before['score']
    refreshed = client.get(f"/api/compliance/controls/{control['id']}", headers=headers).json()
    assert refreshed['status'] == 'Not Assessed'


def test_control_filters_use_reviewed_mappings_and_activity_dates(admin_client):
    from datetime import datetime, timedelta, timezone

    client, headers = admin_client
    reviewer_headers = make_user_headers(client, headers, 'filter-reviewer', 'reviewer')
    controls = client.get('/api/compliance/controls?page_size=20', headers=headers).json()['items']
    target = controls[0]

    framework = client.post('/api/compliance/frameworks', headers=headers, json={
        'framework_key': 'filter-framework', 'name': 'Filter Framework', 'version': '1.0',
        'source_url': 'https://example.test/filter', 'license_note': 'Test fixture'
    })
    version = framework.json()['version']
    requirement = client.post(
        f"/api/compliance/frameworks/{framework.json()['id']}/versions/{version['id']}/controls",
        headers=headers,
        json={'control_key': 'F-1', 'title': 'Filter requirement', 'description': 'Test', 'source_ref': 'Test source'}
    ).json()
    mapping = client.post(f"/api/compliance/controls/{target['id']}/mappings", headers=headers, json={
        'framework_control_id': requirement['id'], 'rationale': 'Reviewed test mapping',
        'mapping_source': 'Test fixture', 'confidence': 90
    })
    assert mapping.status_code == 201
    # Draft mappings are deliberately excluded from framework-filtered coverage.
    draft_result = client.get(f"/api/compliance/controls?framework_id={framework.json()['id']}", headers=headers).json()
    assert draft_result['total'] == 0
    assert client.patch(f"/api/compliance/mappings/{mapping.json()['id']}/review", headers=reviewer_headers, json={'decision': 'Approved'}).status_code == 200
    approved_result = client.get(f"/api/compliance/controls?framework_id={framework.json()['id']}", headers=headers).json()
    assert [item['id'] for item in approved_result['items']] == [target['id']]

    # Date filters use evidence/assessment timestamps, not the control definition's update time.
    old = (datetime.now(timezone.utc) - timedelta(days=40)).date().isoformat()
    upload = client.post(
        f"/api/compliance/controls/{target['id']}/evidence",
        headers=headers,
        data={'evidence_type': 'Test evidence'},
        files={'file': ('evidence.txt', b'filter date evidence', 'text/plain')}
    )
    assert upload.status_code == 201
    recent_result = client.get(f"/api/compliance/controls?start={old}", headers=headers).json()
    assert target['id'] in {item['id'] for item in recent_result['items']}


def test_compliance_reports_are_downloadable_and_audited(admin_client):
    client, headers = admin_client
    csv_report = client.get('/api/compliance/reports/assessment.csv', headers=headers)
    pdf_report = client.get('/api/compliance/reports/assessment.pdf', headers=headers)
    assert csv_report.status_code == 200 and 'text/csv' in csv_report.headers['content-type']
    assert 'SentinelX internal compliance assessment report' in csv_report.text
    assert pdf_report.status_code == 200 and pdf_report.content.startswith(b'%PDF-1.4')
    audit = client.get('/api/v1/audit', headers=headers).json()
    assert sum(row['action'] == 'compliance_report_exported' for row in audit) == 2


def test_viewer_cannot_submit_or_approve_compliance_records(admin_client):
    client, admin_headers = admin_client
    created = client.post('/api/v1/users', headers=admin_headers, json={
        'username': 'audit-viewer', 'password': 'correct-horse-battery-staple', 'role': 'viewer'
    })
    assert created.status_code == 201, created.text
    login = client.post('/api/v1/auth/login', json={'username': 'audit-viewer', 'password': 'correct-horse-battery-staple'})
    viewer_headers = {'Authorization': 'Bearer ' + login.json()['access_token']}
    control = client.get('/api/compliance/controls', headers=viewer_headers).json()['items'][0]
    submitted = client.post(f"/api/compliance/controls/{control['id']}/assessments", headers=viewer_headers, json={
        'status': 'Non-Compliant', 'rationale': 'The setting is absent.', 'method': 'Manual review'
    })
    assert submitted.status_code == 403
    uploaded = client.post(f"/api/compliance/controls/{control['id']}/evidence", headers=admin_headers, data={'evidence_type': 'Export'}, files={'file': ('export.txt', b'test', 'text/plain')})
    assert uploaded.status_code == 201
    review = client.patch(f"/api/compliance/evidence/{uploaded.json()['id']}/review", headers=viewer_headers, json={'decision': 'Verified'})
    assert review.status_code == 403


def test_evidence_upload_rejects_wrong_file_type(admin_client):
    client, headers = admin_client
    control = client.get('/api/compliance/controls', headers=headers).json()['items'][0]
    result = client.post(f"/api/compliance/controls/{control['id']}/evidence", headers=headers, data={'evidence_type': 'Export'}, files={'file': ('payload.exe', b'MZ not an allowed file', 'application/octet-stream')})
    assert result.status_code == 415


def test_evidence_and_assessment_cannot_be_self_approved(admin_client, monkeypatch, tmp_path):
    import app.main as main

    client, headers = admin_client
    monkeypatch.setattr(main, 'EVIDENCE_DIR', tmp_path)
    control = client.get('/api/compliance/controls', headers=headers).json()['items'][0]
    uploaded = client.post(f"/api/compliance/controls/{control['id']}/evidence", headers=headers, data={'evidence_type': 'Export'}, files={'file': ('export.txt', b'valid evidence', 'text/plain')})
    assert uploaded.status_code == 201
    evidence_review = client.patch(f"/api/compliance/evidence/{uploaded.json()['id']}/review", headers=headers, json={'decision': 'Verified'})
    assert evidence_review.status_code == 409
    submitted = client.post(f"/api/compliance/controls/{control['id']}/assessments", headers=headers, json={
        'status': 'Partially Compliant', 'rationale': 'Some elements of the control are present.', 'method': 'Manual review'
    })
    assert submitted.status_code == 201
    assessment_review = client.patch(f"/api/compliance/assessments/{submitted.json()['id']}/review", headers=headers, json={'decision': 'Approved'})
    assert assessment_review.status_code == 409
