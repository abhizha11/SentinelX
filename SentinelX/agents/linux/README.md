# Linux agent

The collector reads readable `/var/log/auth.log`, `/var/log/secure`, `/var/log/syslog`, and `/var/log/messages` files plus numeric rotated siblings. When `journalctl` is installed and accessible it also reads structured journal JSON using a persisted journal cursor. It records per-file device/inode and byte offsets, detects truncation/replacement, sends at most 100 events per batch, and commits checkpoints only after an acknowledged upload. A failed upload is retried with bounded exponential delay; the unchanged checkpoint ensures the bounded next batch is retried. The only subprocess is a fixed-argument `journalctl` invocation; log fields are never executed.

Install on a supported Linux host with Python 3.11+: copy `sentinelx_linux.py` to a dedicated service account's application directory. Give that account read access to the required log files using the host's existing log-reader group or ACL. Do not change audit policy or permissions automatically. Protect the config and checkpoint directories; the credential file is written mode 0600 where supported.

```sh
python3 sentinelx_linux.py --status
export SENTINELX_ENROLLMENT_TOKEN='paste-one-time-token-here'
python3 sentinelx_linux.py --server https://SIEM_HOST:8000
unset SENTINELX_ENROLLMENT_TOKEN
python3 sentinelx_linux.py --once
python3 sentinelx_linux.py
```

Run the collector from its installed directory so the script and its Python runtime remain available. Enrollment stores `agent.json` (including its credential) in `~/.config/sentinelx/`; continuous collection stores checkpoints under `~/.local/state/sentinelx/`. Keep both directories restricted to the collector account. The enrollment token is read from the process environment and is not written to the agent config.

Use a trusted CA. For a lab with a private CA, pass `--ca /path/to/lab-ca.pem` at enrollment and every run. Plain HTTP enrollment is only accepted for localhost. The central server must have `AGENT_ENROLLMENT_TOKEN` set before enrollment. Server TLS termination/reverse proxy configuration is an operator responsibility; the API does not create certificates.

For a systemd deployment, the repository includes [sentinelx-agent.service](sentinelx-agent.service). A basic install is:

```sh
sudo useradd --system --home-dir /var/lib/sentinelx-agent --create-home --shell /usr/sbin/nologin sentinelx
sudo install -d -o root -g root -m 0755 /opt/sentinelx-agent
sudo install -o root -g root -m 0755 sentinelx_linux.py /opt/sentinelx-agent/sentinelx_linux.py
sudo -u sentinelx --preserve-env=SENTINELX_ENROLLMENT_TOKEN /usr/bin/python3 /opt/sentinelx-agent/sentinelx_linux.py --server https://SIEM_HOST:8000
sudo install -m 0644 sentinelx-agent.service /etc/systemd/system/sentinelx-agent.service
sudo systemctl daemon-reload
sudo systemctl enable --now sentinelx-agent
sudo systemctl status sentinelx-agent
```

Set `SENTINELX_ENROLLMENT_TOKEN` in the enrolling shell first. The enrollment command writes config and checkpoints under the service account's home directory. Local auth logs may require membership in `adm` or `systemd-journal` depending on distribution; grant only the read access your policy allows. `--status` reports configured file readability. Use `--no-journal` to disable optional journal collection. The unit restarts after failures and limits writes to the agent's persistent home directory.

The server must be reachable from the endpoint and use HTTPS with a certificate trusted by the host. `localhost` works only when the API runs on the same computer; for remote collection, put the API behind a TLS reverse proxy and enroll using that HTTPS address. Set `AGENT_ENROLLMENT_TOKEN` on the API before enrolling, and revoke the agent on the server before removing its local credential.
