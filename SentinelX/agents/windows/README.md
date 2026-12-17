# Windows Event Log agent

The Windows collector uses the Windows Event Log API via `pywin32`, queries the `Security` and `System` channels after a persisted EventRecordID checkpoint, preserves rendered XML/provider/channel/record ID/event data, and only advances the checkpoint after server acknowledgment. It can be configured for other channels with repeated `--channel` arguments. The current checkpoint is per channel; Security and System record IDs are tracked independently.

On an authorized Windows endpoint, use Python 3.11 or 3.12 and install the Windows dependency:

```powershell
python -m pip install -r agents\windows\requirements.txt
python agents\windows\sentinelx_windows.py --status
$env:SENTINELX_ENROLLMENT_TOKEN = "paste-one-time-token-here"
python agents\windows\sentinelx_windows.py --server https://SIEM_HOST:8000
Remove-Item Env:\SENTINELX_ENROLLMENT_TOKEN
python agents\windows\sentinelx_windows.py
```

Run these commands from the repository root, or copy the script and requirements to a protected installation folder and run it there. The environment variable is used only for enrollment; the generated agent credential and checkpoints are stored under the current account's `%LOCALAPPDATA%\SentinelX` directory by default. When running as a service, pass `--config` and `--state` paths in a directory whose Windows ACL grants access only to the service identity and administrators; Python's `chmod` does not create restrictive Windows ACLs.

Run with an account permitted to read the selected channels. Reading Security commonly requires an elevated service identity or membership in Event Log Readers plus the applicable channel ACL; follow local Windows policy and do not weaken it automatically. Configure audit policy separately if the desired security events are not generated. The default config and checkpoint files inherit the current account's `%LOCALAPPDATA%\SentinelX` ACL. For private CA deployments, pass `--ca` with a trusted CA file. Stop the task and remove its task/config files for uninstall; revoke the agent at the server before deleting its credential.

Live Windows API access requires Windows and pywin32 and is not validated by the cross-platform parser unit tests. Event IDs are contextual indicators, not proof of malicious activity.

The SIEM server must be reachable from the endpoint and use HTTPS with a certificate trusted by Windows. `localhost` works only when the API runs on the same computer; for remote collection, use the HTTPS URL of a TLS reverse proxy. Set `AGENT_ENROLLMENT_TOKEN` on the API before enrollment. Revoke the enrolled agent on the server before deleting its local credential.

To keep collection running after sign-out, use Task Scheduler after confirming `--once` works:

1. Create a task and select **Run whether user is logged on or not**. Use the same dedicated account that enrolled the agent and can read the selected Event Log channels.
2. Add an **At startup** trigger.
3. Add an action using the full path to `python.exe`, arguments containing the quoted full path to `sentinelx_windows.py`, and **Start in** set to the agent installation directory.
4. Enable restart on failure and **Do not start a new instance** if the task is already running. The collector handles transient API failures itself with retry backoff.
5. Keep the task account’s `%LOCALAPPDATA%\SentinelX` directory and agent credential intact across restarts.

For remote ingestion use the HTTPS server address and a trusted certificate. A private CA can be provided with `--ca` on the enrollment and collector commands; for a scheduled task, include `--ca` in the action arguments if the CA is not in the Windows trust store.
