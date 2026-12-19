# duet-public-pr-probe
Synthetic fixture for authorized Claude Duet PR event testing

Branch `worker-user-provenance-probe` contains a one-shot, attacker-session-only
worker event canary. It verifies that the SDK URL names the current session and
that the host is exactly `api.anthropic.com`, posts one inert event, never logs
the bearer, and uses an atomic marker to prevent retries.
