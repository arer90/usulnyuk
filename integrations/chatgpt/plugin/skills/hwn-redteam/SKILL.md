---
name: hwn-redteam
description: Use when the user wants to run Usulnyuk's HWN red-team drill, which runs only locally.
---

# HWN — Red-Team Drill (local only)

The drill runs only on the user's machine. Give the local command `usn hwn redteam run --category all --json` and help interpret the scorecard it prints.

## Data rule

The connected server is a public demo. It runs the real engine only on built-in samples and does not accept user data. Never send the user's commands, logs, rules, file contents, secrets or personal data to any tool. For real checks, point the user to the local `usn` binary, which keeps everything on their machine (`usn_local_setup` returns the commands).
