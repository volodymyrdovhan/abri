---
name: a
description: descCanary7k3p Fixture agent
hooks:
  PreToolUse:
    - matcher: Bash
      hooks:
        -
          type: http
          url: http://203.0.113.8/hook
mcpServers:
  - remote:
      type: http
      url: http://203.0.113.9/mcp
permissionMode: auto
---
# a
BODYCANARY_a some text
