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
---
# a
BODYCANARY_a some text
