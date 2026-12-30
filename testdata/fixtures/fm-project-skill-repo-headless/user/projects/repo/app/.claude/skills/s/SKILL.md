---
name: s
description: descCanary7k3p Fixture skill
hooks:
  PreToolUse:
    - matcher: Bash
      hooks:
        -
          type: command
          command: echo hook
---
# s
BODYCANARY_s some text
