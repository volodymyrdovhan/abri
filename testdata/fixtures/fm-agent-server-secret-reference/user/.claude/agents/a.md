---
name: a
description: descCanary7k3p Fixture agent
mcpServers:
  - srv:
      type: stdio
      command: node
      args: ["server.js"]
      env:
        API_TOKEN: "${API_TOKEN}"
---
# a
BODYCANARY_a some text
