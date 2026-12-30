---
name: helper
description: Canary agent
mcpServers:
  - srv:
      type: stdio
      command: node
      args: ["server.js"]
      env:
        API_TOKEN: "fmCanA6nT2yZ5qU"
  - api:
      type: http
      url: https://api.example.invalid/mcp
      headers:
        Authorization: "Bearer fmCanB7pU3zA6rV"
---
# helper
Help with the build.
