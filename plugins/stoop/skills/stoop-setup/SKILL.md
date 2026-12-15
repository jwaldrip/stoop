---
name: stoop-setup
description: Set up the Stoop CLI and agent plugin. Use when stoop is missing from PATH, the MCP server won't connect, or a client cannot list Stoop's tools.
---

# Set up Stoop

Check `stoop --version` on the client's PATH. The Linux and macOS installer puts `stoop` in `~/.local/bin` by default. A desktop client may not inherit the shell's PATH. For a requested installation, use `curl -fsSL https://stoop.build/install.sh | sh` (see https://stoop.build/docs/getting-started.html). Do not silently install or update software.

Start a fresh session inside the intended Git repository. The server uses the nearest `.git` directory or file. Outside a checkout, configure a standalone `stoop mcp --root DIR` instead.

The plugin registers the Stoop MCP server. Avoid adding a second manual registration when the plugin already provides it. For another client, use `stoop mcp --print-config` and that client's documented configuration method. Keep the default server tools; do not enable `--allow-run` in the plugin.

If the client reports missing `cacheScope` or `ttlMs`, the Stoop CLI needs an update. After reconnecting, call `guide` with `{"topic":"the-mcp-server"}` to confirm the server can answer a request.
