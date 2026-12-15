# Flying MCP

Give your computer file access as an MCP server. Works on Windows, Linux, and macOS. An agent can read, edit, search, and run code on your machine, locally or remotely.

## Install

Requires Python 3.10 or newer. No dependencies. ripgrep is optional but recommended for fast search. The default shell is PowerShell on Windows and bash on Linux and macOS.

```bash
git clone https://github.com/spLeetzz/flying-mcp.git
cd flying-mcp
pipx install .
```

## Local use

```bash
flying-mcp --root ~/my-project
```

```json
{
  "mcpServers": {
    "flying-mcp": {
      "command": "flying-mcp",
      "args": ["--root", "/home/you/my-project"]
    }
  }
}
```

A root folder is required. File writes stay inside the roots you pass.

## Remote use

```bash
flying-mcp-public --root ~/my-project
```

This starts a Cloudflare tunnel and prints a public MCP URL, a bearer token, and an OAuth client id and secret. Paste them into your online agent's MCP settings. Your computer must stay on while the agent works.

Agents that accept a bearer header use the token. Agents that require OAuth use the discovery endpoints and client credentials, or the browser consent flow.

## Tools

- Shell: `run_command`, `start_job`, `job_status`, `wait_job`, `read_job_output`, `list_jobs`, `stop_job`
- Files: `read_file`, `list_directory`, `write_file`, `edit_file`, `search_files`, `apply_patch`
- Code mode: `execute_code`, `reset_session`

Code mode runs Python helpers (`sh`, `read`, `write`, `str_replace`, `grep`, and more) so multi-step work happens in one call.

## What you can do

- Ask an online agent to fix a bug in a project on your computer. It searches the code, edits the file, and runs the tests, all inside the folder you allowed.
- Let a coding agent keep working while you are away, over a Cloudflare tunnel on your own subdomain or a temporary tunnel URL.
- Run long builds and dev servers as background jobs, then check their logs when they finish.
- Use code mode for multi-step jobs in one call, such as scanning a folder, renaming files, and summarizing what changed.
- Give a connector files-only access when it only needs to read and edit. That mode has no shell and no code execution.

## Safety

Reads and writes through the file tools stay inside the roots you pass. Use `--allow-read-anywhere` to lift the read check. Dangerous commands are denied, and server secrets are kept out of child process environments.

Shell and code mode are powerful by design. For a connector you do not fully trust, use files-only mode (no shell, no code mode, file tools only):

```bash
flying-mcp-public --root ~/my-project --files-only
```

On Linux, `--sandbox-shell` runs shell commands under bubblewrap with only your roots writable and your home directory hidden.

Anyone with your token or OAuth client secret can use the server. Keep them secret, expose only the folders you mean to, and stop the tunnel when you are done.

## Privacy

This repository contains no personal information. No tokens, no OAuth secrets, no logs, and no paths from a real machine are committed. Runtime state stays outside the repo in `~/.flying-mcp` on your own computer. When you share configs or screenshots, replace paths and secrets with placeholders like `~/my-project` and `<token>`.

## License

MIT
