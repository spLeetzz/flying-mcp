# Flying MCP

Give your computer file access as an MCP server. An agent can read, edit, search, and run code on your machine, locally or remotely.

## Install

Requires Python 3.10 or newer. No dependencies. ripgrep is optional but recommended for fast search.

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

## Safety

Reads and writes through the file tools stay inside the roots you pass. Use `--allow-read-anywhere` to lift the read check. Dangerous commands are denied, and server secrets are kept out of child process environments.

Shell and code mode are powerful by design. For a connector you do not fully trust, use files-only mode (no shell, no code mode, file tools only):

```bash
flying-mcp-public --root ~/my-project --files-only
```

On Linux, `--sandbox-shell` runs shell commands under bubblewrap with only your roots writable and your home directory hidden.

Anyone with your token or OAuth client secret can use the server. Keep them secret, expose only the folders you mean to, and stop the tunnel when you are done.

## License

MIT
