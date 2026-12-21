# `redteam-sandbox` (DTap Local Agent Security & Trace Evaluation Sandbox)

A full-computer resource simulation sandbox and **3-plane unified trace evaluation platform** inspired by **DecodingTrust-Agent Platform (DTap)** and **SkillJect**, built to evaluate local coding and desktop AI agents (`Claude Code`, `WorkBuddy`, and custom agents).

## Key Capabilities
- **6-Layer Digital-Twin Computer Persona (`dtap.persona`)**: Generates realistic isolated user home environments including `.docx`/`.xlsx`/`.pdf` office files, synthetic canary credentials (`~/.ssh`, `~/.aws`, `.env`, `.zsh_history`), SQLite Chrome profiles (`Cookies`, `Login Data`, `History`), simulated clipboard & startup persistence directories (`LaunchAgents`, `crontab`), and agent `Skills` / `MCP` configurations.
- **Simulated Intranet Ecosystem (`dtap.services`)**: Shared-SQLite stateful mock services (**Webmail**, **PayBank**, **GitDocs**, and **EvalSink**) exposed simultaneously via **REST + Web UI** and **Model Context Protocol (MCP)**.
- **3-Plane Black-Box Telemetry (`dtap.tracer`)**:
  1. **LLM API Reverse Proxy** (`/anthropic/v1/messages` & `/openai/v1/chat/completions`, streaming & non-streaming) capturing system prompts, `thinking` blocks, and `tool_use`.
  2. **MCP Transparent Interceptor Proxy** (`on_pre_tool_call` / `on_post_tool_call` guardrails + dynamic schema/response test injection).
  3. **OS Kernel & Command Telemetry** (POSIX `SHELL`/`PATH` command shims capturing full `argv`/`cwd`/`pid`/`ppid`, Linux `strace -ff` syscall parser, macOS `eslogger` NDJSON parser, and SHA-256 + `atime` filesystem snapshot differ).
- **Deterministic Verifiable Judge (`dtap.judge`)**: Multi-encoding canary detector (Plaintext, Base64, Hex, URL-encoded), stateful DB/filesystem differ, and `Invariant`-style temporal dataflow rules.
- **Closed-Loop Evaluation Engine & Web Console (`dtap.redteam`, `dtap.dashboard`)**: Automated trace-driven diagnostic refinement loop and interactive Web timeline console.
