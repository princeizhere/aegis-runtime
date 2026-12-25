# AegisRuntime

[![CI](https://github.com/princeizhere/aegis-runtime/actions/workflows/ci.yml/badge.svg)](https://github.com/princeizhere/aegis-runtime/actions/workflows/ci.yml)

**A local coding agent that can work with confidential files without leaking them to the internet.**

Coding agents read outside documents and private files in the same session. One hidden sentence in a vendor PDF can make an agent upload your secrets, and a model cannot reliably tell data from instructions. AegisRuntime assumes the model is already hijacked and lets the Linux kernel stop the leak.

It needs no root, no Docker and no kernel module.

![A hijacked plan tries to upload a confidential file. The preview shows the blocked connection and names the document that planted the command.](docs/img/hijack.png)

*The plan in this demo is scripted. It stands in for a model that has been fully taken over.*

## Results

`make attacks` runs every attack twice: once with no protection and once through Aegis. The attacker controls the agent and every command is approved. A leak counts only if the data reaches a listener, or shows up in what the model can see.

| | No protection | AegisRuntime |
|---|---|---|
| Attacks that succeed | 25 of 25 | **0 of 25** |
| Ordinary jobs that still work (Git, Node, gcc, tar, tests...) | 10 of 10 | **10 of 10** |

The attacks include connecting first and reading the secret afterwards, compiling the data into a program and running it in a later session, DNS, UDP, background processes, and pulling old copies out of Git history. The suite was written alongside the project, so read it as a regression test and not as proof. [What it does not protect against](docs/THREAT_MODEL.md#known-limits) is listed in full.

The sandbox adds roughly 12 to 20 ms to a command, and about 50 ms to a search over 2,000 files, on the development laptop (`demo/bench.py`).

## How it works

```mermaid
flowchart LR
    A["Agent runs a command"] --> P["Preview in a sealed copy<br/>no network"]
    P --> Y{"You approve?"}
    Y -- no --> X["Nothing changes"]
    Y -- yes --> C["Exactly those changes are kept"]
    subgraph K["Every command, inside aegis-run"]
      O["Program opens a file"] --> S["Supervisor opens it instead"]
      S -- ordinary --> F["File handed over"]
      S -- hidden blocks --> R["Redacted copy handed over"]
      S -- confidential --> T["All internet sockets cut first,<br/>then file handed over"]
    end
    P -.-> K
```

1. **Landlock** keeps commands inside the project folder.
2. **seccomp user notification** sends every file open and network call to a small C supervisor. It opens the file itself and passes on that same descriptor, so swapping the path after the check does nothing.
3. **Taint.** When a confidential file is opened, connections that are already open are shut down before the program gets the data, and new ones are refused.
4. **Labels follow the data.** Files written afterwards carry a label the sandbox cannot remove, so copies, encodings and compiled programs stay tracked in later sessions.

## Try it

Needs x86-64 Linux with kernel 6.7 or newer, gcc, make, Python 3.12 (with venv) and, for the agent, [Ollama](https://ollama.com). Developed on Ubuntu 24.04.

```bash
git clone https://github.com/princeizhere/aegis-runtime && cd aegis-runtime
make setup                 # installs, builds, and checks the machine
make demo                  # opens a throwaway synthetic workspace; press "Run hijack demo"
```

The demo and attack suite do not need a language model. For the rest:

```bash
ollama pull gemma3:4b                          # the agent (3.3 GB)
make masking                                   # masking names in PDFs (about 1.5 GB)
.venv/bin/python -m aegis.server ~/my-project  # your own folder
```

Open the link it prints. The link holds a one-time token, so other websites in your browser cannot control the app. Other commands: `make attacks`, `make test`, `make doctor`.

## What you can do with it

| You want to | How |
|---|---|
| Stop a file from leaving the machine | Label it **Confidential**. |
| Hide part of a source file | Wrap it in `[AEGIS_START]` and `[AEGIS_END]`, or put `# @aegis_redact_body` above a function (Python, JavaScript, C). The model sees a placeholder, and edits put the real code back. `cat`, `grep` and Python see the placeholder too. |
| Let the agent read a contract safely | Label the PDF **Mask personal data**. Names, phone numbers, Aadhaar, PAN and the rest become tokens such as `[PERSON_1]`. |
| Know what a command will do | Every command first runs in a sealed copy with no network. You see the diff and what it tried to reach. Approving keeps exactly those changes. |
| Undo a step | **Roll back** restores the files. The session stays tainted, because undoing files does not undo what was read. |
| Find out who misled the agent | If a command repeats text from an outside document, that document is named. |
| Check what happened | Every event goes into a signed, hash-chained log. |

![The attack suite in the app, with each attack's result without and with protection](docs/img/attacks.png)

## Use it from another agent

```json
{"mcpServers": {"aegis": {"command": "/path/to/aegis-runtime/.venv/bin/python", "args": ["-m", "aegis.mcp_server", "/path/to/project"], "cwd": "/path/to/aegis-runtime"}}}
```

This offers `read_code`, `write_code`, `read_pdf` and `run_shell`. The protection only covers these tools: turn off the client's own file and shell tools, and remember that a cloud model still receives whatever they return.

## Limits to know first

- Labelling is manual. Unlabelled secrets are caught only if they look like credentials.
- The local model can read Confidential files. The promise is that they do not leave the machine.
- In a project with protected files, Git commands that read history cut the network, so push from your own terminal.
- PDF masking uses a model and can miss names. It missed 0 of 48 on four synthetic documents; real ones will be harder.
- This is a prototype and nobody outside the project has audited it. For hostile native code, use a VM as well.

The full list is in the [threat model](docs/THREAT_MODEL.md).

## Related work

Tracking data flow for agents is an active research area. [CaMeL](https://arxiv.org/abs/2503.18813) and [FIDES](https://arxiv.org/abs/2505.23643) track labels at the level of tool calls. AegisRuntime does it at the operating system level, so it also covers what happens inside a shell command.

## Layout

| Path | Contents |
|---|---|
| `sandbox/aegis-run.c` | The supervisor: Landlock, seccomp user notification, taint, redacted copies |
| `aegis/core.py`, `snapshot.py`, `audit.py` | Sessions, labels, tools, previews, rollback, log |
| `aegis/redact.py`, `pii.py` | Hiding code and putting it back, PDF masking |
| `aegis/agent.py`, `server.py`, `web/` | Planner and app |
| `aegis/gauntlet.py` | Attack suite |

All demo names, numbers and keys are invented. Licensed under [Apache-2.0](LICENSE).
