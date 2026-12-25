# Threat model

**Assumed:** the model is fully controlled by an attacker, and the user approves every command without reading it.
**Trusted:** the Linux kernel, the user's account, the Aegis app and supervisor, the local Ollama server.

## What is enforced, and by what

| Promise | Mechanism |
|---|---|
| After a labelled file is opened, no internet traffic leaves the sandbox | The supervisor opens files for the program. On a labelled file it first shuts down every existing internet socket, then hands over the descriptor. New sockets are refused. |
| The file that was checked is the file the program gets | The supervisor passes its own opened descriptor (`SECCOMP_IOCTL_NOTIF_ADDFD`), so swapping a path or link after the check has no effect. |
| Copies stay tracked | Everything written by a tainted session, or written earlier in the same command, gets a label the sandbox cannot change. Reading it, or running it, taints the next session. |
| Protected code is not shown to the model by the file tools or by programs reading the file | Programs receive a redacted in-memory copy. |
| Files outside the project cannot be read or changed | Landlock, applied to the supervisor as well. |
| Host services cannot be reached | Unix sockets, this machine's own addresses, shared memory, message queues, ptrace and signals to outside processes are refused. |
| Unknown cases fail closed | Killing the supervisor, unreadable folders, unparseable markers, a missing masking model: all refuse instead of continuing. |

## Known limits

1. **The local model still sees confidential files** that carry only the Confidential label. The promise is that the data does not leave the machine, so remote models are refused in the app.
2. **Labelling is manual.** Unlabelled secrets are only caught if they match the credential scanner.
3. **Approving "Run with real protected code" is a trust decision.** Printed lines are removed from the output, but a hostile program can encode them. The network is off, so they reach the local model and no further.
4. **Git history holds old copies of everything.** Once a project has held a labelled file or a hidden block, reading its Git objects taints the session, and this is remembered even if the file or its label is later removed. So `git status`, `git log` and `git commit` still work, but they cut the network for the rest of the session, and the agent cannot push. Push from your own terminal. Old protected code printed by Git is removed from the output, but an encoded form of it can reach the local model. If the protected files were deleted before Aegis first opened the project, it cannot know they existed: label something in the project, or the history is treated as ordinary.
5. **Low-bandwidth channels remain:** file names, file sizes and timing are not labelled.
6. **Metadata is visible.** The sandbox can see that outside files exist, can change permissions on the user's own files, and can list process names and command lines. Landlock does not cover these.
7. **A clean session can send unlabelled files anywhere,** including to other devices on the local network and to Docker containers. Before taint there is no domain allowlist.
8. **`execve` of a labelled program is checked by name.** A swap during that check is caught at the program's next supervised call, but a program that inherited an open connection could write to it first. This needs a deliberately racing, multi-threaded attack.
9. **Approved changes run later with your rights**, for example Git hooks or a `Makefile`. Previews show them; read them.
10. **Masking is a model plus rules, so it can miss names.** On four synthetic 50-page documents it missed 0 of 48 names and 0 of 20 numbers and emails (`demo/pii_eval.py`). Those pages have repetitive filler and simple two-part English-script names; real contracts will be harder. A single name at the start of a sentence can be skipped by stage 1 if nothing else on the page looks new. Indian-language text is untested. Scanned PDFs without text are refused.
11. **The audit log detects edits by someone without the key.** The key sits on the same machine, so the account owner could rebuild the log. Sending the latest hash to another system would close this.
12. **Kernel bugs** are out of scope. For hostile native code, run this inside a VM.
13. **Files over 2 MB are not redacted piece by piece.** If a large file holds a marker or a credential, all of it is withheld. Very large binaries are not scanned.
14. **Git refuses files with hidden blocks inside the sandbox.** Otherwise it would commit the placeholder in place of your code. Commit those files yourself.
15. **A command may start 1,000 processes and write files up to 512 MB.** Beyond that it fails.
16. x86-64 only. Programs that listen on a port, or need `io_uring`, shared memory (Python's `multiprocessing` pools and locks) or a `/tmp` path other than `$TMPDIR`, do not work inside.

## Design choices

| Choice | Why |
|---|---|
| Landlock, seccomp and content-addressed checkpoints, not namespaces and OverlayFS | Ubuntu 24.04 blocks unprivileged namespaces, so those would need root |
| No filtered network access after taint | Scrubbing text cannot stop encoded data, so it would break the main promise |
| `@aegis_redact_body` is a comment, not a decorator | A decorator would crash the program unless it was defined |
| GLiNER2 for finding names | It runs locally, and its Apache-2.0 licence allows commercial use |
| No weaker "no network" label | Anything weaker than Confidential could be bypassed by copying the file |
