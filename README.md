# Boîte noire

Boîte noire records the activity of Linux machines with eBPF (processes, commands, network connections, file accesses), consolidates it on a server and displays it in a web interface: which machine talks to which machine, then, for a given machine and time range, everything that was collected.

The idea comes from [clifr](https://github.com/jlruedab/clifr), which keeps its data on each machine. Boîte noire is a separate program, written without reusing its code.

```
machine A ─ bn-agent ─┐
machine B ─ bn-agent ─┼─ HTTPS ─▶ bn-server (SQLite) ─▶ browser
machine C ─ bn-agent ─┘
```

## Why "Boîte noire"?

*Boîte noire* is French for "black box", the everyday name for an aircraft's flight recorder. A flight recorder runs quietly throughout every flight, and when something goes wrong, investigators use it to work out what happened, second by second. This project does the same for Linux machines: it records in the background, so that after an incident you can go back to the exact moment and see what ran, who launched it, what it connected to and which files it changed. The recording is also sent to a separate server, so what has already been sent is still there if the machine itself is lost.

## What you can do

- [See who talks to whom](#the-map) on a map of your machines and of external addresses.
- [Zoom in on a machine](#zooming-in-on-a-machine) and a time range, down to the second.
- [Trace the history of a process](#process-details): what launched it, what it launched, who it talked to.
- [Find out who touched a file](#file-accesses): created, modified, renamed, deleted, or read if it is sensitive.
- [Search across all machines](#search) for a command, a user, an address or a name.
- [Put a name on external addresses](#dns-names) using DNS.
- [Spot suspicious behaviour](#detection-with-sigma) with Sigma rules.
- [Have a local AI draft a rule](#ai-rule-drafting) from a suspicious event.
- [Block an attack in the kernel](#ebpf-protections) from the event that revealed it, and undo it just as easily.

To try it, go to [Installation](#installation). The agent and the server can run on the same machine.

The screenshots below show demonstration data: the machines, the addresses and the incident are made up.

### The map

![The map: six machines, their links and the external addresses](docs/screenshots/map.png)

Arrows point from client to server, and their thickness reflects traffic volume. A dashed red line marks a link on which every connection failed. Clicking a machine or a link shows its details, with ports and programs; double-clicking a machine opens it.

The time range is selected at the top of every page: from 15 minutes to 7 days, or two exact dates. It is part of the page URL, as are the filters: copy the URL to show a colleague what you are seeing.

### Zooming in on a machine

![A machine page: load, programs launched, connections, then the process list](docs/screenshots/machine.png)

The charts show the load, the programs launched and the connections opened. Drag the mouse across a spike to zoom in on it: the lists below (processes and commands, connections, listening ports) follow the time range.

### Process details

![Process details: command, user, parents and connections](docs/screenshots/process.png)

Clicking a row opens the process: its full command line, its user and the user who opened the session, even through `sudo`, its result, the whole chain of its parents, its children and its connections. "Show the machine at that time" shows what was happening around it.

### File accesses

![The Files tab of a machine, and the details of a malicious program with the files it touched](docs/screenshots/files.png)

The "Files" tab lists what was created, modified, renamed or deleted, and the reads of sensitive files such as `/etc/shadow` or SSH keys, with the program and the user. The process details show the files it touched. See [what is recorded and how to configure it](#file-access-collection).

### Search

![Searching for a word in the commands of all machines](docs/screenshots/search.png)

The "Search" page queries all machines at once, in processes and commands, in connections or in files.

### DNS names

External addresses are shown with their DNS name on the map, in the lists and in the process details. A name that nothing confirms is flagged as such. See [what these names are worth and how to disable the lookup](#dns-names-of-external-addresses).

### Detection with Sigma

![The result of five Sigma rules run against a machine](docs/screenshots/sigma.png)

Import [Sigma](https://sigmahq.io) rules, your own or the community's, and run them against the machine and time range of your choice. They examine what has already been collected, so they also cover the past. See [the instructions and the supported rules](#sigma-rules).

### AI rule drafting

![A draft Sigma rule, checked and ready to be corrected or saved](docs/screenshots/ai-rule.png)

From the details of a process or of one of its connections, a button asks your own model, served by llama.cpp, for a Sigma rule. The server checks that the rule matches the source event and counts what else it matches; you correct it, then save it. Without a configured model, the button is not displayed. See [the settings and the limitations](#having-an-ai-draft-a-rule).

### Blocking with eBPF

From the details of a process, of one of its connections or of a file access, a button asks the same model for an eBPF protection: a small program that makes the kernel of the machine refuse this operation from now on. You review it, then apply it for an hour, a day, a week or for good. The "Protections" tab of the machine shows what is in force, what it refused, and removes it. See [the settings and the limitations](#ebpf-protections).

## What is collected

| | |
|---|---|
| Processes | every launch and every exit, even after a few milliseconds: full command line, user, user of the original session (through `sudo`), parent, systemd service or container, exit code, signal, out-of-memory kill |
| TCP connections | both directions, with the program, the duration, the bytes, and failures (refused, timed out) |
| UDP traffic | per pair of addresses and ports, with the program and the bytes |
| Files | creations, opens for writing, renames, deletions, and reads of sensitive files: path, program, user ([details and settings](#file-access-collection)) |
| Listening ports | sampled every minute |
| Load | machine CPU and memory, every 10 seconds |

Neither file contents nor network payloads are collected, and reads of ordinary files are not recorded by default.

Recognisable passwords and tokens in command lines (`--password=…`, `TOKEN=…`, `mysql -p…`, `https://name:secret@…`) are replaced with `***` on the machine, before anything is sent. This filter recognises common forms, not all of them: treat the database as sensitive data.

## Installation

You need Go, `git` and `make` to build, nothing else. On Ubuntu 26.04:

```sh
sudo apt install golang-go git make
```

The project builds with Go 1.27.5. If your version is older (1.21 at least), the `go` command downloads the right one by itself on the first build, into your home directory; this requires Internet access.

Both programs are static and can be copied as they are: only one machine needs Go.

```sh
make            # bin/bn-server and bin/bn-agent, for x86-64
make arm64      # bin/arm64/…
```

### Server

```sh
sudo install bin/bn-server /usr/local/bin/
sudo useradd --system --home /var/lib/boitenoire --shell /usr/sbin/nologin boitenoire
sudo install -m 644 deploy/bn-server.service /etc/systemd/system/
sudo systemctl enable --now bn-server
sudo journalctl -u bn-server      # the web interface password, shown only once
```

The interface is at `https://SERVER:8443`. The certificate is self-signed: the browser warns about it on the first visit. To use another one, or to change other settings, create `/etc/boitenoire/server.conf`:

```sh
BN_LISTEN=:8443
# retention, 30 days by default
BN_KEEP=720h
# your certificate
BN_TLS_CERT=/path/to/cert.pem
BN_TLS_KEY=/path/to/key.pem
# do not look up DNS names (see below)
BN_DNS=0
# model that drafts Sigma rules (see below)
BN_AI_URL=http://127.0.0.1:8080
BN_AI_MODEL=qwen
```

A comment must be on its own line: placed after a value, it would become part of it. Restart `bn-server` after every change.

To change the password: `sudo -u boitenoire bn-server passwd`, then type it and finish with Enter and Ctrl-D.

### Each machine

On the server, register the machine. The command prints the configuration file of its agent, with a token that belongs to it alone:

```sh
sudo -u boitenoire bn-server agent add web01
```

On the machine, paste this text into `/etc/boitenoire/agent.conf` (check that the server address is reachable), then:

```sh
sudo chmod 600 /etc/boitenoire/agent.conf
sudo install bin/bn-agent /usr/local/bin/
sudo install -m 644 deploy/bn-agent.service /etc/systemd/system/
sudo systemctl enable --now bn-agent
```

`bn-server agent token NAME` replaces a token, `bn-server agent remove NAME` deletes a machine and its data.

### Upgrading

In the repository directory, the server first:

```sh
git pull && make &&
sudo install bin/bn-server /usr/local/bin/ &&
sudo systemctl restart bn-server &&
bn-server -version && git describe --tags --always
```

The last two lines printed must be identical. If a step fails, the following ones are not run and the old server keeps running: read the error, then try again.

Then the agent, on each machine (copy `bin/bn-agent` to it if it does not have the repository):

```sh
sudo install bin/bn-agent /usr/local/bin/ &&
sudo systemctl restart bn-agent
```

Then reload the web interface if it was left open.

Data and settings are kept. While the server restarts, the agents spool their batches. An old agent keeps working with a new server, without what it cannot collect yet.

## File access collection

A machine opens thousands of files per minute, mostly libraries. The agent therefore filters in the kernel and only keeps:

- **modifications**: file created, opened for writing, renamed or deleted, link created, kernel setting written in `/proc/sys`;
- **reads of sensitive files**: `/etc/shadow` and related files, `sudoers`, SSH host keys and personal keys, `authorized_keys`, `/etc/ssl/private`, AWS, Kubernetes, Git and `.netrc` credentials, Boîte noire configuration.

Each row gives the path, the program and the user, never the contents. To change what is recorded, add to `/etc/boitenoire/agent.conf`, then restart `bn-agent`:

```sh
# 0: no accesses; 1: the filtering above (default); all: all reads as well
BN_FILES=1
# additional reads to track; without the "+", this list replaces the built-in one
BN_FILES_READ=+/srv/secrets/*:/home/*/.config/gh/hosts.yml
# not to be recorded; a trailing "/" covers the whole directory, including subdirectories
BN_FILES_IGNORE=/home/*/.cache/:/srv/build/
```

`*` stands for all or part of a name, without crossing a `/`. In `BN_FILES_READ`, the file name or the name of its directory must be written without `*`. The built-in list is in [`internal/agent/files.go`](internal/agent/files.go).

Good to know:

- **"Written" means opened for writing.** A file already open before the agent started, or kept open for hours, does not show up on every write.
- **Repetitions are merged**: a program that reopens the same file makes one row per 5-minute slice, with the number of times.
- **Bursts are grouped**: within a slice, beyond 100 files in a directory or 1,000 for a single process, further files are counted per directory, without their names. `/etc` and sensitive files are always listed by name.
- **A denied access is not reported**: only successful ones are.
- Permission or ownership changes and directory creations are not collected.
- In a container, the path is the one the container sees.
- What systemd and udev constantly rewrite for their own use in `/run` is discarded, as is the Boîte noire database when `bn-server` is what opens it.
- Allow about 160 bytes per row in the database. `BN_FILES=all` can produce dozens of times more rows.

## DNS names of external addresses

The server looks up the DNS name (reverse lookup) of every address that does not belong to a monitored machine, and displays it with the address on the map, in the connection lists and in the process details. The name can also be searched for. The agent is not involved.

- **It is not always the name of the site.** Reverse DNS gives the name chosen by the owner of the address: often that of the hosting provider (`….compute.amazonaws.com`), sometimes nothing at all.
- **"Unconfirmed"**: the published name does not resolve back to the address. This is common and often harmless, but anyone can give their address someone else's name: do not trust it.
- **Nothing waits for DNS.** Names are looked up in the background and appear a few seconds after the address. An address that is still active is checked again every day; the last known name is displayed, even for a past time range.
- **Privacy.** The DNS server used by the machine that runs `bn-server` sees the addresses contacted by all your machines, and the owner of an address can see that its name was looked up. To make no lookups, set `BN_DNS=0` in `/etc/boitenoire/server.conf` and restart `bn-server`.
- The server's `/etc/hosts` is read first: you can name your router or your printer there.

## Sigma rules

[Sigma](https://sigmahq.io) is a detection rule format shared by the community. The "Sigma rules" page of the interface imports rules on the server, then runs them against the machine and time range of your choice.

1. **Import**: `.yml` files, or a `.zip` archive containing them, for example those [published by SigmaHQ](https://github.com/SigmaHQ/sigma/releases/latest). Rules written for a system other than Linux are skipped. Importing a rule again updates it, unless you have edited it in the interface: your version is then kept. To go back to the version in the file, delete the rule and import it again.
2. **Run**: all applicable rules, those kept by the filter, or a single one. Nothing is launched on the machine: the rules examine what the server has already received from it.
3. **Read**: the rules that matched something, most severe first, with the events involved.
4. **Edit**: open a rule, imported or created here, and click "Edit". While you type, the server checks that it is valid and counts what it matches on the selected machine and time range. Any rule can also be downloaded as `.yml`.

| Rule source | Examined against |
|---|---|
| `process_creation` | programs present during the time range: `Image`, `CommandLine`, `User`, `ProcessId`, and the same for the parent |
| `network_connection` | connections present during the time range: `Image`, `User`, `ProcessId`, `Protocol`, `Initiated`, source and destination addresses and ports |
| `file_event`, `file_change`, `file_rename`, `file_delete` | file accesses in the time range: `TargetFilename`, `SourceFilename` (rename), `Image`, `CommandLine`, `User`, `ProcessId`. `file_event` covers creations, writes and renames |
| `file_access` | writes and tracked reads; always "Partial", since ordinary reads are not recorded |
| `auditd` | program launches (`type: EXECVE`, `a0`, `a1`…) and file accesses (`type: PATH`, `name`, `nametype`) |

A rule that requires something else (logs, remote DNS name, current directory…) is marked "Not applicable", with the reason. If it can still match without the missing field, it is marked "Partial". Of SigmaHQ's 249 Linux rules as of 22 December 2026, 177 were applicable before file collection was added, 5 of them partially; those about files come on top.

Good to know:

- A rule that looks for a password in a command may match nothing: the agent has replaced it with `***`.
- If a process runs several programs in a row without changing its PID (`exec`), only the last one is known.
- Correlation rules, aggregations (`| count()`, `timeframe`) and regular expressions with `(?=…)` are not supported.
- The result of a run stays displayed until the next run or until the page is reloaded; it is not saved.
- Allow about 13 seconds for 300,000 programs and 177 rules.

### Having an AI draft a rule

A language model served by [llama.cpp](https://github.com/ggml-org/llama.cpp) can draft a rule from an event. In `/etc/boitenoire/server.conf`:

```sh
BN_AI_URL=http://127.0.0.1:8080
BN_AI_MODEL=qwen
```

| | |
|---|---|
| `BN_AI_URL` | URL of `llama-server`. Without it, the AI is absent from the interface and everything else works as before |
| `BN_AI_MODEL` | model name, sent to llama.cpp and recorded in the rules |
| `BN_AI_KEY` | key, if `llama-server` is started with `--api-key`. In that case, protect the file: `sudo chmod 600 /etc/boitenoire/server.conf` |
| `BN_AI_TIMEOUT` | time allowed for the model, `10m` by default |

1. Open the details of a process and click "Generate a Sigma rule", or "Generate" next to one of its connections.
2. Review the draft and correct it. On every change, the server checks that the rule is valid and that it matches the source event, then counts what else it matches on the machine, during the displayed time range.
3. "Save rule" adds it to the "Sigma rules" page, marked "Created here". You can still edit it afterwards.

Good to know:

- **Always review.** The model can be wrong about the severity, the ATT&CK technique or what is suspicious, and a command line written by an attacker can try to influence it. It only proposes text: nothing is run or saved without you.
- **What is sent to the model**: the event, its parent, up to three other ancestors, the service, and the DNS name of the remote address. With a model on another machine, this data travels over the network, in clear text if the URL starts with `http://`.
- **Duration**: a few seconds with a GPU, several minutes without. One draft at a time: starting another one stops the previous one. Provide at least 8,192 tokens of context (`llama-server -c 8192`).
- A plain `fork`, with no program of its own, cannot be used as a starting point: Sigma rules only see launches.

## eBPF protections

A protection is a small eBPF program, attached to the security hooks of the kernel (LSM). It can refuse a program launch, the opening of a file, an outbound connection or an inbound TCP connection. Nobody is forced to accept them: each machine decides.

**On the server**, configure [the model](#having-an-ai-draft-a-rule), and install the compiler:

```sh
sudo apt install clang libbpf-dev
```

**On each machine** that accepts protections, add to `/etc/boitenoire/agent.conf`, then restart `bn-agent`:

```sh
BN_PROTECT=1
```

Its kernel must have the BPF LSM: `cat /sys/kernel/security/lsm` must list `bpf`. Otherwise, add `bpf` to the `lsm=` kernel parameter and reboot. The agent does not need the compiler.

1. Open the details of a process and click "Generate an eBPF protection", or "Block" next to one of its connections or files.
2. Review the program and correct it. On every change, the server compiles it, and says how often what it names was used on the machine during the displayed time range: what is used a lot is risky to block.
3. Choose a duration, one hour by default, and click "Apply". The agent picks the protection up within a few seconds.
4. The "Protections" tab of the machine shows its state, the number of refusals and its code. "Remove" lifts it within a few seconds.

The program only says what to refuse; [`protect.bpf.h`](internal/protect/protect.bpf.h) provides the rest:

```c
BLOCK_EXEC(program)
{
	// A shell launched by the web server.
	if (path_is(program, "/usr/bin/dash") && current_is("/usr/sbin/nginx"))
		return DENY;
	return ALLOW;
}
```

| | |
|---|---|
| `BLOCK_EXEC(program)`, `BLOCK_OPEN(file)` | `path_is`, `path_under` (a directory, ending with `/`), `name_is`, `for_writing` |
| `BLOCK_CONNECT(remote)`, `BLOCK_ACCEPT(remote)` | `remote_is(remote, IP4(192, 0, 2, 7))`, `IP6(…)`, `remote_port`, `local_port` |
| all but `BLOCK_ACCEPT` | `current_is`, `current_under`: the program that acts, or that launches another; `uid()` |

Good to know:

- **Always review.** A protection that is too broad can make a machine unusable: blocking a shell for everyone, for instance. Keep the default duration until you are sure.
- **If a machine no longer responds properly**, remove the protection from the interface: the agent and PID 1 are never blocked. Stopping `bn-agent`, or rebooting without it, also lifts everything.
- **Protections live with the agent.** They disappear when it stops, and come back when it restarts, even if the server is unreachable, unless they have expired. Setting `BN_PROTECT=0` forgets them.
- **What is already running continues**: a program already launched, a file already open, a connection already established.
- **It is a targeted response, not a wall.** A program copied elsewhere has another path, an attacker can change address, and `root` can stop the agent.
- Paths are compared after resolving symbolic links: `/usr/bin/dash`, not `/bin/sh`. In a container, the path is the one the container sees.
- For a script, `path_is` sees the script, then its interpreter.
- Deletions and renames of files, and inbound UDP, cannot be blocked.
- An operation that is refused is counted in the "Protections" tab. It does not appear in the lists of programs and files.
- Ended protections remain listed until the end of the retention period.

## Uninstalling

### Agent

On the machine to be removed:

```sh
sudo systemctl disable --now bn-agent
sudo rm /etc/systemd/system/bn-agent.service /usr/local/bin/bn-agent /etc/boitenoire/agent.conf
sudo rm -r /var/lib/boitenoire-agent        # data not sent yet
sudo rmdir --ignore-fail-on-non-empty /etc/boitenoire
sudo systemctl daemon-reload
```

The eBPF probes and protections go away with the program; there is no need to reboot.

What the machine has already sent stays on the server and is deleted at the end of the retention period. To remove the machine from the interface and delete its data immediately, run on the server:

```sh
sudo -u boitenoire bn-server agent remove web01
```

### Server

Uninstall the agents first, otherwise they keep collecting and filling their on-disk spool.

```sh
sudo systemctl disable --now bn-server
sudo rm /etc/systemd/system/bn-server.service /usr/local/bin/bn-server
sudo rm -f /etc/boitenoire/server.conf
sudo rmdir --ignore-fail-on-non-empty /etc/boitenoire
sudo systemctl daemon-reload
```

The database, the certificate and the password remain. **The following command permanently deletes everything that was collected, for all machines**; do not run it if you intend to reinstall the server:

```sh
sudo rm -r /var/lib/boitenoire
sudo userdel boitenoire
```

If the agent and the server are on the same machine, each part only removes its own files: you can remove one and keep the other.

## Kernels

The agent requires Linux 5.8 or later with BTF, which should cover Debian 11, Ubuntu 22.04, RHEL 9 and their successors. It has been tested on Ubuntu 26.04 (7.0), 24.04 (6.8) and 22.04 (5.15); file collection, on 7.0 and 5.15; [protections](#ebpf-protections), on 7.0 only. RHEL 8 (4.18) is not supported.

Some stripped-down kernels, such as Ubuntu's `linux-kvm`, lack ftrace. The agent works on them, without UDP or the program of inbound connections; the interface says so on the machine page.

## When something goes down

- **The server is unreachable**: the agent keeps its batches in `/var/lib/boitenoire-agent` (512 MB at most, the oldest are dropped first) and sends them again in order. A batch received twice is counted only once.
- **The agent stops**: what was in progress is marked "end unknown", then picked up again on restart if it is still there. What started and ended while it was stopped is lost.
- **The machine produces too many events**: those that overflow the kernel buffer are counted, and the interface shows it.

## Security

- Agents require the certificate whose fingerprint they hold and refuse plain HTTP except to the local machine.
- A token only allows sending, and fetching the protections of its own machine. It is bound to the first machine that uses it.
- The server gives no orders to a machine, except the eBPF protections if the machine accepts them (`BN_PROTECT=1`). Whoever controls the server, or its password, can then block programs, files and connections there, but not run anything: the agent only loads programs attached to these hooks, limited to the few functions they need to recognise an operation.
- The interface has a single password, with no separate accounts.
- `root` on a machine can stop its agent: this is not a tamper-proof audit system.

## Known limitations

- An address held by several monitored machines (Docker's `172.17.0.x`) cannot be attributed: it appears as external.
- Behind a NAT or a load balancer, the link stops at that device.
- TCP byte counts include one or two extra bytes per connection (open and close).
- SQLite is suitable for a few dozen machines; beyond that, `internal/server/store.go` and `query.go` are the main files to change to use another database.

## Development

```
internal/probe    eBPF probes (probe.bpf.c) and their loader
internal/protect  eBPF protections: frame (protect.bpf.h), compilation, checks, loading
internal/agent    tracking of processes, connections and files, on-disk spool, masking
internal/proto    batch format
internal/sigma    parsing and evaluation of Sigma rules
internal/server   storage, queries, HTTP, interface (web/, with no dependencies or build step)
```

`make test` runs the tests. Those that load protections into the kernel need `root`: `sudo go test ./internal/protect` (preferably in a virtual machine). After changing `probe.bpf.c`, `make generate` rebuilds the probes (it requires `clang`, `llvm` and `libbpf-dev`); the compiled objects are in the repository.
