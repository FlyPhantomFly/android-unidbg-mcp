# Running the server as a service

If you use the server often, you can have systemd start it for you and keep it
running. This page sets that up on Linux, including several libraries side by
side. To try the server once, follow
[Getting started](getting-started.md).

Each server is called a **slot**. A slot has a number, a port and a library:

```
your MCP client
   |-- http://127.0.0.1:9239/mcp --> slot 1 --> libfoo.so
   |-- http://127.0.0.1:9240/mcp --> slot 2 --> libbar.so
```

Slots are independent. Restarting one does not affect the others.

- [Before you start](#before-you-start)
- [Set up the first slot](#set-up-the-first-slot)
- [Connect a client](#connect-a-client)
- [Add another slot](#add-another-slot)
- [Everyday commands](#everyday-commands)
- [Update the server](#update-the-server)
- [When it doesn't work](#when-it-doesnt-work)
- [Run from an unidbg source tree](#run-from-an-unidbg-source-tree)

## Before you start

You need Linux with systemd, Java 11 or newer, and `ss`, which the service uses
to check that its port is free. Most distributions include `ss` in the
`iproute2` package.

The service expects this repo in `~/github/android-unidbg-mcp`, with a built jar
in `target/`:

```bash
git clone https://github.com/FlyPhantomFly/android-unidbg-mcp.git ~/github/android-unidbg-mcp
cd ~/github/android-unidbg-mcp
./mvnw -B -DskipTests clean package
```

If you keep the repo elsewhere, change the two paths in
`systemd/unidbg-mcp@.service`.

## Set up the first slot

Run these from the repo. If you already have a slot, skip the last line, which
would overwrite its configuration.

```bash
mkdir -p ~/.config/systemd/user/unidbg-mcp@.service.d ~/.config/unidbg
cp systemd/unidbg-mcp@.service ~/.config/systemd/user/
cp systemd/override.conf ~/.config/systemd/user/unidbg-mcp@.service.d/
cp slots/slot-1.conf ~/.config/unidbg/
```

Open `~/.config/unidbg/slot-1.conf` and enter the full path of your library:

```
UNIDBG_PORT=9239
UNIDBG_LIB=/home/you/targets/libfoo.so
```

You can add optional lines:

| Setting | Purpose |
|---|---|
| `UNIDBG_APK=/home/you/apps/app.apk` | The app's APK. `UNIDBG_LIB` can then be just the library's name, such as `libfoo.so`. See [Loading from an APK](tools.md#loading-from-an-apk) |
| `UNIDBG_BACKEND=dynarmic` | Use Dynarmic in place of Unicorn2. See [Choosing a backend](configuration.md#choosing-a-backend) |
| `UNIDBG_SDK=36` | Use Android 16 system libraries (64-bit libraries); default is SDK 23 |
| `UNIDBG_TIME_SLICE_MS=5` | How long a thread runs before another gets a turn; default 1, 0 disables preemption |
| `UNIDBG_TRACE_DIR=/a/directory/on/disk` | Where `trace_to_file` and `save_memory` put their files, and the only place `load_memory` and the trace tools read from. The default is the temporary directory, which may be in memory |

Next, open `~/.config/systemd/user/unidbg-mcp@.service.d/override.conf`. It names
a Java 21 installation, in two places. Change both to match yours, or delete the
file if your default `java` is version 11 or newer.

Start the slot and look at its log:

```bash
systemctl --user daemon-reload
systemctl --user enable --now unidbg-mcp@1.service
journalctl --user -u unidbg-mcp@1.service -n 20
```

After a few seconds, the log should contain these two lines:

```
[McpServer] loaded /home/you/targets/libfoo.so at 0x12000000 (size 0x17c000)
[McpServer] listening on http://localhost:9239/mcp
```

The slot now starts when you log in and stops when you log out. To start it at
boot and keep it running, also run:

```bash
loginctl enable-linger $USER
```

## Connect a client

For Claude Code:

```bash
claude mcp add --transport http unidbg http://127.0.0.1:9239/mcp
```

For OpenCode and clients that only support stdio servers, see
[Connecting a client](configuration.md#connecting-a-client).

Then ask the agent to run `list_modules`. Your library should be in the list.

## Add another slot

Create `~/.config/unidbg/slot-2.conf` with a port that is not in use:

```
UNIDBG_PORT=9240
UNIDBG_LIB=/home/you/targets/libbar.so
```

Start it, and add it to your client under its own name:

```bash
systemctl --user enable --now unidbg-mcp@2.service
claude mcp add --transport http unidbg-2 http://127.0.0.1:9240/mcp
```

## Everyday commands

These are for slot 1. For another slot, change the number.

| To | Run |
|---|---|
| Follow the log | `journalctl --user -u unidbg-mcp@1.service -f` |
| See all slots | `systemctl --user list-units 'unidbg-mcp@*' --all` |
| Restart | `systemctl --user restart unidbg-mcp@1.service` |
| Load another library for good | Edit `~/.config/unidbg/slot-1.conf`, then restart |
| Stop until the next login or boot | `systemctl --user stop unidbg-mcp@1.service` |
| Turn off for good | `systemctl --user disable --now unidbg-mcp@1.service` |

A restart clears everything in the emulator: breakpoints, hooks, patches, allocated
memory and any call in progress. If that is all you want, the agent can do it with
`reset_emulator`. It can also switch library with `load_library`, until the next
restart.

## Update the server

```bash
cd ~/github/android-unidbg-mcp
git pull
./mvnw -B -DskipTests clean package
systemctl --user restart 'unidbg-mcp@*.service'
```

The build replaces the jar that running slots are using, so restart them as soon
as it finishes. The last line restarts every slot that is running.

If the update changed `systemd/unidbg-mcp@.service`, copy it to
`~/.config/systemd/user/` again and run `systemctl --user daemon-reload` before
the restart.

## When it doesn't work

Look at the log first. It usually names the problem.

| What you see | Cause | What to do |
|---|---|---|
| "cannot start with this configuration" | The library, port or backend in the slot file is wrong. The service does not retry | Fix the slot file, then restart |
| The service keeps restarting before Java starts | Another program is using the port | Find it with `ss -ltnp`, or choose another port |
| "WARNING: JNI_OnLoad failed" | The library needs something unidbg does not provide | The server still works, but some functions may not |
| `UnsupportedClassVersionError` | The service uses a Java older than 11 | Correct the paths in `override.conf`, then run `systemctl --user daemon-reload` and restart |
| The slot runs, but the client has no unidbg tools | The client started before the slot, or has another port | Check the address, then restart the client |
| Calls fail with "waits for a lock that nothing can release" | An earlier call was stopped or crashed at a bad moment | Use `reset_emulator`. [Why this happens](how-it-works.md#slow-and-endless-calls) |

## Run from an unidbg source tree

This is only for people who change unidbg itself. The service then runs the
server from your unidbg checkout and not from the jar.

First follow
[Building against your own unidbg](configuration.md#building-against-your-own-unidbg).
Then install the other unit, from this repo:

```bash
cp systemd/overlay-mode/unidbg-mcp@.service ~/.config/systemd/user/
systemctl --user daemon-reload
systemctl --user restart unidbg-mcp@1.service
```

It expects unidbg in `~/github/unidbg`. Slot files and everyday commands stay the
same. To go back, copy `systemd/unidbg-mcp@.service` over it and repeat the last
two commands.
