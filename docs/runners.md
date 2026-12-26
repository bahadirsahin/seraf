# Runners: installing and using `seraf`

This page is for the person who sets up a CI runner and for the jobs that run on it. `seraf` is the CLI on the runner. It reads variables from `serafd` over gRPC with mutual TLS. The server side (identities, rules, tokens, the runner API) is in [operations](operations.md). The design is in [ADR 0017](adr/0017-ci-neutral-variables-scopes-and-platform-presets.md) (context and platform presets), [ADR 0018](adr/0018-internal-ca-and-runner-enrollment.md) (CA and enrollment) and [ADR 0019](adr/0019-runner-api-and-identities.md) (the runner API and the CLI).

**The flow:**
1. An operator creates an identity for the runner, gives it rules, and creates a one-time enrollment token (`serafd identity add`, `rule add`, `token create`; see [operations](operations.md)).
2. On the runner, you install `seraf` and enroll with the token and the server's CA pin.
3. Jobs read variables with `seraf run`, `seraf get` or `seraf export`. A timer renews the certificate.

Instead of steps 1 and 2, a job can sign in with its own token: see [Sign in with the job's own token](#14-sign-in-with-the-jobs-own-token).

## 1. Install

`bash run.sh install-cli` installs the right archive for the host after checking its hash against the verified script. `install-cli` writes to `/usr/local/bin` by default, which usually needs root. Run it with `sudo`, or give `--dest` (or `SERAF_DEST`) a directory you own, such as `$HOME/.local/bin`, which must exist; it needs nothing else from root. To install by hand, see [release](release.md). `seraf --version` prints the version.

**Upgrade `seraf` on the runners before you add file variables.** An older `seraf` does not know the file format: `get` prints the stored base64 text, `run` sets `NAME` to that text and no `NAME_FILE`, and `export` includes it. Nothing is lost (`seraf get NAME | base64 -d` still works), but a job written for `NAME_FILE` fails with an empty path. Multiline values work with any version.

## 2. Enroll

Run this once per machine. Make a token for the identity (see "Enrollment tokens" in [operations](operations.md)), then on the machine:

```sh
printf '%s' "$TOKEN" | seraf enroll --server ci.example.org:8443 --ca-pin sha256:PIN --token-stdin
```

Without `--token-stdin`, `seraf enroll` asks for the token on the terminal and does not show what you type.

- **The token never goes on the command line or in the environment.** A usage error that includes the token in an argument does not repeat it. Take the pin from the `token create` output, through a channel the server's network path cannot change: `seraf` compares the server's CA with it before it sends anything, and a server that does not match gets no request (`the server's CA does not match --ca-pin ...`: stop, and compare the pin with the operator's copy; the CA may also have been rotated after the pin was given, so ask the operator for the current pin, which `serafd ca show` prints).
- **The pin is used only at enrollment.** After that the runner trusts `ca.pem`. The operator can rotate the CA without a leak (see [operations](operations.md), "Plan a CA rollover"): the runner gets the next CA in the answer to `seraf renew`, and later drops the retired one, with no action on the machine. The enrollment pin changes when the operator activates the new CA, so use the current pin for new machines.
- A token that is mistyped is found on the machine, before connecting (`the enrollment token is not valid (checksum mismatch)`), so it is not spent.
- `seraf enroll` generates the key on the machine: P-384, or P-256 with `--key-type p256` for keys that hardware cannot make as P-384. It checks the answer (the pinned CA is in the bundle, the certificate is for its key and verifies against the bundle) before it writes anything. The key is never sent and is not encrypted on disk.
- **Where the files go:** `--config-dir`, `SERAF_CONFIG_DIR`, `/etc/seraf` as root, otherwise `~/.config/seraf`. The directory is made with mode 0700, and `ca.pem`, `client.toml` and `credentials.pem` with mode 0600. As root, `--owner USER` is required: the files belong to USER, the account that jobs run as. Root enrolls only into root-controlled paths such as `/etc/seraf`: every parent directory must belong to root and be closed to group and others, so `/tmp` and anything under it is refused. Without root, `--owner` can only name yourself.
- `--default-repo` and `--default-env` write the default context to `client.toml`.
- Enrolling again with a new token replaces the files, and revokes the identity's earlier certificates on the server.

## 3. The context: repository and environment

Most commands need a **context**: a repository and, optionally, an environment. `seraf` finds each part in this order, and the later steps win:

1. `client.toml` (`default_repo`, `default_env`), written by `seraf enroll --default-repo` and `--default-env`.
2. The CI platform, if one is detected. Detection uses the platform's marker variable (`BITBUCKET_BUILD_NUMBER` for Bitbucket Pipelines, `GITHUB_ACTIONS` for GitHub Actions):

   | Platform | Repository from | Environment from |
   |---|---|---|
   | Bitbucket Pipelines | `BITBUCKET_REPO_SLUG` | `BITBUCKET_DEPLOYMENT_ENVIRONMENT` |
   | GitHub Actions | `GITHUB_REPOSITORY` | none: GitHub sets no variable for it, so use `SERAF_ENV` or `--env` |

   A detected platform replaces both parts from `client.toml`. If it finds no environment, the context has none.
3. `SERAF_REPO` and `SERAF_ENV`, each for its own part.
4. The global flags `--repo`, `--env` and `--no-env` (no environment at all).

If both platforms or neither are detected, nothing is detected. A context has to be complete only for the commands that need a repository: `seraf status` works without one.

The context is a **claim made by the job**, not proof. It only chooses among the variables the server's rules already allow for this runner. It never grants access. A context the runner has no rule for is refused as a whole, with the same answer whether or not it exists. Use `seraf status` to see the context and where each part came from.

A job that signs in with its own token gets its repository and environment from the token instead (section 14).

## 4. Reading values

| Command | What it does |
|---|---|
| `seraf ls` | Outside a CI job it needs `--repo NAME` or a default repository in `client.toml`. The names, secured flag, format (`text`, `multiline`, `file` or `unknown`), scope (`global`, `repository` or `environment`), version and update time of the variables this machine can read. Never values. `--json` prints one array of objects, with the format under the key `format` |
| `seraf get NAME` | One value to standard output, exactly as stored: no newline is added (on a terminal a plain value gets one so the prompt starts on its own line). A file value is written decoded. `--version N` reads an older version. `--to-file PATH` writes it to a file instead (see below) |
| `seraf status` | The server and both versions, this machine's identity, its certificate (key type, expiry, renewal date), the CA pins, the rules, and the context with its sources. It needs no repository. With a job token it shows how the job signed in instead of the certificate and the CA pins |

A **secured** value is refused when standard output is a terminal, unless you add `--reveal`. In a job, pipe it to the tool that needs it:

```sh
seraf get REGISTRY_TOKEN | docker login -u ci --password-stdin registry.example.com
```

The most specific scope wins: environment, then repository, then global (ADR 0017). Global variables are included only if the runner has a `global` rule.

### Formats: text, multiline and file

Every variable has a format, set by the operator ([operations](operations.md), section 11): **text** (one line), **multiline** (an SSH key, a PEM certificate, a kubeconfig) or **file** (binary content such as a `.p12` or `.jks`, up to 48 KiB). `seraf ls` shows it in the FORMAT column.

- A text or multiline value is written exactly as stored, line breaks included.
- A file value is written **decoded** (the original bytes) to a pipe or a file. It is **never written to a terminal**, not even with `--reveal`: `seraf get NAME` on a terminal is refused and names `seraf get NAME --to-file PATH`.
- `--base64` writes a file value's stored base64 text instead of the bytes, for a manifest or a step that wants base64. It checks that the text is valid base64 first. Unlike the decoded bytes, the text may go to a terminal; a secured value then needs `--reveal`. It works only for file values, and not together with `--to-file`.

### Write a value to a file: `--to-file`

Many tools want a path, not a value (`ssh -i`, a signing keystore, `kubectl --kubeconfig`). Do not use `seraf get NAME > file` for that: the shell creates the file first, with its own umask, often readable by every local user. Use `--to-file`:

```sh
dir="$(mktemp -d)"
seraf get RELEASE_KEYSTORE --to-file "$dir/release.jks"
seraf get DEPLOY_KEY --to-file "$dir/id_ed25519"
ssh -i "$dir/id_ed25519" deploy@example.org
rm -rf "$dir"
```

- The file gets mode **0600**, whatever the umask. It is written under a temporary name in the same directory and then moved into place, so a failure leaves the old file or none, never half a file. Nothing goes to standard output; one line on standard error names the variable, format, size, path and the file's real mode, never the content.
- PATH must not exist, unless you add `--force` (it replaces the file, and a symlink at PATH is replaced, not followed). A directory is refused.
- **The whole path is checked**, because the tool that reads the file follows the path again. Every directory and every symlink on the way must belong to you or to root, and a directory that others can write must be sticky (like `/tmp`). Otherwise another user could swap the file before the tool reads it, and `seraf` refuses and names the directory.
  - This refuses some common places. A job that runs as root in a container, with a workspace owned by another user id, cannot write anywhere in that workspace, even in a subdirectory it made itself. A directory that the group can write (a umask of 002 makes them) is refused as well. **A private directory from `mktemp -d` works in both cases.**
  - `seraf` also reads the mode and the owner back before it writes anything, and refuses if the file system would give the file to someone else or open it to others (some network shares do).
  - **On a Mac shared with other users, these checks cannot prove that a directory is private.** Access control lists are not checked, and neither is who mounted a disk image. Use `--to-file` only in a directory that you know is yours.
- PATH always comes from your command line, never from the server.
- If the folder cannot be flushed to disk, or the temporary file cannot be removed, `seraf` still exits 0 and says so on standard error; delete the temporary file if it names one.
- SIGINT, SIGTERM and SIGHUP are held back until the short write has finished or failed, then `seraf` exits with 128 plus the signal number. PATH has its old state or the whole new file.

## 5. Run a command with variables

Prefer `seraf run`: the values go into the command's environment and nowhere else.

```sh
seraf run --only DEPLOY_KEY,API_URL -- ./deploy.sh
seraf run --prefix APP_ -- make test        # APP_NAME, APP_URL, ...
```

- `seraf run` asks the server for the names after `--only` (comma separated, at most 256; without it, every variable the context shows), adds them to the environment it was started with, and then **replaces itself with the command** (`exec`): same process id, no parent `seraf` holding the values, and the command's exit code or signal is what the job sees. A variable replaces an existing variable of the same name. Secured values are included, since they go to a program and not to a screen. `--prefix P` puts `P` before every name (letters, digits and `_`, not starting with a digit).
- **Exit codes.** The command's own once it has started. If it cannot start: 127 when it is not found (`check the command name and PATH`), 126 for any other reason, for example no execute permission. A name given to `--only` that the server does not show exits 2 and nothing is started (`not found for repository web (no environment): NAME: check the names with seraf ls`). The other codes before the command starts are those of `seraf get` (ADR 0019).
- **Refused names.** `seraf run` and the shell format of `seraf export` refuse names that change how the loader, shells and common language runtimes start (exit 1, nothing is started, and nothing is written for `export`): `PATH`, `IFS`, `BASH_ENV`, `ENV`, `SHELLOPTS`, `BASHOPTS`, `PROMPT_COMMAND`; the shell prompts `PS0` to `PS4`, `PROMPT` to `PROMPT4`, `RPROMPT`, `RPROMPT2`; `NODE_OPTIONS`, `PERL5OPT`, `PERL5LIB`, `PERL5DB`, `PERLLIB`, `RUBYOPT`, `RUBYLIB`, `PYTHONPATH`, `PYTHONSTARTUP`, `PYTHONWARNINGS`, `PYTHONHOME`, `JAVA_TOOL_OPTIONS`, `_JAVA_OPTIONS`, `JDK_JAVA_OPTIONS`; `GIT_SSH`, `GIT_SSH_COMMAND`, `GIT_EXEC_PATH`, `GIT_ASKPASS`, `SSH_ASKPASS`, `GIT_PROXY_COMMAND`, `GIT_EXTERNAL_DIFF`; `EDITOR`, `VISUAL`, `PAGER`, `GIT_PAGER`, `LESSOPEN`, `LESSCLOSE`, `BROWSER`, `GCONV_PATH`, `HOSTALIASES`, `ZDOTDIR`; and names that start with `LD_`, `DYLD_`, `SERAF_` or `GIT_CONFIG`. **This list cannot be complete.** Anyone who can write a variable that a job reads can influence that job, so grant write access to variables accordingly. `--format json` is data and does not refuse names. The check is on the name as it will be set, after `--prefix`, so `--prefix CI_` lets a variable `PATH` through as `CI_PATH`. Rename the variable on the server, or use `--prefix`. `seraf run` without `--only` stops if any variable in the context has a refused name: list names with `seraf ls` and use `--only`.
- A value with a NUL byte cannot be an environment variable or a shell word; `seraf` says so and names `seraf get NAME` for it.

### File variables in `seraf run`

Text and multiline values are environment variables, as above. A **file** value cannot be one, so `seraf run` writes it to a file and gives the command the path:

```sh
seraf run --only RELEASE_KEYSTORE,API_URL -- ./gradlew assembleRelease
# the command gets API_URL, and RELEASE_KEYSTORE_FILE holds the path of the keystore file;
# the file and its directory are removed when gradlew ends
```

- Each file variable `NAME` becomes a file in a private directory (mode 0700), with mode 0600. `NAME_FILE` (with your `--prefix`, if any) holds its absolute path, and `NAME` itself is not set. The file keeps the extension of the stored file name when it is 1 to 16 letters or digits, so that tools such as `security import` recognize the type.
- `NAME_FILE` must not collide with another variable, and must not be a refused name (`GIT_CONFIG_FILE` is refused, for example). Two file names that differ only in upper and lower case are refused too, because some file systems treat them as one file. Any of these stops the run before anything is written or started.
- **The directory.** Without `--files-dir DIR`, `seraf` picks the first private place that works: `$XDG_RUNTIME_DIR` (if it is yours with mode 0700), `/dev/shm` on Linux, then `$TMPDIR` and `/tmp`. A place that cannot be used is skipped, also when writing there fails. With `--files-dir`, give a private directory of yours, such as one from `mktemp -d`: there is no fallback, and the same whole-path checks as for `--to-file` apply. If no place works, `seraf run` stops before it starts the command and says what it tried.
- **`seraf` stays the command's parent** when file values are present (without them it still replaces itself with the command, as before). It forwards SIGTERM, SIGHUP, SIGINT, SIGQUIT, SIGUSR1 and SIGUSR2 to the command, removes the files and the directory when the command ends, and exits with the command's code, or 128 plus the signal number if a signal ended it. The values are not kept in memory after the command has started.
- A process that outlives the command (a daemon it started) loses the file when the command exits. A job that needs the file longer should use `seraf get --to-file` and remove the file itself.

**Limits of signal forwarding.**
- SIGINT or SIGQUIT sent only to `seraf` in the foreground of a terminal does not reach the command, because `seraf` cannot tell it from the Ctrl-C that the command already received. An example is a container with a terminal and `STOPSIGNAL SIGINT`. SIGTERM, the default, is always forwarded.
- A signal sent to the whole process group reaches the command twice, once directly and once forwarded. Some tools treat a second signal as "quit at once" and skip a clean shutdown. A supervisor should signal `seraf` only. A normal Ctrl-C in a terminal reaches the command once.
- Signals ignored at the start (`nohup`) stay ignored on Linux. On macOS, `seraf` cannot ask which ones are ignored, so the command gets the default action there.

**After a crash or SIGKILL** the directory is left behind, with the files in it, mode 0600. Memory-backed places (`$XDG_RUNTIME_DIR`, `/dev/shm`) are emptied at reboot. A later `seraf run` removes old `seraf-run-*` directories of the same user, silently, only when it is sure they are not in use: the directory is a real one of this user with mode 0700, is at least 60 seconds old, and its lock is free (each run holds a lock on its directory until it ends). The check works only where a lock protects everyone who can see the directory, so on a network or shared file system (NFS, SMB, FUSE, 9p, a folder shared with a virtual machine or another machine) or one that is not known to be local, `seraf` writes to a directory named `seraf-run-shared-<pid>-<random>` that no run ever removes as a leftover. `seraf run` still works there and removes its own directory at the end. **After a crash or SIGKILL, delete `seraf-run-shared-*` directories by hand**, once no run uses them.

One more limit: the lock belongs to `seraf`, not to the command. If `seraf` is killed with SIGKILL while its command keeps running, a later run can remove files that command still uses, once the directory is 60 seconds old.

If a file cannot be written and its directory cannot be removed either, `seraf run` stops with an error that names the directory and says it may hold the values. Delete it.
- The command gets the umask that `seraf` was started with (`seraf` uses 077 only for itself). Core dumps stay off for the command: the soft and the hard limit are both 0, so the command cannot turn them back on.

## 6. Export variables

`seraf export` writes to standard output only; there is no option to write a file, and no dotenv format (a dotenv file is a file).

```sh
eval "$(seraf export --only API_URL,REGION)"            # shell: export NAME='value' lines
seraf export --format json --only API_URL | jq .         # one JSON object
seraf export --include-secured | some-tool-that-reads-env
```

- **Shell format** (the default) writes `export NAME='value'`, with each `'` in a value written as `'\''`, which `eval` in any POSIX shell reads back exactly. Use it only with `eval "$(...)"` or a pipe, never `> file`.
- **JSON** writes one object, name to value. Multiline values keep their line breaks (`\n` in JSON).
- **File variables are left out**, in both formats, with a note on standard error that names them. `export` writes no files; use `seraf get NAME --to-file PATH` for one, or `seraf run`. `--only` with a file variable's name exits 64 with the same advice.
- **Secured variables are left out** unless `--include-secured` is given, and they are never written to a terminal: `seraf export --include-secured` with standard output on a terminal is refused (exit 1) before anything is fetched. Pipe it to a command. `--only NAME` for a secured variable without `--include-secured` leaves it out silently; a name that does not exist exits 2.
- After `eval`, the values are variables of that shell, visible to `set` and to everything it starts. Prefer `seraf run`, which leaves nothing behind in your shell.

## 7. Renew the certificate

A runner certificate is valid for 30 days. `seraf renew` is also how a runner picks up a planned CA rollover (see [operations](operations.md), "Plan a CA rollover"): do not edit `ca.pem` by hand or with configuration management, and keep the timer running. `seraf renew` replaces the certificate when less than a third of its life is left (around day 20 of 30), and does nothing, with exit 0, before that. `--force` renews anyway. It keeps the key type, makes a new key, and replaces `ca.pem` with the bundle in the answer (refused, with nothing written, if the bundle holds none of the CAs the machine trusted until then), then `credentials.pem`, each with an atomic rename: a crash at any point leaves files that work, and the next run renews again. A lock on `.lock` in the directory means two renewals cannot run at once (`another seraf renew is running`). An expired certificate cannot renew: enroll again with a new token. `seraf` warns on standard error once renewal is due. Run it daily, as the user that owns the files (`--owner` at enrollment), with a systemd timer (change `User=ci` to that account):

```ini
# /etc/systemd/system/seraf-renew.service
[Service]
Type=oneshot
User=ci
ExecStart=/usr/local/bin/seraf renew

# /etc/systemd/system/seraf-renew.timer
[Timer]
OnCalendar=daily
RandomizedDelaySec=1h
Persistent=true
[Install]
WantedBy=timers.target
```

## 8. Take a runner out of service

`seraf unenroll` asks the server to revoke the machine's certificates and, only after the server agrees, deletes the local files. If the server cannot be reached nothing is deleted, so it can be run again. To bring the identity back, make a new token.

On the server, `serafd identity revoke NAME` stops the identity's certificates without the runner's help (see [operations](operations.md)).

## 9. The files of a runner

`seraf` keeps `client.toml`, `ca.pem` and `credentials.pem` in one directory (`--config-dir`, `SERAF_CONFIG_DIR`, `~/.config/seraf`, or `/etc/seraf`). It checks each of them, and the directory itself, on the open file before it uses them, and refuses to go on if a check fails. The message names the fix.

| What | Required | If not |
|---|---|---|
| The directory, `client.toml`, `ca.pem` | Owned by the user running `seraf` or by root; not writable by the group or others; a directory and regular files | `... can be changed by other users: run chmod go-w PATH`, or `... belongs to uid N, who is neither you nor root: change its owner with chown ...` |
| `credentials.pem` | A regular file owned by the user running `seraf`; no access at all for the group or others (mode 0600) | `... can be read by other users: run chmod 600 PATH`, or `... belongs to uid N, not to you ...` |

Anyone who can change `ca.pem` or `client.toml` can point a runner at a server of their choosing, so these are treated like the key. A FIFO or another special file in their place is refused, and never waited on.

## 10. In a pipeline

Both examples use self-hosted Linux runners with `seraf` enrolled. For a job without an enrolled runner, see section 14. The jobs only call `seraf`; the runner's identity and rules decide what it can read.

Bitbucket Pipelines:

```yaml
pipelines:
  branches:
    main:
      - step:
          name: Deploy
          deployment: production
          runs-on:
            - self.hosted
            - linux.shell
          script:
            - seraf run -- ./deploy.sh
```

`linux.shell` selects a Linux **shell** runner, which runs the step directly on the host, where `seraf` and its credentials are. Without the `linux.shell` label, Bitbucket treats the step as a Linux Docker step, which runs in a container that does not have them.

GitHub Actions (the environment is not detected, so name it):

```yaml
jobs:
  deploy:
    runs-on: [self-hosted, linux]
    env:
      SERAF_ENV: production
    steps:
      - uses: actions/checkout@v4
      - run: seraf run -- ./deploy.sh
```

Do not put an enrollment token in a pipeline file, a variable of the CI platform or a log. Enroll runners when you set them up, not in a job. Never put `credentials.pem` into an image: a machine cloned with its credentials splits at the next renewal, and the first to renew keeps working while the other is refused (ADR 0019). Enroll each machine at its first boot.

## 11. Exit codes

| Code | Meaning |
|---|---|
| 0 | Success |
| 1 | Any other error, including a refused variable name and a secured value on a terminal |
| 2 | Not found |
| 3 | Denied, not enrolled, revoked, or the certificate or job token is not valid (any more) |
| 4 | The server is sealed, unreachable or rate-limiting, or too many requests at once for this identity (run fewer jobs at the same time with it, or give each runner its own identity) |
| 5 | The server's API is incompatible with this `seraf` |
| 64 | Usage error (2 already means "not found") |
| 126, 127 | `seraf run` only: the command could not be executed, or was not found. Otherwise the command's own code |

Every message says what happened and what to do next. A message never contains a value or a token. A sealed server and a stopped one look the same to a runner, because the port is closed while the store is sealed: ask an operator to run `serafd unseal`.

```sh
value=$(seraf get DB_PASSWORD); rc=$?
case $rc in
  0) ;;
  2) echo "not found" >&2; exit 1 ;;
  3) echo "access denied" >&2; exit 1 ;;
  4) echo "server sealed or unreachable" >&2; exit 1 ;;
esac
```

Command substitution puts a secret into a shell variable; use it only where `seraf run` or a pipe cannot do the job.

## 12. Notes on security

- A runner is trusted with what its rules allow, and with nothing else. Dedicate runners to a repository or a level of trust where jobs must not see each other's variables, because jobs on one runner share its credentials.
- A copied `credentials.pem` works until it is revoked or until an hour after the real holder's next renewal. If a copy renews first, the real runner is refused, and the audit log shows both. Revoke the identity and enroll again.
- Anyone who can write a variable that a job reads can influence that job. See "Refused names" above, and grant write access accordingly.
- `seraf` never accepts a token or a value as an argument. It never reads an enrollment token from the environment. A job token comes only from `SERAF_ID_TOKEN`, `SERAF_ID_TOKEN_FILE` or GitHub (section 14).

## 13. macOS

`seraf` runs on macOS (Apple silicon and Intel) the same way as on Linux: the commands, flags, exit codes and file checks in this page apply unchanged. This section lists only what differs.

**Install.** Download the archive for your CPU and verify it as described in [release](release.md) (the `SHA256SUMS` file is signed with cosign). The binary is ad-hoc signed and not notarized. Files fetched with `curl` carry no quarantine mark. A browser download does, and Gatekeeper then blocks the first run: after you have verified the signature and the hash, remove the mark with `xattr -d com.apple.quarantine /usr/local/bin/seraf`, as in "macOS: one-time Gatekeeper step" in [release](release.md). Never do this before verifying. Install the binary into a directory that root owns and that group and others cannot write: `ls -ld /usr/local/bin` should show `root wheel` and `drwxr-xr-x`, as it does by default on Apple silicon. On Intel Macs Homebrew usually owns `/usr/local/bin`; there, install into a root-owned directory instead and point `ProgramArguments` below at it. Anyone who can replace the binary runs code as the account that renews, and can swap in a copy without the hardened runtime. Only the release binary is signed with the hardened runtime; a binary from `cargo install` or a source build is not.

**Paths.**
- As root, the default directory is `/etc/seraf`. On macOS `/etc` is a link to `/private/etc`, which belongs to root and is closed to group and others, so `seraf enroll --owner ci` works there (`--owner` is required as root, as on Linux).
- Otherwise it is `~/.config/seraf`, also for a laptop.
- Root refuses directories that a user owns. That includes `/opt/homebrew/etc` and any `/usr/local/etc` that Homebrew owns (`... a directory above it can be changed by other users`). Use `/etc/seraf`. `/Library/Application Support` belongs to root and works with `--config-dir`.

**Renewal with launchd.** As on Linux, `seraf enroll` installs no timer; these units are documentation. launchd runs a missed calendar job after the machine wakes. It has no randomized delay, so give each runner a different minute.

A runner (files owned by `ci`) uses a LaunchDaemon, `/Library/LaunchDaemons/local.seraf.renew.plist` (root:wheel, mode 0644). `UserName` makes launchd run `seraf renew` as that account:

```xml
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key><string>local.seraf.renew</string>
  <key>UserName</key><string>ci</string>
  <key>ProgramArguments</key>
  <array>
    <string>/usr/local/bin/seraf</string>
    <string>renew</string>
    <string>--config-dir</string>
    <string>/etc/seraf</string>
  </array>
  <key>StartCalendarInterval</key>
  <dict><key>Hour</key><integer>3</integer><key>Minute</key><integer>17</integer></dict>
  <key>StandardErrorPath</key><string>/Users/ci/Library/Logs/seraf-renew.log</string>
  <key>ProcessType</key><string>Background</string>
</dict>
</plist>
```

```sh
sudo chown root:wheel /Library/LaunchDaemons/local.seraf.renew.plist
sudo launchctl bootstrap system /Library/LaunchDaemons/local.seraf.renew.plist
```

A laptop uses a LaunchAgent in the user's own account: the same keys, no `UserName`, and no `--config-dir` if you enrolled into `~/.config/seraf`:

```sh
# ~/Library/LaunchAgents/local.seraf.renew.plist: the plist above without UserName
launchctl bootstrap gui/$(id -u) ~/Library/LaunchAgents/local.seraf.renew.plist
```

Use `launchctl bootout` with the same domain and path to stop it.

**Hardening differences.** The umask 077 and the core limit of 0 are the same. macOS has no `PR_SET_DUMPABLE`. The release binary is instead signed with the hardened runtime. With System Integrity Protection on, a non-root process then cannot attach a debugger to `seraf`, and `DYLD_*` variables cannot inject code into it. This is defence in depth: a process of the same user can still read `credentials.pem` and ask the server itself (ADR 0019 accepts this). Root, or a machine with SIP turned off, is out of scope.

**ACLs are not checked.** `seraf` checks the owner and the mode bits. A macOS access control list that gives another user access to a file does not show in the mode bits and is not checked. Only the owner or root can add one, but do not set ACLs on the configuration directory (`ls -le` shows them).

**Swap.** macOS always encrypts swap, so the advice to run runners without swap (see "Notes on security") applies to Linux only.

## 14. Sign in with the job's own token

Instead of an enrolled machine, a CI job can sign in with the identity token that its CI platform gives it (an OIDC token). The runner then needs no certificate and no enrollment: no credential is stored on it. It needs `serafd` 0.6.0 or later, and a policy that an operator set up for the job's repository (ask an operator). The design is in [ADR 0027](adr/0027-oidc-job-tokens.md).

A job that signs in with a token can only read variables and show its own status. `seraf renew` and `seraf unenroll` are for enrolled machines and refuse `--auth job-token`. Version 0.6.0 has a preset for GitHub Actions. Runners of Bitbucket Pipelines use certificates, as described above.

### The settings

None of these values is a secret, except the token itself. The first four can be plain CI variables.

| Variable | Option | Meaning |
|---|---|---|
| `SERAF_AUTH` | `--auth METHOD` | How to sign in: `auto` (the default), `certificate` or `job-token`. The option wins over the variable |
| `SERAF_SERVER` | | The server, as `HOST` or `HOST:PORT` |
| `SERAF_CA_PIN` | | The pin of the server's CA: `sha256:` and 64 hex digits, as `serafd ca show` prints it. It holds one pin |
| `SERAF_AUDIENCE` | | The audience to ask GitHub for. Ask an operator for the value. It is needed in GitHub Actions, and not when you set `SERAF_ID_TOKEN` or `SERAF_ID_TOKEN_FILE` yourself |
| `SERAF_ID_TOKEN` | | The token itself, for a CI service that puts it into a variable |
| `SERAF_ID_TOKEN_FILE` | | The path of a file that holds the token |

Set `SERAF_SERVER` and `SERAF_CA_PIN` together. One of them alone is an error. `seraf` checks the pin and the server's name before it sends the token. Signing in writes no file.

**How the method is chosen.** The option `--auth` comes first, then `SERAF_AUTH`, then `auto`. With `auto`:

1. If `credentials.pem` exists, `seraf` uses the certificate. If the certificate is expired or damaged, you get that error. `seraf` never changes to the token by itself.
2. Otherwise, if any of `SERAF_AUDIENCE`, `SERAF_ID_TOKEN` or `SERAF_ID_TOKEN_FILE` is set, it uses the token.
3. Otherwise it says that the machine is not enrolled.

So on an enrolled machine, a job that wants the token must say `--auth job-token` (or set `SERAF_AUTH=job-token`). With `job-token` and neither `SERAF_SERVER` nor `SERAF_CA_PIN` set, `seraf` takes the server from `client.toml` and trusts the CAs in `ca.pem`.

**Where the token comes from.** The first match wins:

1. `SERAF_ID_TOKEN_FILE`, or `SERAF_ID_TOKEN`. Setting both is refused.
2. In GitHub Actions, a request to GitHub, made on each call, with the audience from `SERAF_AUDIENCE`. It goes only over HTTPS to `*.actions.githubusercontent.com`.

`seraf` takes a token from no option and never prints it.

### GitHub Actions

The runner needs the `seraf` program, but no enrollment. The job needs the permission `id-token: write`. GitHub normally does not give it to jobs for pull requests from forks.

```yaml
jobs:
  deploy:
    runs-on: ubuntu-latest
    permissions:
      id-token: write
      contents: read
    env:
      SERAF_SERVER: seraf.example.com:8443
      SERAF_CA_PIN: sha256:PIN
      SERAF_AUDIENCE: AUDIENCE-FROM-AN-OPERATOR
    steps:
      - uses: actions/checkout@v4
      - name: Install seraf
        env:
          SERAF_VERSION: 0.6.0
          SERAF_SHA256: SHA256-OF-THE-ARCHIVE
        run: |
          file="seraf-$SERAF_VERSION-x86_64-linux.tar.gz"
          curl -fsSLO --proto '=https' "https://github.com/bahadirsahin/seraf/releases/download/v$SERAF_VERSION/$file"
          echo "$SERAF_SHA256  $file" | sha256sum -c -
          tar -xzf "$file"
          sudo install -m 0755 "${file%.tar.gz}/seraf" /usr/local/bin/seraf
      - run: seraf run --only DB_PASSWORD -- ./deploy.sh
```

The install step stops if the archive does not have the hash in `SERAF_SHA256`. Take that hash once from the line of the archive in `SHA256SUMS`, after you verified that file with cosign ([release](release.md), sections 2 and 3), and change it together with the version. A runner that already has `seraf` does not need this step.

There is no `seraf enroll` step. The repository and the environment come from the token (see below), so the job does not set `SERAF_ENV`.

### Another CI service

If the CI service puts the token into a variable, pass it on as `SERAF_ID_TOKEN`. An operator must have set up that service as an issuer. Get the token right before the step: by default the server refuses a token 15 minutes after it was issued.

```yaml
# MY_CI_OIDC_TOKEN stands for the variable that your CI service fills with the token
script:
  - export SERAF_SERVER=seraf.example.com:8443
  - export SERAF_CA_PIN=sha256:PIN
  - export SERAF_ID_TOKEN="$MY_CI_OIDC_TOKEN"
  - seraf run --only DB_PASSWORD -- ./deploy.sh
```

If the service mounts the token as a file, set `SERAF_ID_TOKEN_FILE=/path/to/token` instead. GitHub Enterprise Server, and a runner that reaches the internet only through a proxy, also use `SERAF_ID_TOKEN`: `seraf` does not support them for its own request to GitHub.

### Repository and environment

The token says which repository and which environment the job has, and `seraf` does not use `client.toml` or the variables of the CI platform for them. The server allows only what the token says.

`--repo`, `--env`, `--no-env`, `SERAF_REPO` and `SERAF_ENV` still work, but only as a check. If they name another repository or environment than the token has, the request is refused: `this job's token is for another repository or environment: remove --repo, --env, SERAF_REPO and SERAF_ENV, or correct them`. You cannot use them to ask for something else.

### See the claims: `seraf claims`

An operator needs the ids of the job's repository and owner to write the policy. Run `seraf claims` in the job and give the output to the operator:

```
issuer:         https://token.actions.githubusercontent.com
audience:       https://seraf.example.com
repository:     acme/web-app (id 123456789)
owner:          acme (id 987654)
ref:            refs/heads/main
environment:    production
trigger:        push
workflow:       acme/web-app/.github/workflows/deploy.yml@refs/heads/main
To map this repository, an operator runs:
  serafd oidc repo add REPO --issuer NAME --id 123456789 --owner-id 987654
```

- It makes no connection to `serafd`, so it needs no server and no pin, and it works before anything is set up there. It has no `--auth` option. It always uses the job's token, also on an enrolled machine.
- It needs the token source, so in GitHub Actions it needs `SERAF_AUDIENCE` and the permission `id-token: write`.
- **The values are not verified.** This machine has no keys to check them. They are shown as plain ASCII, with codes for anything else, and a missing claim shows `none`. A value that is itself the word `none` is shown as `\u{6e}one`. Treat them as hints for the operator, not as proof.
- The token is never shown. The last two lines appear only if both ids are numbers.
- **In a public repository everyone can read the job's log,** and so this output. It holds no secret, but it shows the audience. If that is an address you don't want to publish, use another name as the audience, in the job and at the issuer.

### Change the server's CA

`SERAF_CA_PIN` holds one pin. When an operator activates a new CA (see [operations](operations.md), "Plan a CA rollover"), change the variable at the same moment. From then on, jobs with the old pin fail with `the server's CA does not match SERAF_CA_PIN ...`. The operator can give you the new pin beforehand: `serafd ca rotate` already shows it. Change it in every place where you keep the variable. A job that takes the server and CA from `client.toml` and `ca.pem` (`--auth job-token` without the variables) has no pin to change.

### Good to know

- **Size.** A token can be at most 8 KiB (8192 bytes). A larger one is refused, not cut. White space at both ends does not count.
- **Form.** A token has three parts, separated by dots, made of letters, digits, `-` and `_`.
- **Nested `seraf`.** `seraf run` removes `SERAF_ID_TOKEN` from the environment of the command it starts, so a `seraf` inside that command does not find the token there. This prevents accidents and is not a barrier: the command runs as the same user. `SERAF_ID_TOKEN_FILE` stays set, and in GitHub Actions so do `SERAF_AUDIENCE` and GitHub's own request variables. The command can read the file or ask GitHub for a new token, as every step of the job can. If your CI service keeps the token in a variable of its own, the command sees that variable too. Remove it in the step (`unset MY_CI_OIDC_TOKEN`) if the command should not have it. `--only` limits what `seraf` hands over, not what the command can read with a token of its own. Run commands you do not trust in a separate job that gets no token (in GitHub Actions: without `id-token: write`).
- **Token file.** It must be a regular file (not a pipe), owned by the user that runs `seraf` or by root, and not changeable by the group or others. A file that others can only read is accepted, because CI systems often mount tokens like that. It can hold at most 16 KiB, and a newline at the end is fine.
- **Check it.** `seraf status` shows how the job signed in and which context it has. You should see these lines, with your own values:

  ```
  signed in:   with this job's token (issuer github, valid until 2026-12-20 14:35 UTC)
  context:     web-app, environment production (from the token)
  ```
- **Wrong server.** A server older than 0.6.0 answers `this server does not accept job tokens: ask an operator to upgrade serafd to 0.6.0 or later` (exit code 5).
- **Policy missing.** `no policy lets this job in: run seraf claims in the job and give its output to an operator` (exit code 3).
