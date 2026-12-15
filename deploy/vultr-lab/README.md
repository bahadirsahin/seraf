# Vultr test lab

A disposable, single-VM lab for trying the Seraf container (`serafd`) on a real
host with Docker. Defined with OpenTofu; created and destroyed on demand.

## Cost

One `vc2-1c-1gb` instance (1 vCPU, 1 GB RAM, 25 GB disk) in `waw` (Warsaw) by default, running Ubuntu 26.04 LTS (override with
`TF_VAR_region` / `TF_VAR_os_id`): about
5 USD per month, billed hourly. Destroy it when you are done (`just lab-down`).

## Prerequisites

- OpenTofu >= 1.8 (`tofu`), `just`, `curl`.
- The Vultr API key in the macOS keychain. Set `SERAF_VULTR_KEYCHAIN_SERVICE` to
  the keychain service name that holds it (no default). The recipes read it only
  for the `tofu` command and never print it.
- An SSH key already in the Vultr account (name set by `ssh_key_name`, default
  `ssh-key`). Point `SERAF_LAB_SSH_KEY` at the matching private key (default
  `~/.ssh/id_ed25519`).

## Commands

| Command | What it does |
| --- | --- |
| `just lab-init` | Download the provider (`tofu init`). |
| `just lab-plan` | Plan and save `lab.tfplan`. The firewall admits only your current public IP (`/32`). |
| `just lab-apply` | Apply the reviewed `lab.tfplan` (never an unreviewed plan). |
| `just lab-ssh` | SSH in as `seraf`. |
| `just lab-down` | Destroy the lab (asks for confirmation). |
| `just infra-lint` | `tofu fmt -check` and `tofu validate` (no credentials needed; part of `just check`). |

## Safety

- The lab manages only the resources it creates: one instance and one firewall
  group with its rules. The SSH key is only looked up by name. Nothing is
  imported and no instances are listed, so other resources in the account
  are untouched.
- The API key comes only from the `VULTR_API_KEY` environment variable.
- State stays local. It contains the instance's root password, so it is
  git-ignored and must never be committed or shared.
- Inbound traffic is limited to TCP 22 and TCP 8443 from `admin_cidr`, which must
  be a single address (`/32`). Runner access to 8443 will get its own variable later.

## What is hardened

- Firewall group: default deny, SSH and 8443 from the admin IP only.
  The rules are created before the instance; rules added while it was being
  created were not applied until a later rule change. Inside the VM, ufw (on in
  Vultr's image) allows 22 and 8443.
- No IPv6, no backups, no DDoS add-on, no activation email.
- SSH: root login, password and keyboard-interactive authentication disabled
  (cloud-init `ssh_pwauth: false`, `disable_root: true`, plus an `00-` sshd drop-in
  that is read first); key login as the `seraf` user (sudo, docker) only.
  Check after first boot: `sudo sshd -T | grep -Ei 'passwordauth|kbdinteractive|permitrootlogin'`.
- Packages upgraded on first boot; `unattended-upgrades` installed.
- Swap disabled (secrets must not be paged to disk); core dumps from setuid
  programs disabled (`fs.suid_dumpable=0`).
