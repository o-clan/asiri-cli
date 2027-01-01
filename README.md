# Asiri CLI

Stop copying secrets everywhere.

Asiri CLI is the local runtime for Asiri secrets. It gives you an encrypted local vault, identity-based access checks, command injection, temporary secret files, broker access, and encrypted sync when you choose to use the hosted control plane.

You can use it entirely locally. An Asiri account is only needed when you want hosted sync, device approval, recovery, or workspace sharing.

When hosted sync is enabled, Asiri keeps secret labels, encrypted secret material, trusted devices, policies, envelope audit modes, and audit state in one place. The hosted service cannot decrypt your secrets. It does not have the key material. Trusted devices handle decryption locally.

Envelope audit mode decides what happens before a value is released. Buffered mode appends an encrypted local audit record first, releases the secret, and syncs later. Strict mode appends locally, sends the event to the control plane, and requires a matching ack before the CLI, broker, mount, env injection, raw read, or unsafe argv path can materialize the value.

This CLI is open source so teams can inspect how secrets are decrypted, injected, mounted, and enforced before they trust it.

## Agent Skill

The public source includes an installable Asiri agent skill at `skills/asiri`.
Ask a compatible agent harness to install that skill when you want it to use
Asiri safely. The skill focuses on operational use first: inspect metadata, run
commands with scoped secrets as an authenticated identity, track new secrets,
and stop before changing trust or key material. Optional runtime labels are
audit metadata only.

Release builds also attach the skill as a GitHub release asset:

```bash
https://github.com/o-clan/asiri-cli/releases/latest/download/asiri-skill.tar.gz
```

## Install

```bash
curl -fsSL https://github.com/o-clan/asiri-cli/releases/latest/download/install.sh | bash
```

## Verify

```bash
asiri --version
```

## Local Use

Start with a local encrypted vault:

```bash
asiri init --device local-laptop
```

On machines with a native keyring, Asiri stores local key material there. On headless Linux boxes or other systems without one, `asiri init` falls back to a local file key store under the Asiri state directory. Keep that directory protected like any other local secret store.

Add a secret without putting the value in shell history:

```bash
printf '%s\n' "$API_KEY" | asiri add --workspace personal dev/API_KEY --stdin
```

Or drag and paste values into a small window, which lets an agent ask for a secret without seeing it:

```bash
asiri drop --workspace personal dev/API_KEY dev/API_SECRET
```

Run a command with the secret injected. The authenticated user or service account controls access; the optional label only annotates audit events:

```bash
asiri env --workspace personal --label local-script dev/API_KEY -- ./deploy.sh
```

For tools that read files instead of environment variables, use `asiri mount` to create temporary secret files for the child process.

`asiri login`, `asiri push`, and `asiri pull` are optional. Use them when you want this local vault to sync encrypted secrets through the Asiri control plane.

After `asiri login`, a workspace owner can manage human member access from a trusted device:

```bash
asiri member list --workspace personal
asiri member access list --workspace personal
asiri member access grant --workspace personal --member teammate@example.com --secret dev/API_KEY
asiri rewrap --workspace personal
asiri member access revoke --workspace personal --grant sag_example
```

Envelope grants use `--envelope <scope>` and add `--include-descendants` only when child envelopes should be included. These commands show metadata only. Grant and revoke are audited and notify the member. Revocation does not erase copies already decrypted or cached on a device.

Workspace owners and delegated admins set envelope audit mode in the control plane. Use buffered for local or offline-friendly envelopes. Use strict for production, staging, SSH, deploy, and other paths where administrator visibility before release matters.

## Release Signing

Asiri CLI binaries are published on GitHub Releases. Before installing, the installer checks the signed `SHA256SUMS` file against Asiri's pinned release public key, then checks the downloaded binary against that manifest.

GitHub hosts the files. Asiri's release key is what the installer trusts.
