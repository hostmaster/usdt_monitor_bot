# Doco-CD

Requires Task, uv, SOPS and age. Keep `inventory.yml` and `keys/<inventory host>.sops.json` local. Set `SOPS_AGE_KEY_FILE` if your identity is outside `~/.config/sops/age/keys.txt`.

- `task infra:check` previews changes.
- `task infra:apply` syncs the deployment key, permissions and poll file.
- `task infra:verify` checks the running release and credentials.
