# Evidence for bundle HASHES.sha256 sha256 7350a96320deb22106616913f9b33fd94ec4a184bbce54a239dfb3825266a4ad (upstream excerpt; content unchanged below)
# Excerpt 7: codex-rs/config/src/loader/README.md L24-L46
# Commit: 2d42293d1d32079068f1e4ed8aa70fdbf146ec01 (tag rust-v0.174.0)
# Permalink: https://github.com/openai/codex/blob/2d42293d1d32079068f1e4ed8aa70fdbf146ec01/codex-rs/config/src/loader/README.md#L24-L46
# Raw: https://raw.githubusercontent.com/openai/codex/2d42293d1d32079068f1e4ed8aa70fdbf146ec01/codex-rs/config/src/loader/README.md
# Note: Layering model: managed_config.toml (file) above SessionFlags, Project, User, System; stack folds lowest->highest.
# Convenience copy only; verify against the permalink.

24: ## Layering model
25: 
26: Precedence is **top overrides bottom**:
27: 
28: 1. `LegacyManagedConfigTomlFromMdm` (MDM-delivered `managed_config.toml`, while it is being phased out)
29: 2. `LegacyManagedConfigTomlFromFile` (`managed_config.toml`, while it is being phased out)
30: 3. `SessionFlags` (CLI overrides, applied as dotted-path TOML writes)
31: 4. `Project` config (`.codex/config.toml`)
32: 5. `User` profile config, when present
33: 6. `User` config (`config.toml`)
34: 7. `EnterpriseManaged` cloud-managed config bundle layers
35: 8. `System` config (`/etc/codex/config.toml` or the Windows system config path)
36: 
37: `ConfigLayerStack` stores layers in the opposite order internally: lowest
38: precedence first, highest precedence last, so later layers override earlier
39: layers when folded. Thread config entries supplied by `thread_config_loader` are
40: inserted according to their translated `ConfigLayerSource` precedence.
41: 
42: Project-root discovery and project trust use the applicable non-project layers,
43: including legacy managed-file and MDM config at their normal precedence. The
44: managed layers remain above project and session layers in the final stack.
45: Executor-local reads use their own system, base-user, and legacy managed sources;
46: they do not include cloud config, selected profiles, or session flags.
