# Evidence for bundle HASHES.sha256 sha256 7350a96320deb22106616913f9b33fd94ec4a184bbce54a239dfb3825266a4ad (upstream excerpt; content unchanged below)
# Codex config precedence evidence (D4) - INDEX

Fetched read-only on 2026-12-07 (PT) from public GitHub, raw.githubusercontent.com at the commit below. No binaries downloaded.

- Repo: https://github.com/openai/codex
- Tag: `rust-v0.174.0` (annotated tag object `1aa9d8b4d3737552402b954ea6cd8a83e8307605`)
- Peeled commit (`git ls-remote https://github.com/openai/codex 'refs/tags/rust-v0.174.0*'` -> `refs/tags/rust-v0.174.0^{}`): `2d42293d1d32079068f1e4ed8aa70fdbf146ec01`
- Starts with `2d42293d`: True

Full-file sha256 of the fetched sources (so a reviewer can compare their own fetch):

- `codex-rs/config/src/loader/local.rs` (445 lines): `5dde2a324cdd8346674e319db07a9319b1ee82b01858e4846c4ab36dae373bbe`
- `codex-rs/config/src/loader/layer_io.rs` (234 lines): `441cfc6bb0002f1bd061ad4c461105d448e2c294c0b2098fc54f70694a222478`
- `codex-rs/config/src/loader/README.md` (90 lines): `98f0251ec2669627da874bb56e56ac4dbe96c17f9438e46e97638cbfd7611154`
- `codex-rs/config/src/loader/mod.rs` (2270 lines): `9d3cf59b2a0a3ef419bb049bc9b1bb3025f1c1841b1a2fd9809069edb57b5218`

## Excerpts

| # | file | lines | permalink | what it shows | copy |
|---|---|---|---|---|---|
| 1 | `codex-rs/config/src/loader/local.rs` | L190-L207 | https://github.com/openai/codex/blob/2d42293d1d32079068f1e4ed8aa70fdbf146ec01/codex-rs/config/src/loader/local.rs#L190-L207 | Executor-local layer order: System, User, then project layers appended, then legacy managed layers appended last (highest precedence when folded). | `codex-precedence-01-local_rs-L190-L207.txt` |
| 2 | `codex-rs/config/src/loader/local.rs` | L302-L331 | https://github.com/openai/codex/blob/2d42293d1d32079068f1e4ed8aa70fdbf146ec01/codex-rs/config/src/loader/local.rs#L302-L331 | append_legacy_config_layers: pushes LegacyManagedConfigTomlFromFile (and MDM) after all other layers. | `codex-precedence-02-local_rs-L302-L331.txt` |
| 3 | `codex-rs/config/src/loader/layer_io.rs` | L21-L22 | https://github.com/openai/codex/blob/2d42293d1d32079068f1e4ed8aa70fdbf146ec01/codex-rs/config/src/loader/layer_io.rs#L21-L22 | Unix managed config path constant: /etc/codex/managed_config.toml. | `codex-precedence-03-layer_io_rs-L21-L22.txt` |
| 4 | `codex-rs/config/src/loader/layer_io.rs` | L65-L73 | https://github.com/openai/codex/blob/2d42293d1d32079068f1e4ed8aa70fdbf146ec01/codex-rs/config/src/loader/layer_io.rs#L65-L73 | On non-Windows the default managed config is never ignored; path = override or managed_config_default_path(). | `codex-precedence-04-layer_io_rs-L65-L73.txt` |
| 5 | `codex-rs/config/src/loader/layer_io.rs` | L106-L120 | https://github.com/openai/codex/blob/2d42293d1d32079068f1e4ed8aa70fdbf146ec01/codex-rs/config/src/loader/layer_io.rs#L106-L120 | Managed config file is read from that path when not ignored. | `codex-precedence-05-layer_io_rs-L106-L120.txt` |
| 6 | `codex-rs/config/src/loader/layer_io.rs` | L220-L234 | https://github.com/openai/codex/blob/2d42293d1d32079068f1e4ed8aa70fdbf146ec01/codex-rs/config/src/loader/layer_io.rs#L220-L234 | managed_config_default_path(): Unix -> CODEX_MANAGED_CONFIG_SYSTEM_PATH. | `codex-precedence-06-layer_io_rs-L220-L234.txt` |
| 7 | `codex-rs/config/src/loader/README.md` | L24-L46 | https://github.com/openai/codex/blob/2d42293d1d32079068f1e4ed8aa70fdbf146ec01/codex-rs/config/src/loader/README.md#L24-L46 | Layering model: managed_config.toml (file) above SessionFlags, Project, User, System; stack folds lowest->highest. | `codex-precedence-07-README_md-L24-L46.txt` |
| 8 | `codex-rs/config/src/loader/mod.rs` | L590-L598 | https://github.com/openai/codex/blob/2d42293d1d32079068f1e4ed8aa70fdbf146ec01/codex-rs/config/src/loader/mod.rs#L590-L598 | insert_layer_by_precedence: layers kept in ascending precedence order. | `codex-precedence-08-mod_rs-L590-L598.txt` |
| 9 | `codex-rs/config/src/loader/mod.rs` | L1851-L1856 | https://github.com/openai/codex/blob/2d42293d1d32079068f1e4ed8aa70fdbf146ec01/codex-rs/config/src/loader/mod.rs#L1851-L1856 | Project layers: every folder between project_root and cwd, increasing precedence toward cwd (so nested .codex dirs matter). | `codex-precedence-09-mod_rs-L1851-L1856.txt` |

## Correction to an earlier claim

Earlier bundle text cited `layer_io.rs:24` for the managed path. At this commit the constant is on **L21-L22** (`#[cfg(unix)]` on L21, the constant on L22); L24 is `#[derive(Debug, Clone)]`. The `layer_io.rs:225-230` citation is inside `managed_config_default_path` (L223-L234), and the Unix branch is L224-L228. `local.rs:192-209` falls inside the layer-order block, which runs from L190 to L207 (L209 is a comment).

## What this shows and what it does not

- Shows: on Unix, `/etc/codex/managed_config.toml` is read as `LegacyManagedConfigTomlFromFile` and is appended after the system, user and project layers (local.rs). The README orders it above SessionFlags, Project, User and System.
- Does not show: that a running 0.174.0 binary behaves this way. Nothing was executed. `LoaderOverrides.managed_config_path` can relocate the file (layer_io.rs L70-L73). The README (L21) describes it as a test/override hook, but how a CLI caller sets it was not traced. The README also says the legacy managed file is 'being phased out', so re-verify it on any version bump.
- Inference: the guard's own refusal (exit 43 on any user/project key touching analytics/feedback/otel) is the primary control. The managed layer is defence in depth.
