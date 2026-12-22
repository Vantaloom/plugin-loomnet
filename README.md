# LoomNet

Several computers used as one: conversations, terminals, files and agents of one machine from another. One package, four plugins that can be switched off one by one.

| Directory | |
| --- | --- |
| `core/` | `builtin.loomnet`: identity, trust, routes over several hops, and the topology shared between machines. |
| `lan/`, `p2p/`, `public/` | The ways to connect: local network and port mapping, hole punching, public TCP. |
| `main.go` | Puts the four into one program, each still runs in a process of its own. |
| `plugins/<plugin id>/` | Manifest and interface of each plugin. |
| `ui/` | Interface code the plugins share. |

- `access` in the manifests says which methods other machines may not call. Every method that changes this machine, its pairings or its permissions belongs there.
- Local development expects the main repository checked out at `../../Vantaloom-ui`: the Go SDK, the generated protocol code and the interface SDK come from there.
- Built and released across 6 platforms (`linux/darwin/windows × amd64/arm64`) by the shared release workflow (`release-plugin.yml` on the `plugin-sdk` branch of `Vantaloom/Vantaloom-plugins`).
