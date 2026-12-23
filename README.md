# LoomNet

Several computers used as one: conversations, terminals, files and agents of one machine from another. One package, four plugins that can be switched off one by one.

| Directory | |
| --- | --- |
| `core/` | `builtin.loomnet`: identity, trust, routes over several hops, and the topology shared between machines. |
| `lan/`, `p2p/`, `public/` | The ways to connect: local network and port mapping, hole punching, public TCP. |
| `main.go` | Puts the four into one program, each still runs in a process of its own. |
| `plugins/<plugin id>/` | Manifest and interface of each plugin. |
| `ui/` | Interface code the plugins share. |
| `reason/` | The numbered reasons below. |
| `egress/`, `portmap/`, `delivery/` | Dialling through the user's proxy, port mapping on the router, and whether a failed request may already have run. Shared by the plugins, owned by none. |
| `hubtest/` | A Hub and a kernel for tests. |

- `access` in the manifests says which methods other machines may not call. Every method that changes this machine, its pairings or its permissions belongs there.
- Local development expects the main repository checked out at `../../Vantaloom-ui`: the Go SDK, the generated protocol code and the interface SDK come from there.
- Built and released across 6 platforms (`linux/darwin/windows × amd64/arm64`) by the shared release workflow (`release-plugin.yml` on the `plugin-sdk` branch of `Vantaloom/Vantaloom-plugins`).

## Reason codes / 原因编号

Every failure that has a known cause carries one of these codes. It travels in front of the text, `[code?key=value] text：technical detail`, through the string fields of the protocol, to the interface and to the Hub. The Hub opens the tutorial section of the same name, so a code is never renamed and never changes its meaning; new ones may be added. The code lives in `reason/`.

| Code | Shown as | When |
| --- | --- | --- |
| `signed-out` | 还没有登录 Hub | No Hub account on this computer, or the sign-in has expired. |
| `hub-unreachable` | 连不上 Hub | No answer from the Hub, directly or through the proxy. |
| `auth-pending` | 等待对方批准 | The link has been asked for and not been answered. |
| `auth-denied` | 对方没有同意 | The other side refused, or this computer blocked the device. |
| `source-offline` | 发起连接的电脑不在线 | The computer the link starts from is not on the Hub. |
| `target-offline` | 对方的电脑不在线 | The other computer is not on the Hub. |
| `relay-unavailable` | 指定的中转电脑现在用不了 | The relay chosen for this link has no open entry. |
| `relay-handshake` | 到了中转电脑，但没能接通对方 | The relay answers, the far end does not. |
| `direct-failed` | 直接连接没有成功 | A direct attempt did not complete. See the optional stage below. |
| `direct-failed?stage=probe` | 已交换地址，未收到有效对端探测包 | No verified peer probe was observed before timeout. Check UDP on both ends or use a reachable public entry. |
| `direct-failed?stage=handshake` | 已收到有效对端探测包，QUIC 握手超时 | A peer probe arrived but no session was established before timeout. Check QUIC connectivity. |
| `udp-blocked` | 这个网络挡住了直接打洞 | One of the two networks lets no UDP out. |
| `symmetric-nat` | 两边的网络都不支持直接打洞 | Both routers use a new port for every destination. |
| `public-port-closed` | 对方的入口没有回应 | Nothing answers at the public address. On the computer with the entry: the Hub could not connect to it from outside. |
| `entry-blocked` | 连到了对方的入口，但加密连接被中断 | TCP connects, then the encrypted connection is cut or answered by something else. |
| `port-in-use` | 入口的端口被别的程序占用 | `port`, `owner` (if known) and `suggest`, a free port. |
| `port-denied` | 系统不让普通程序使用这个端口 | Ports below 1024 on Linux and macOS, reserved ones on Windows. `port` and `suggest`. |
| `nic-offline` | 选定的网卡没有连上网 | The network adapter of the entry has no address. |
| `key-mismatch` | 对方的身份和登记的不一致 | The key does not match the one registered on the Hub. The connection is dropped. |
| `proxy-unavailable` | 你设置的代理连不上 | The proxy cannot be resolved or reached. There is no fallback to a direct connection. |
| `proxy-auth` | 代理的账号或密码不对 | The proxy answers 407. |
| `proxy-refused` | 代理不允许这个连接 | The proxy answers 403 or another 4xx. |

The parameter `side` says where the problem is, `this` computer or the `other` one. It comes with `udp-blocked`, and with every reason that the computer at the start of a link reports to the one at its end. With `side=other` these read differently:

| Code | Shown as |
| --- | --- |
| `udp-blocked?side=other` | 对方的网络挡住了直接打洞 |
| `public-port-closed?side=other` | 外面的电脑连不到这台电脑的入口 |
| `entry-blocked?side=other` | 对方连到了入口，但加密连接被中断 |
| `proxy-unavailable?side=other` | 对方设置的代理连不上 |
| `proxy-auth?side=other` | 对方代理的账号或密码不对 |
| `proxy-refused?side=other` | 对方的代理不允许这个连接 |

## Hole punching through the Hub

Two approved computers without any route between them swap their addresses over the Hub's signalling connection. The Hub fills in `from`, relays only within one account, and only between computers with an approved link. Both ends sign what they send and check it against the registered key, so the Hub cannot alter it.

```text
A → Hub → B   {"type":"loom-offer", "to":"<machine B>","payload":{"v":1,"id":"<24 hex>","offer":{"targetNodeId","senderNodeId","senderSpki","kind":"offer","capsule","senderUnixMs","ed25519Signature"}}}
B → Hub → A   {"type":"loom-answer","to":"<machine A>","payload":{"v":1,"id":"<same>","accepted":true,"answer":"vtl-p2p-answer://…"}}
              {"type":"loom-answer","to":"<machine A>","payload":{"v":1,"id":"<same>","accepted":false,"code":"<reason code>"}}
Hub → A       {"type":"loom-nack",  "to":"<machine A>","payload":{"v":1,"id":"<same>","code":"<reason code>"}}   not relayed
```

B starts punching when it answers, A when the answer arrives, both for 15 seconds. A waits 12 seconds for the answer. Without a `loom-nack` it learns that B is offline from the topology instead.
