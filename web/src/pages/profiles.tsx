import { useEffect, useState } from "preact/hooks";
import * as api from "../api";
import { takeFlash } from "../flash";
import { Badge, ErrorBox, Notice, ReadOnlyHint } from "../ui";
import { useSession } from "../session";

type Proto = "wireguard" | "openvpn" | "ikev2";

const protocols: { id: Proto; name: string; note: string; phase: string; ready: boolean }[] = [
  { id: "wireguard", name: "WireGuard", phase: "P1 可用", note: "UDP、内核态、配置短；手机/桌面客户端原生支持，扫码即连。", ready: true },
  { id: "openvpn", name: "OpenVPN", phase: "可用（服务端 / 客户端导入）", note: "服务端自带 CA 与证书签发；客户端可粘贴现成 .ovpn 直接接入。", ready: true },
  { id: "ikev2", name: "IKEv2", phase: "P4 可用（服务端）", note: "Windows/iOS/Android 原生支持；用 PSK 认证，客户端只需填服务器、用户名与密钥。", ready: true },
];

export function Profiles() {
  const { readonly } = useSession();
  const [profiles, setProfiles] = useState<api.Profile[]>([]);
  const [proto, setProto] = useState<Proto>("wireguard");
  const [name, setName] = useState("");
  const [role, setRole] = useState<"server" | "client">("server");

  // 服务端
  const [listenPort, setListenPort] = useState("51820");
  const [address, setAddress] = useState("10.181.0.1/24");
  const [mtu, setMtu] = useState("1420");

  // OpenVPN 服务端
  const [ovpnPort, setOvpnPort] = useState("1194");
  const [ovpnNetwork, setOvpnNetwork] = useState("10.8.0.0/24");

  // OpenVPN 客户端：粘贴 .ovpn
  const [ovpnText, setOvpnText] = useState("");

  // IKEv2 服务端
  const [ikeLocalID, setIkeLocalID] = useState("");
  const [ikePool, setIkePool] = useState("10.20.0.0/24");
  const [ikeLAN, setIkeLAN] = useState("");

  // 客户端（导入既有凭据）
  const [clientAddr, setClientAddr] = useState("10.181.0.2/24");
  const [endpoint, setEndpoint] = useState("");
  const [peerPub, setPeerPub] = useState("");
  const [privKey, setPrivKey] = useState("");
  const [mode, setMode] = useState("full");
  // 客户端的"分流"必须给出网段：后端对 split + 空列表直接 422（SPLIT_EMPTY），
  // 而 P1 的表单里没有这个输入 —— 用户选了"分流"必然撞 422。这里补一个输入框，
  // 并在提交前把"空"挡在本地，别让用户白跑一次请求才知道。
  const [splitCidrs, setSplitCidrs] = useState("");

  // cidrList 把"逗号分隔的网段"拆成数组（兼容全角逗号/空白；空项丢弃）。
  function cidrList(): string[] {
    return splitCidrs
      .split(/[,，\s]+/)
      .map((v) => v.trim())
      .filter((v) => v !== "");
  }

  const [issues, setIssues] = useState<api.Issue[]>([]);
  const [err, setErr] = useState<api.ApiError | null>(null);
  const [notice, setNotice] = useState("");
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    // 上一页（实例详情）删除成功后留下的提示：在列表页呈现一次，然后消费掉。
    const flash = takeFlash();
    if (flash) setNotice(flash);
    api.listProfiles().then(setProfiles).catch((e) => setErr(api.toApiError(e)));
  }, []);

  function payload(): api.CreateProfileReq {
    if (proto === "openvpn" && role === "client") {
      return { name: name.trim(), protocol: proto, role, spec: { ovpn_text: ovpnText } };
    }
    if (proto === "ikev2" && role === "server") {
      return {
        name: name.trim(),
        protocol: proto,
        role,
        // IKEv2 走 PSK；local_networks 是允许客户端访问的本机网段（逗号分隔可填多个）。
        spec: {
          local_id: ikeLocalID.trim(),
          pool_cidr: ikePool.trim(),
          local_networks: ikeLAN
            .split(/[,，\s]+/)
            .map((x) => x.trim())
            .filter((x) => x !== ""),
        },
      };
    }
    if (proto === "openvpn" && role === "server") {
      return {
        name: name.trim(),
        protocol: proto,
        role,
        // OpenVPN 服务端只需要端口与网段：CA/证书/tls-crypt 由后端在创建时生成并加密入库。
        spec: { listen_port: Number(ovpnPort), network: ovpnNetwork, proto: "udp" },
      };
    }
    const spec =
      role === "server"
        ? { listen_port: Number(listenPort), address, mtu: Number(mtu) }
        : {
            address: clientAddr,
            mtu: Number(mtu),
            private_key: privKey,
            peer_public_key: peerPub,
            endpoint,
            keepalive: 25,
            mode,
            split_cidrs: cidrList(),
          };
    return { name: name.trim(), protocol: proto, role, spec };
  }

  async function runValidate() {
    setBusy(true);
    setErr(null);
    setNotice("");
    setIssues([]);
    try {
      const list = await api.validateProfile(payload());
      setIssues(list);
      setNotice(list.length === 0 ? "预检通过：可以创建。" : "");
    } catch (e) {
      setErr(api.toApiError(e));
    } finally {
      setBusy(false);
    }
  }

  async function create() {
    setBusy(true);
    setErr(null);
    setNotice("");
    setIssues([]);
    try {
      if (role === "client" && mode === "split" && cidrList().length === 0) {
        setNotice("分流模式至少需要一个网段（逗号分隔，如 192.168.50.0/24）。");
        return;
      }
      const res = await api.createProfile(payload());
      // 私钥只随本次请求提交：提交后立刻从组件状态里抹掉，不在页面上留存。
      setPrivKey("");
      if (res.issues && res.issues.length > 0) {
        setIssues(res.issues);
      }
      if (res.id) {
        location.hash = `#/profiles/${res.id}`;
        return;
      }
      setNotice("");
    } catch (e) {
      const ae = api.toApiError(e);
      setErr(ae);
      setIssues(ae.issues);
    } finally {
      setBusy(false);
    }
  }

  const canCreate = name.trim() !== "" && !busy && !readonly && proto === "wireguard";

  return (
    <div class="stack">
      <ReadOnlyHint />

      <div class="card">
        <div class="card-head">
          <h2>已有实例</h2>
        </div>
        {profiles.length === 0 ? (
          <p class="muted">还没有实例。</p>
        ) : (
          <table class="table">
            <thead>
              <tr>
                <th>名称</th>
                <th>协议</th>
                <th>角色</th>
                <th>状态</th>
                <th>接口</th>
                <th>编号</th>
              </tr>
            </thead>
            <tbody>
              {profiles.map((p) => (
                <tr key={p.id}>
                  <td>
                    <a href={`#/profiles/${p.id}`}>{p.name}</a>
                  </td>
                  <td>{p.protocol}</td>
                  <td>{p.role === "server" ? "服务端" : "客户端"}</td>
                  <td>
                    <Badge status={p.state}>{p.state}</Badge>
                  </td>
                  <td class="mono">{p.iface || "—"}</td>
                  <td class="mono">{p.table_id}</td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </div>

      <div class="card">
        <div class="card-head">
          <h2>新建实例</h2>
        </div>
        <div class="proto-grid">
          {protocols.map((p) => (
            <button
              key={p.id}
              type="button"
              class={`proto${proto === p.id ? " selected" : ""}${p.ready ? "" : " disabled"}`}
              disabled={!p.ready || readonly}
              title={p.ready ? p.note : `${p.phase}：${p.note}`}
              onClick={() => setProto(p.id)}
            >
              <span class="proto-name">{p.name}</span>
              <span class={`badge${p.ready ? " ok" : ""}`}>{p.phase}</span>
              <span class="muted small">{p.note}</span>
            </button>
          ))}
        </div>

        <div class="form-grid">
          <label class="field">
            <span>实例名称</span>
            <input value={name} placeholder="如：回家（NAS 服务端）" onInput={(e) => setName((e.target as HTMLInputElement).value)} />
          </label>

          <label class="field">
            <span>角色</span>
            <select value={role} onChange={(e) => setRole((e.target as HTMLSelectElement).value as "server" | "client")}>
              <option value="server">作为服务端（别人连我）</option>
              <option value="client">作为客户端（连别人，导入凭据）</option>
            </select>
          </label>

          {proto === "openvpn" && role === "client" ? (
            <>
              <label class="field" style={{ gridColumn: "1 / -1" }}>
                <span>.ovpn 内容（需含 &lt;ca&gt;/&lt;cert&gt;/&lt;key&gt; 内联段）</span>
                <textarea
                  rows={10}
                  class="mono"
                  placeholder={"client\nproto udp\nremote vpn.example.com 1194\n<ca>…</ca>\n<cert>…</cert>\n<key>…</key>"}
                  value={ovpnText}
                  onInput={(e) => setOvpnText((e.target as HTMLTextAreaElement).value)}
                />
              </label>
              <p class="muted small" style={{ gridColumn: "1 / -1" }}>
                导入只读取连接参数与内联证书；配置里的 script-security/up/plugin 等会执行命令的指令会被忽略。
              </p>
            </>
          ) : proto === "ikev2" && role === "server" ? (
            <>
              <label class="field">
                <span>本机 IKE 身份（客户端会填它）</span>
                <input value={ikeLocalID} placeholder="vpn.example.com 或公网 IP" onInput={(e) => setIkeLocalID((e.target as HTMLInputElement).value)} />
              </label>
              <label class="field">
                <span>客户端虚拟 IP 池</span>
                <input value={ikePool} onInput={(e) => setIkePool((e.target as HTMLInputElement).value)} />
              </label>
              <label class="field">
                <span>允许访问的本机网段（可留空）</span>
                <input value={ikeLAN} placeholder="192.168.1.0/24，多个用逗号分隔" onInput={(e) => setIkeLAN((e.target as HTMLInputElement).value)} />
              </label>
              <p class="muted small" style={{ gridColumn: "1 / -1" }}>
                需要宿主机安装 strongSwan（<code class="mono">apt install strongswan</code>）并让 charon 运行；「体检」会检查。
                每个对端会自动生成各自的预共享密钥。
              </p>
            </>
          ) : proto === "openvpn" && role === "server" ? (
            <>
              <label class="field">
                <span>监听端口（UDP）</span>
                <input value={ovpnPort} onInput={(e) => setOvpnPort((e.target as HTMLInputElement).value)} />
              </label>
              <label class="field">
                <span>隧道网段</span>
                <input value={ovpnNetwork} onInput={(e) => setOvpnNetwork((e.target as HTMLInputElement).value)} />
              </label>
              <p class="muted small" style={{ gridColumn: "1 / -1" }}>
                CA、服务端证书与 tls-crypt 会在创建时自动生成并加密保存在实例里；对端证书在「新增对端」时签发。
              </p>
            </>
          ) : role === "server" ? (
            <>
              <label class="field">
                <span>监听端口（UDP）</span>
                <input value={listenPort} onInput={(e) => setListenPort((e.target as HTMLInputElement).value)} />
              </label>
              <label class="field">
                <span>隧道网段（本机地址/前缀）</span>
                <input value={address} onInput={(e) => setAddress((e.target as HTMLInputElement).value)} />
              </label>
              <label class="field">
                <span>MTU</span>
                <input value={mtu} onInput={(e) => setMtu((e.target as HTMLInputElement).value)} />
              </label>
            </>
          ) : (
            <>
              <label class="field">
                <span>本机隧道地址</span>
                <input value={clientAddr} onInput={(e) => setClientAddr((e.target as HTMLInputElement).value)} />
              </label>
              <label class="field">
                <span>服务端 Endpoint</span>
                <input value={endpoint} placeholder="vpn.example.com:51820" onInput={(e) => setEndpoint((e.target as HTMLInputElement).value)} />
              </label>
              <label class="field">
                <span>服务端公钥</span>
                <input value={peerPub} placeholder="服务端 PublicKey（44 字符）" onInput={(e) => setPeerPub((e.target as HTMLInputElement).value)} />
              </label>
              <label class="field">
                <span>本机私钥</span>
                <input
                  type="password"
                  value={privKey}
                  placeholder="只随本次请求提交，不会被回显"
                  autoComplete="off"
                  onInput={(e) => setPrivKey((e.target as HTMLInputElement).value)}
                />
              </label>
              <label class="field">
                <span>路由模式</span>
                <select value={mode} onChange={(e) => setMode((e.target as HTMLSelectElement).value)}>
                  <option value="full">全量（全部流量走 VPN）</option>
                  <option value="split">分流（仅指定网段）</option>
                  <option value="lan_only">仅内网</option>
                </select>
              </label>
              {mode === "split" && (
                <label class="field">
                  <span>分流网段（逗号分隔）</span>
                  <input
                    value={splitCidrs}
                    placeholder="192.168.50.0/24, 10.0.0.0/8"
                    onInput={(e) => setSplitCidrs((e.target as HTMLInputElement).value)}
                  />
                </label>
              )}
            </>
          )}
        </div>

        {role === "client" && (
          <p class="muted small">
            客户端角色的私钥只用于本次创建：控制台不留存、不回显、不写浏览器存储。P1 不持久化客户端私钥，
            因此凭据丢失只能重建实例。
          </p>
        )}

        <ErrorBox err={err} issues={issues} />
        <Notice text={notice} />

        <div class="row">
          <button type="button" class="btn" onClick={runValidate} disabled={busy || readonly || name.trim() === ""}>
            预检
          </button>
          <button type="button" class="btn primary" onClick={create} disabled={!canCreate}>
            创建{proto === "wireguard" ? "" : "（不可用）"}
          </button>
        </div>
        <p class="muted small" style={{ marginBottom: 0 }}>
          服务端密钥由服务端生成并加密落库，任何时候都不会回显；创建成功后会自动生成一次变更计划（哈希见实例详情页）。
        </p>
      </div>
    </div>
  );
}
