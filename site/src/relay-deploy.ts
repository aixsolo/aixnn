import type { RelayInput, RelayServer } from "./admin-api";

export type DeployDraft = {
    name: string;
    region: string;
    public_ip: string;
    udp_port: number;
    domain: string;
    ssh_gateway_host: string;
    ssh_gateway_port: number;
    key_ref: string;
    priority: number;
};

export const defaultDeployDraft: DeployDraft = {
    name: "relay-node",
    region: "ap-southeast-sg",
    public_ip: "203.0.113.10",
    udp_port: 19443,
    domain: "relay.example.com",
    ssh_gateway_host: "",
    ssh_gateway_port: 2222,
    key_ref: "node1",
    priority: 10,
};

function parseSocketHostPort(udpAddress: string): { ip: string; port: number } {
    const trimmed = udpAddress.trim();
    if (trimmed.startsWith("[")) {
        const closing = trimmed.indexOf("]");
        if (closing > 1) {
            const ip = trimmed.slice(1, closing);
            const port = Number(trimmed.slice(closing + 2));
            return { ip, port: Number.isFinite(port) && port > 0 ? port : 19443 };
        }
    }
    const lastColon = trimmed.lastIndexOf(":");
    if (lastColon > 0) {
        const ip = trimmed.slice(0, lastColon);
        const port = Number(trimmed.slice(lastColon + 1));
        return { ip, port: Number.isFinite(port) && port > 0 ? port : 19443 };
    }
    return { ip: trimmed || defaultDeployDraft.public_ip, port: 19443 };
}

function parseWssHost(wssUrl: string | null): string {
    if (!wssUrl) return "";
    try {
        return new URL(wssUrl).hostname;
    } catch {
        return "";
    }
}

export function deployDraftFromServer(server: RelayServer): DeployDraft {
    const { ip, port } = parseSocketHostPort(server.udp_address);
    return {
        name: server.name,
        region: server.region,
        public_ip: ip,
        udp_port: port,
        domain: parseWssHost(server.wss_url),
        ssh_gateway_host: server.ssh_gateway_host ?? "",
        ssh_gateway_port: server.ssh_gateway_port ?? 2222,
        key_ref: server.key_ref,
        priority: server.priority,
    };
}

function sanitizedHost(domain: string): string {
    const cleaned = domain.trim().replace(/[^A-Za-z0-9.-]/g, "");
    return cleaned || "relay.example.com";
}

function sanitizedKeyRef(keyRef: string): string {
    const cleaned = keyRef.trim().replace(/[^A-Za-z0-9_.-]/g, "");
    return cleaned || "node1";
}

function sanitizedPort(port: number): number {
    return Number.isInteger(port) && port >= 1 && port <= 65535 ? port : 19443;
}

export function formatUdpAddress(draft: DeployDraft): string {
    const ip = draft.public_ip.trim() || defaultDeployDraft.public_ip;
    const port = sanitizedPort(draft.udp_port);
    return ip.includes(":") && !ip.startsWith("[") ? `[${ip}]:${port}` : `${ip}:${port}`;
}

export function formatWssUrl(draft: DeployDraft): string | null {
    const host = draft.domain.trim().replace(/[^A-Za-z0-9.-]/g, "");
    return host ? `wss://${host}/v1/relay/ws` : null;
}

export function toRelayInput(draft: DeployDraft): RelayInput {
    const sshHost = draft.ssh_gateway_host.trim().replace(/[^A-Za-z0-9.-]/g, "");
    const sshPort = sanitizedPort(draft.ssh_gateway_port || 2222);
    return {
        name: draft.name.trim() || defaultDeployDraft.name,
        region: draft.region.trim() || defaultDeployDraft.region,
        udp_address: formatUdpAddress(draft),
        wss_url: formatWssUrl(draft),
        ssh_gateway_host: sshHost || null,
        ssh_gateway_port: sshHost ? sshPort : null,
        priority: Number.isFinite(draft.priority) ? Math.min(1_000_000, Math.max(0, Math.trunc(draft.priority))) : 10,
        enabled: true,
        key_ref: sanitizedKeyRef(draft.key_ref),
    };
}

export function buildRelayDeploySnippets(draft: DeployDraft) {
    const port = sanitizedPort(draft.udp_port);
    const host = sanitizedHost(draft.domain);
    const sshHost = draft.ssh_gateway_host.trim().replace(/[^A-Za-z0-9.-]/g, "");
    const sshPort = sanitizedPort(draft.ssh_gateway_port || 2222);
    const keyRef = sanitizedKeyRef(draft.key_ref);

    // 若填写了边缘 SSH 网关主机名，则生成控制面卸载环境变量以便中继节点接管 TCP 2222、WebSSH 与控制面一键自动更新。
    const envLines = [
        "mkdir -p /opt/aixnn-relay && cd /opt/aixnn-relay",
        "KEY=$(openssl rand 32 | base64 | tr '+/' '-_' | tr -d '=')",
        "umask 077",
        "cat > .env <<EOF",
        "AIXNN_OPAQUE_RELAY_REGISTRATION_KEY=${KEY}",
        `AIXNN_OPAQUE_RELAY_UDP_PORT=${port}`,
        ...(sshHost
            ? [
                  "AIXNN_CONTROL_PLANE_URL=https://aixnn.com",
                  `AIXNN_RELAY_KEY_REF=${keyRef}`,
                  `AIXNN_SSH_GATEWAY_PORT=${sshPort}`,
                  "AIXNN_SSH_GATEWAY_BIND=0.0.0.0:2222",
                  "AIXNN_WEBSSH_ALLOWED_DOMAIN=aixnn.com",
                  "AIXNN_RELAY_STATE_DIR=/var/lib/aixnn-relay",
              ]
            : []),
        "EOF",
        "chmod 600 .env",
    ];
    const keyAndEnvCommand = envLines.join("\n");

    const composeCommand = [
        "# Ensure Docker network shared_app exists, then build & start:",
        "cd /opt/aixnn-relay",
        "CARGO_BUILD_JOBS=1 docker compose up -d --build",
        "docker logs --tail 20 aixnn-opaque-relay",
        `# Firewall: allow UDP ${port}, TCP 443${sshHost ? `, and TCP ${sshPort} (DNS-only A record for ${sshHost})` : ""}; keep TCP 18082 internal to shared_app`,
    ].join("\n");

    const nginxVhost = [
        "server {",
        "    listen 80;",
        "    listen [::]:80;",
        `    server_name ${host};`,
        "    return 404;",
        "}",
        "",
        "server {",
        "    listen 443 ssl;",
        "    listen [::]:443 ssl;",
        "    http2 on;",
        `    server_name ${host};`,
        "",
        `    ssl_certificate     /etc/nginx/ssl/${host}/fullchain.cer;`,
        `    ssl_certificate_key /etc/nginx/ssl/${host}/private.key;`,
        "",
        "    location = /v1/relay/ws {",
        '        if ($http_upgrade != "websocket") { return 404; }',
        "        set $bad_relay_origin 0;",
        '        if ($http_origin != "") { set $bad_relay_origin 1; }',
        '        if ($http_origin = "https://aixnn.com") { set $bad_relay_origin 0; }',
        "        if ($bad_relay_origin = 1) { return 404; }",
        "        proxy_pass         http://aixnn-opaque-relay:18082;",
        "        proxy_http_version 1.1;",
        "        proxy_set_header   Upgrade           $http_upgrade;",
        '        proxy_set_header   Connection        "upgrade";',
        "        proxy_set_header   Host              $host;",
        "        proxy_set_header   X-Real-IP         $remote_addr;",
        "        proxy_set_header   X-Forwarded-For   $proxy_add_x_forwarded_for;",
        "        proxy_set_header   X-Forwarded-Proto $scheme;",
        "        proxy_read_timeout 3600s;",
        "        proxy_send_timeout 3600s;",
        "        proxy_buffering    off;",
        "    }",
        "",
        "    location = /v1/mdns-ssh/agent-ws {",
        '        if ($http_upgrade != "websocket") { return 404; }',
        '        if ($http_origin != "") { return 403; }',
        "        proxy_pass         http://aixnn-opaque-relay:18082;",
        "        proxy_http_version 1.1;",
        "        proxy_set_header   Upgrade           $http_upgrade;",
        '        proxy_set_header   Connection        "upgrade";',
        "        proxy_set_header   Host              $host;",
        "        proxy_set_header   X-Real-IP         $remote_addr;",
        "        proxy_set_header   X-Forwarded-For   $proxy_add_x_forwarded_for;",
        "        proxy_set_header   X-Forwarded-Proto $scheme;",
        "        proxy_read_timeout 3600s;",
        "        proxy_send_timeout 3600s;",
        "        proxy_buffering    off;",
        "    }",
        "",
        "    location = /v1/mdns-ssh/ws {",
        '        if ($http_upgrade != "websocket") { return 404; }',
        "        set $bad_webssh_origin 1;",
        '        if ($http_origin ~* "^https://mdns-[a-z0-9]+\\.aixnn\\.com$") { set $bad_webssh_origin 0; }',
        "        if ($bad_webssh_origin = 1) { return 403; }",
        "        proxy_pass         http://aixnn-opaque-relay:18082;",
        "        proxy_http_version 1.1;",
        "        proxy_set_header   Upgrade           $http_upgrade;",
        '        proxy_set_header   Connection        "upgrade";',
        "        proxy_set_header   Host              $host;",
        "        proxy_set_header   X-Real-IP         $remote_addr;",
        "        proxy_set_header   X-Forwarded-For   $proxy_add_x_forwarded_for;",
        "        proxy_set_header   X-Forwarded-Proto $scheme;",
        "        proxy_read_timeout 3600s;",
        "        proxy_send_timeout 3600s;",
        "        proxy_buffering    off;",
        "    }",
        "",
        "    location / { return 404; }",
        "}",
    ].join("\n");

    const controlPlaneKeyCommand = [
        "# On control plane host (backend/.env), merge into AIXNN_RELAY_REGISTRATION_KEYS:",
        `AIXNN_RELAY_REGISTRATION_KEYS={"${keyRef}":"<KEY_FROM_RELAY_NODE_ENV>"}`,
        "",
        "# Recreate backend so the key reference becomes active:",
        "docker compose up -d --no-build --force-recreate backend",
    ].join("\n");

    return {
        keyAndEnvCommand,
        composeCommand,
        nginxVhost,
        controlPlaneKeyCommand,
    };
}
