// Agent devices (SES-314): the Claude agents' own Windows account on a home PC, ROMAINE\claude
// in the home domain, holds a TPM key of its own and is a device of its own, `agent-<pc>`.
//
// It is enrolled only on Nelson's approval, never with a bearer token an agent can mint: the
// PC (its machine token, Nelson's own device) files the agent key's public half
// (POST /api/agent-devices/requests), and Nelson decides it as he decides a break-glass
// request (AGT-74): in the window, from an approver device (POST /api/approvals/decide, kind
// agent-device), or on /agent-device/<id> signed in in the browser; never with a bearer token.
// The approval creates the device row, under the PC's sponsor, and revokes any earlier
// agent-<pc>, so a PC has one agent device (ROMAINE-51's one device per PC). The personal
// sign-in's enroll refuses agent- names, so every agent- device row came through an approval.
// Until agents leave his Windows session neither route is a boundary against them: anything
// there can sign the approver's assertion or sign the browser in as him.
//
// What an agent device may do is narrower than a PC's: a machine token, and SSH certificates
// that log in as the agents' own domain account and nothing else. It gets no Azure,
// break-glass or Tailscale token, no PC sign-in (which would sign a browser in as its
// sponsor), files no grant request or agent-device request, and is never an approver.

import { DeviceError, parseEnrollRequest } from "./device-helpers.js";
import { AzureAccessError } from "./azure-access.js";
import type { JWK } from "jose";

/** Every agent device's name starts with this. */
export const AGENT_DEVICE_PREFIX = "agent-";

/** The OS login an agent device's SSH certificates log in as: the agents' domain account, as
 *  Win32-OpenSSH names a domain user (`domain\user`, lowercased; contrib/win32/win32compat/
 *  pwd.c), which is what sshd matches principals against and expands %u to. */
export const AGENT_SSH_LOGIN = "romaine\\claude";

/** The audiences an agent device may ask a token for (src/device-helpers.ts, DEVICE_AUDIENCES). */
export const AGENT_DEVICE_AUDIENCES: ReadonlySet<string> = new Set(["machine", "ssh"]);

/** A request's id as auth issues it: only characters both JSON encoders write the same way. */
export const AGENT_DEVICE_REQUEST_ID = /^adr_[A-Za-z0-9_-]{1,64}$/;

/** A pending request waits this long for a decision. */
export const AGENT_DEVICE_REQUEST_PENDING_SECONDS = 60 * 60;

export function isAgentDevice(name: string): boolean {
  return name.startsWith(AGENT_DEVICE_PREFIX);
}

/** The device name a machine subject (`device:<owner>/<name>`) ends in. */
export function subjectDeviceName(subject: string): string {
  return subject.slice(subject.lastIndexOf("/") + 1);
}

/** The sponsor a machine subject (`device:<owner>/<name>`) names. */
export function subjectOwner(subject: string): string {
  const m = /^device:([^/]+)\/[^/]+$/.exec(subject);
  if (!m) throw new AzureAccessError("not_machine", 403, "a home machine's token is required");
  return m[1];
}

/** The agent device a PC may ask for: agent-<the PC's own device name>. A PC can't name
 *  another PC's agent, and an agent device can't ask for one. */
export function agentDeviceName(pcDevice: string): string {
  if (isAgentDevice(pcDevice)) throw new AzureAccessError("not_machine", 403, "an agent device can't enroll another");
  const name = AGENT_DEVICE_PREFIX + pcDevice;
  if (!/^[a-z0-9][a-z0-9-]{0,62}$/.test(name)) throw new AzureAccessError("invalid_request", 400, "the PC's name is too long for an agent device");
  return name;
}

/** The request a PC files: the public half of the agent account's TPM key, checked as the
 *  personal enroll checks one (EC P-256, no private part). */
export function parseAgentDeviceRequest(pcDevice: string, body: Record<string, unknown>): { name: string; publicKeyJwk: JWK } {
  const name = agentDeviceName(pcDevice);
  try {
    return parseEnrollRequest({ name, public_key_jwk: body.public_key_jwk });
  } catch (e) {
    throw new AzureAccessError("invalid_request", 400, (e as Error).message);
  }
}

/** Whether two stored public keys are the same EC point. */
export function sameKey(a: unknown, b: unknown): boolean {
  const point = (k: unknown) => (k && typeof k === "object" ? k as Record<string, unknown> : {});
  const x = point(a), y = point(b);
  return typeof x.x === "string" && typeof x.y === "string" && x.x === y.x && x.y === y.y;
}

/** The personal sign-in's enroll refuses an agent device's name: only Nelson's approval of a
 *  PC's request makes one. */
export function checkPersonalEnrollName(name: string): void {
  if (isAgentDevice(name)) {
    throw new DeviceError("invalid_request", 403, "an agent device is enrolled only on an administrator's approval: romaine-auth agent-device request");
  }
}

/** Refuses an audience an agent device may not have. */
export function checkAgentAudience(deviceName: string, audience: string): void {
  if (isAgentDevice(deviceName) && !AGENT_DEVICE_AUDIENCES.has(audience)) {
    throw new DeviceError("audience_not_allowed", 403, `an agent device can't ask for a ${audience} token`);
  }
}

/** The SSH login rule both the grants route and certificate issuance apply: an agent device
 *  logs in only as the agents' account, and no other device is granted that account. */
export function checkAgentSshUser(deviceName: string, user: string): void {
  if (isAgentDevice(deviceName) && user !== AGENT_SSH_LOGIN) {
    throw new DeviceError("access_denied", 403, `an agent device logs in only as ${AGENT_SSH_LOGIN}`);
  }
  if (!isAgentDevice(deviceName) && user === AGENT_SSH_LOGIN) {
    throw new DeviceError("access_denied", 403, `only an agent device logs in as ${AGENT_SSH_LOGIN}`);
  }
}

/** Refuses a request an agent device may not file (Azure access, break-glass, continue): those are
 *  Nelson's PCs' to file, and the host running as him enforces them for a session. */
export function checkNotAgentMachine(deviceName: string, what: string): void {
  if (isAgentDevice(deviceName)) throw new AzureAccessError("not_machine", 403, `an agent device can't request ${what}`);
}

/** The table, created at startup if missing, as break_glass_grant is. Rows are kept as the
 *  audit record of every request and decision. */
export const AGENT_DEVICE_SCHEMA_SQL = `
CREATE TABLE IF NOT EXISTS "agent_device_request" (
  "id" text PRIMARY KEY,
  "machine_subject" text NOT NULL,
  "pc_device" text NOT NULL,
  "agent_name" text NOT NULL,
  "public_key_jwk" jsonb NOT NULL,
  "status" text NOT NULL DEFAULT 'pending',
  "created_at" timestamp NOT NULL DEFAULT now(),
  "request_expires_at" timestamp NOT NULL,
  "decided_at" timestamp,
  "decided_by_email" text,
  "device_id" text
);
CREATE INDEX IF NOT EXISTS "agent_device_request_machine" ON "agent_device_request" ("machine_subject", "status");
`;

export type AgentDeviceRequestStatus = "pending" | "approved" | "denied" | "expired";

/** A request's status as of now: a pending one past its wait has expired. */
export function agentRequestStatus(row: { status: string; requestExpiresAt: Date }, now: Date): AgentDeviceRequestStatus {
  if (row.status === "pending" && row.requestExpiresAt.getTime() <= now.getTime()) return "expired";
  return row.status as AgentDeviceRequestStatus;
}

export interface AgentDeviceRequestRow {
  id: string;
  machineSubject: string;
  pcDevice: string;
  agentName: string;
  status: string;
  requestExpiresAt: Date;
  decidedByEmail: string | null;
  deviceId: string | null;
}

/** What the filing PC reads back. Approved, it carries the registration the agent account
 *  saves (romaine-auth agent-device adopt): its device id, name, token URL and subject. */
export function agentRequestJson(row: AgentDeviceRequestRow, now: Date, tokenUrl: string) {
  const status = agentRequestStatus(row, now);
  return {
    id: row.id,
    status,
    pc: row.pcDevice,
    name: row.agentName,
    request_expires_at: Math.floor(row.requestExpiresAt.getTime() / 1000),
    decided_by: row.decidedByEmail,
    ...(status === "approved" && row.deviceId ? {
      registration: {
        device_id: row.deviceId,
        name: row.agentName,
        token_url: tokenUrl,
        machine_subject: `device:${subjectOwner(row.machineSubject)}/${row.agentName}`,
      },
    } : {}),
  };
}
