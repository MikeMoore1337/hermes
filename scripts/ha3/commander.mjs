// Use the original #454 catalog functions. No relay server, device or private roots.
import { createInterface } from 'node:readline';
import { readFileSync } from 'node:fs';
import { listApprovedWorkspaces, resolveApprovedWorkspace } from './workspaces.mts';
import { executor } from './executor.mjs';

const catalog = JSON.parse(readFileSync(new URL('./catalog.json', import.meta.url)));
const fixture = (deviceId, name, platform, online = true) =>
  ({deviceId, name, platform, online, paused: false});

const devices = [
  fixture('ha3-fixture-windows', catalog.profiles.sandbox[0].name, 'linux/docker'),
  fixture('h15-hermes-000000000001', catalog.profiles.sandbox[1].name, 'linux/docker'),
  fixture('h15-yfc-000000000002', catalog.profiles.sandbox[2].name, 'linux/docker', false),
  fixture('h454-win-personal-' + '0'.repeat(32), catalog.profiles.personal[0].name, 'win32'),
];

const perform = executor(devices);

function request(name, args) {
  switch (name) {
    case 'list_devices': return {devices};
    case 'list_workspaces': return listApprovedWorkspaces(devices);
    case 'resolve_workspace': return resolveApprovedWorkspace(args, devices);
    default: return perform(name, args);
  }
}

for await (const line of createInterface({input: process.stdin})) {
  const {id, name, args} = JSON.parse(line);
  console.log(JSON.stringify({id, result: await request(name, args)}));
}
