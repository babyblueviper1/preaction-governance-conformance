import { readFileSync } from 'node:fs';
import { verify, httpProvider } from './suite/verify.mjs';
const S = process.argv[2];
const env = JSON.parse(readFileSync(S + '/live-rvr-0.json', 'utf8')).envelope;
const obs = new Uint8Array(readFileSync(S + '/live-observation.txt'));
for (const rpc of ['https://sepolia.base.org', 'https://base-sepolia-rpc.publicnode.com']) {
  try { console.log(rpc, JSON.stringify(await verify(env, obs, httpProvider(rpc)))); } catch (e) { console.log(rpc, 'ERR', e.message); }
}
const bad = new Uint8Array(obs); bad[0] ^= 1;
console.log('tampered observation', JSON.stringify(await verify(env, bad, httpProvider('https://sepolia.base.org'))));
