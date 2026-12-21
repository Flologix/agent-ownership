#!/usr/bin/env node
import { parseArgs } from "node:util";
import { readFileSync } from "node:fs";
import { homedir } from "node:os";
import { join } from "node:path";
import { Gateway, init } from "../src/gateway.js";
import { serve } from "../src/mcp.js";

const { values: v, positionals: [cmd, ...args] } = parseArgs({ allowPositionals: true, options: { dir: { type: "string", default: join(homedir(), ".nebula-gateway") }, account: { type: "string" }, name: { type: "string" }, url: { type: "string" }, trust: { type: "string", multiple: true, default: [] }, "public-port": { type: "string", default: "8821" }, "local-port": { type: "string", default: "8820" } } });
try {
  if (cmd === "init") { init(v.dir, { account: v.account, name: v.name, url: v.url, trust: v.trust, publicPort: +v["public-port"], localPort: +v["local-port"] }); console.log(`Made in ${v.dir}. Now: nebula-gateway start`); }
  else if (cmd === "start") {
    const g = new Gateway(v.dir); await g.listen();
    console.log(`Approve here:  ${g.site}\nPublic side:   127.0.0.1:${g.s.config.publicPort}, for ${g.origin}`);
    if (g.s.setup) console.log(`Setup code:    ${g.s.setup}   (type it on that page to make your passkey; don't give it to an agent)`);
  } else if (cmd === "mcp") serve(v.dir);
  else if (cmd === "connect") {
    const { token, config } = JSON.parse(readFileSync(join(v.dir, "gateway.json"), "utf8"));
    const r = await fetch(`http://localhost:${config.localPort}/agent/link`, { method: "POST", headers: { "content-type": "application/json", authorization: `Bearer ${token}` }, body: JSON.stringify({ server: args[0], code: args[1] }) }).catch(() => { throw new Error("the gateway isn't running: nebula-gateway start"); });
    const j = await r.json(); if (!r.ok) throw new Error(j.error);
    console.log(`Approve it here with your passkey:  ${j.approve_at}\nThen go back to the page that gave you the code.`);
  }
  else { console.log("nebula-gateway init --account <name> --url https://<public address> [--name <you>] [--trust https://<server>]…\nnebula-gateway start\nnebula-gateway connect <server> <code>   (the code is from your account there)\nnebula-gateway mcp        (what your agent runs)"); process.exitCode = cmd ? 1 : 0; }
} catch (e) { console.error(e.message); process.exitCode = 1; }
