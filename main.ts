import { Sandbox } from "railway";
import {
  createHash,
  createHmac,
  randomBytes,
  timingSafeEqual,
} from "node:crypto";
import { readFileSync } from "node:fs";
import { createServer } from "node:http";
import { compare, assemble, Invalid } from "./core.js";
const env = process.env,
  key = env.JUDGE_SECRET || "",
  mode = env.MODE || "check",
  base = new URL(env.SITE_URL || "https://rapcher.ir");
if (
  base.protocol !== "https:" ||
  key.length < 48 ||
  !["check", "prepare", "verify", "live"].includes(mode)
)
  throw Error("Check SITE_URL, MODE and JUDGE_SECRET");
const name = "worker-" + randomBytes(5).toString("hex"),
  checkpoint = env.CHECKPOINT || "rapcher-gcc-v1";
const mac = (m: string) => createHmac("sha256", key).update(m).digest("hex");
const wait = (ms: number) => new Promise<void>((r) => setTimeout(r, ms));
let state = "starting",
  stop = false,
  wake = () => {};
process.on("SIGTERM", () => {
  stop = true;
  wake();
  server.close();
  if (active) void active.destroy().catch(() => {});
});
const server = createServer((req, res) => {
  if (req.url === "/health" && req.method === "GET") {
    res.writeHead(200, { "Content-Type": "application/json" });
    res.end(JSON.stringify({ state }));
    return;
  }
  const t = req.headers["x-time"],
    sig = String(req.headers["x-sign"] || "");
  if (
    req.url === "/wake" &&
    req.method === "POST" &&
    typeof t === "string" &&
    /^\d+$/.test(t) &&
    Math.abs(Date.now() / 1000 - Number(t)) < 60 &&
    /^[0-9a-f]{64}$/.test(sig) &&
    timingSafeEqual(Buffer.from(sig), Buffer.from(mac("wake:" + t)))
  ) {
    wake();
    res.writeHead(204).end();
    return;
  }
  res.writeHead(404).end();
});
server.listen(Number(env.PORT || 3000), "0.0.0.0");
async function api(op: string, payload: object = {}) {
  const path = "/api/judge/" + op,
    body = JSON.stringify({ worker: name, ...payload }),
    t = String(Math.floor(Date.now() / 1000)),
    nonce = randomBytes(16).toString("hex");
  const sig = mac(
    [
      "POST",
      path,
      t,
      nonce,
      createHash("sha256").update(body).digest("hex"),
    ].join("\n"),
  );
  const r = await fetch(new URL(path, base), {
    method: "POST",
    body,
    redirect: "error",
    headers: {
      "Content-Type": "application/json",
      Accept: "application/json",
      "X-Time": t,
      "X-Nonce": nonce,
      "X-Sign": sig,
    },
    signal: AbortSignal.timeout(18000),
  });
  if (!r.ok) throw Error("Host " + op + " HTTP " + r.status);
  return r.json() as Promise<any>;
}
const opts = {
  resources: { cpu: 1, memoryGB: 2 },
  idleTimeoutMinutes: 5,
  networkIsolation: "ISOLATED" as const,
};
let active: Sandbox | undefined;
async function withVM<T>(prepare: boolean, fn: (box: Sandbox) => Promise<T>) {
  const box = prepare
    ? await Sandbox.create(opts)
    : await Sandbox.create(checkpoint, opts);
  active = box;
  try {
    if (box.networkIsolation !== "ISOLATED") throw Error("Network policy");
    if (!prepare) await box.files.write("/opt/rapcher.py", runner);
    return await fn(box);
  } finally {
    try {
      await box.destroy();
    } catch {
      console.error("Cleanup failed, inspect sandbox", box.id);
      stop = true;
    }
    active = undefined;
  }
}
async function exec(box: Sandbox, cmd: string, timeoutSec = 45) {
  const r = await box.exec(cmd, { timeoutSec, maxOutputBytes: 2200000 });
  if (r.exitCode !== 0 || r.truncated || r.timedOut) {
    if (mode !== "live")
      console.error("Setup diagnostics", r.stderr.slice(-1400));
    throw Error("Sandbox execution failed");
  }
  return r.stdout;
}
const runner = readFileSync(new URL("../runner.py", import.meta.url), "utf8");
async function build(box: Sandbox, files: object) {
  await box.files.write("/tmp/rapcher-files.json", JSON.stringify(files));
  return JSON.parse(await exec(box, "python3 /opt/rapcher.py compile", 50));
}
async function run(box: Sandbox, input: string, time: number, memory: number, diagnostic=false) {
  if (
    !Number.isInteger(time) ||
    time < 100 ||
    time > 10000 ||
    !Number.isInteger(memory) ||
    memory < 16 ||
    memory > 512
  )
    throw Error("Invalid limits");
  await box.files.write(
    "/tmp/rapcher-stdin",
    Buffer.from(input, "utf8").toString("base64") + "\n",
  );
  const r = JSON.parse(
    await exec(box, "python3 /opt/rapcher.py test " + time + " " + memory + (diagnostic ? " verify" : "")),
  );
  return { ...r, output: Buffer.from(r.output, "base64").toString("utf8") };
}
async function verify() {
  await withVM(false, async (box) => {
    const c = await build(box, {
      "solution.cpp": `#include <iostream>
#include <sys/socket.h>
#include <unistd.h>
#include <cstring>
int main(){ int n; std::cin>>n;
if(n==1){ if(socket(AF_INET,SOCK_STREAM,0)>=0) return 11; if(access("/etc/passwd",F_OK)==0) return 12; if(getuid()==0) return 13; std::cout<<42; }
if(n==2){while(true){}}
if(n==3){for(int i=0;i<1100000;++i)std::cout<<'x';}
if(n==4){volatile char *p=new char[128*1024*1024];for(int i=0;i<128*1024*1024;i+=4096)p[i]=1;}
}`,
    });
    if (c.v !== "OK")
      throw Error("Reference build failed " + c.message.slice(0, 200));
    for (const [input, v] of [
      ["1", "OK"],
      ["2", "TLE"],
      ["3", "OLE"],
      ["4", "MLE"],
    ]) {
      const r = await run(box, input, input === "2" ? 250 : 3000, 48, true);
      if (r.v !== v || (input === "1" && r.output !== "42"))
        throw Error("Isolation check failed " + input + " " + r.v + " exit=" + r.exit + " " + r.diagnostic);
    }
  });
  console.log("VERIFY PASS");
}
async function judge(job: any, progress: (s: string) => Promise<void>) {
  let files;
  try {
    files = await assemble(job);
  } catch (e) {
    if (e instanceof Invalid) return { code: "IF", message: e.message };
    throw e;
  }
  return withVM(false, async (box) => {
    await progress("Compiling");
    const c = await build(box, files);
    if (c.v !== "OK")
      return { code: "CE", message: c.message || c.v, build_ms: c.ms };
    await progress("Running");
    const answers = [],
      s = job.spec;
    for (const t of s.tests) {
      if (stop) throw Error("Stopping");
      const r = await run(box, t.input, +s.time, +s.memory);
      answers.push({
        ms: r.ms,
        kb: r.kb,
        v:
          r.v === "OK"
            ? compare(s.checker, r.output, t.output, +s.epsilon)
              ? "AC"
              : "WA"
            : r.v,
      });
    }
    return { answers, build_ms: c.ms };
  });
}
async function laboratory(job:any){
  let result:any={v:"IE"};
  try{
    await withVM(false,async box=>{
      const c=await build(box,{"solution.cpp":job.source});
      if(c.v!=="OK"){result={v:"CE",message:c.message||c.v};return}
      const r=await run(box,job.stdin,2500,256);
      result={v:r.v,ms:r.ms,kb:r.kb,output:Buffer.from(r.output.slice(0,32000)).toString("base64"),encoding:"base64",truncated:r.output.length>32000};
    });
  }catch{console.warn("Lab unavailable")}
  await api("labresult",{ref:job.ref,lease:job.lease,result});
}
async function processJob(job: any) {
  const lease = { id: job.id, lease: job.lease };
  let stage = "Preparing",
    lost = false;
  const renew = async (s: string) => {
    if (lost) throw Error("Lease expired");
    stage = s;
    await api("renew", { ...lease, state: s });
  };
  const ticker = setInterval(
    () =>
      renew(stage).catch(() => {
        lost = true;
      }),
    30000,
  );
  try {
    const result = await judge(job, renew);
    for (let i = 0; i < 3; i++) {
      try {
        await api("result", { ...lease, ...result });
        break;
      } catch (e) {
        if (i === 2) throw e;
        await wait(1500);
      }
    }
    console.log("Recorded", job.id);
  } catch (e) {
    console.warn("Job failed", job.id, (e as Error).name);
    await api("fail", { ...lease, reason: "Worker or sandbox failure" }).catch(
      () => {},
    );
    if ((e as Error).message === "Sandbox execution failed") stop = true;
    await wait(10000);
  } finally {
    clearInterval(ticker);
  }
}
async function main() {
  await api("ping", { state: mode });
  console.log("HOST PASS");
  if (mode === "check") {
    state = "connected";
    return;
  }
  if (!env.RAILWAY_TOKEN && !env.RAILWAY_API_TOKEN) throw Error("Railway authentication token required");
  if (mode === "prepare") {
    await withVM(true, async (box) => {
      await exec(
        box,
        'test "$(id -u)" = 0 && apt-get update -qq && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq --no-install-recommends g++ python3 bubblewrap libseccomp2 && test -f /sys/fs/cgroup/cgroup.controllers',
        225,
      );
      await box.files.write("/opt/rapcher.py", runner);
      await box.checkpoint(checkpoint);
    });
    console.log("CHECKPOINT SAVED", checkpoint);
  }
  await verify();
  state = "verified";
  await api("ping", { state });
  if (mode !== "live") return;
  state = "polling";
  let idle = 2;
  while (!stop) {
    try {
      const { job } = await api("claim",{lab:true});
      if (job) {
        state = "busy";
        if(job.lab)await laboratory(job);else await processJob(job);
        state = "polling";
        idle = 2;
        continue;
      }
      idle = Math.min(30, idle + 3);
    } catch (e) {
      console.warn("Queue unavailable", (e as Error).message);
      idle = 30;
    }
    await new Promise<void>((r) => {
      const t = setTimeout(r, idle * 1000);
      wake = () => {
        clearTimeout(t);
        r();
      };
    });
  }
  state = "stopped";
  await api("ping", { state }).catch(() => {});
}
main().catch(async (e) => {
  state = "failed";
  console.error(
    mode === "live"
      ? e.name
      : String(e)
          .replaceAll(env.RAILWAY_TOKEN || "__NONE__", "[redacted]")
          .slice(0, 420),
  );
  await api("ping", { state }).catch(() => {});
});
