import assert from "node:assert/strict";
import { existsSync, readFileSync, writeFileSync, mkdirSync, symlinkSync, mkdtempSync, rmSync, statSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { spawnSync } from "node:child_process";
const shell = readFileSync(new URL("../src/MagicNet/lib/magicnet/warp.sh", import.meta.url), "utf8");
const bootstrap = readFileSync(new URL("../src/MagicNet/lib/magicnet/singbox_subscribe/bootstrap.sh", import.meta.url), "utf8");
const common = readFileSync(new URL("../src/MagicNet/lib/magicnet/common.sh", import.meta.url), "utf8");
const core = readFileSync(new URL("../src/MagicNet/lib/magicnet/core.sh", import.meta.url), "utf8");
const runtime = readFileSync(new URL("../src/MagicNet/lib/magicnet/runtime_config.sh", import.meta.url), "utf8");
const ui = readFileSync(new URL("./src/components/pages/WireGuardImportCard.vue", import.meta.url), "utf8");
assert.match(ui, /type="file" accept="\.conf,text\/plain"/);
assert.match(ui, /stagePrivatePayload\("tmp",/);
assert.match(ui, /finally\s*\{\s*if \(!await removePrivatePayload/);
assert.match(ui, /redactedCliPreview\("wireguard import-file \[private-payload\]"\)/);
assert.doesNotMatch(ui, /console\.log|localStorage|sessionStorage|fetch\(/);
const root = mkdtempSync(join(tmpdir(), "magicnet-wireguard-"));
try {
  mkdirSync(join(root,"bin"));
  mkdirSync(join(root,".config","magicnet"),{recursive:true});
  mkdirSync(join(root,".config","sing-box"),{recursive:true});
  const jq = spawnSync("sh",["-c","command -v jq"],{encoding:"utf8"});
  assert.equal(jq.status,0,"jq required for actual materialization regression");
  symlinkSync(jq.stdout.trim(),join(root,"bin","jq"));
  const file = join(root,".config","sing-box","config.json");
  const pfile = join(root,".config","magicnet","wireguard-profile.json");
  const base = {outbounds:[{tag:"proxy",type:"selector",outbounds:["direct"]},{tag:"final",type:"selector",outbounds:["proxy","warp"],default:"proxy"},{tag:"direct",type:"direct"}],endpoints:[{tag:"warp",type:"wireguard"}],route:{final:"final"},dns:{final:"remote"}};
  const profile = {enabled:true,endpoint:{tag:"wireguard-import",type:"wireguard",private_key:"fixture-only",address:["10.1.2.3/32"],peers:[{address:"192.0.2.1",port:51820}]}};
  const apply = () => spawnSync("sh",["-s"],{input:bootstrap+"\n"+shell+"\nmagicnet_wireguard_apply_singbox\n",env:{...process.env,MODDIR:root},encoding:"utf8",timeout:5000});
  const applyBoth = () => spawnSync("sh",["-s"],{input:bootstrap+"\n"+shell+"\nmagicnet_warp_apply_unlocked\n",env:{...process.env,MODDIR:root,MAGICNET_WARP_ENABLED:"0"},encoding:"utf8",timeout:5000});
  writeFileSync(file,JSON.stringify(base)); writeFileSync(pfile,JSON.stringify(profile),{mode:0o600});
  for(let i=0;i<2;i++){const r=apply(); assert.equal(r.status,0,r.stderr); assert.equal(r.stdout,"");}
  const active=JSON.parse(readFileSync(file,"utf8"));
  assert.deepEqual(active.endpoints,[base.endpoints[0],profile.endpoint]);
  assert.deepEqual(active.outbounds[0].outbounds,["direct","wireguard-import"]);
  assert.deepEqual(active.outbounds[1].outbounds,["proxy","warp","wireguard-import"]);
  assert.deepEqual(active.route,base.route);
  assert.deepEqual(active.dns,base.dns);
  assert.equal(active.outbounds[1].default,"proxy");
  assert.equal(statSync(file).mode & 0o777,0o600);
  writeFileSync(pfile,JSON.stringify({...profile,enabled:false}));
  assert.equal(apply().status,0);
  assert.deepEqual(JSON.parse(readFileSync(file,"utf8")),base);
  writeFileSync(pfile,"{\"enabled\":true,\"endpoint\":{\"private_key\":\"fixture-only\"}}");
  const before=readFileSync(file,"utf8");
  const bad=apply(); assert.notEqual(bad.status,0); assert.doesNotMatch(bad.stderr,/fixture-only/);
  assert.equal(readFileSync(file,"utf8"),before);

  // A disabled or enabled managed profile must not consume an existing
  // user/subscription endpoint with the reserved name or its selector.
  const collision = {...base, endpoints:[...base.endpoints,{...profile.endpoint,private_key:"existing-fixture"}],
    outbounds:[{...base.outbounds[0],outbounds:["direct","wireguard-import"],default:"wireguard-import"}, ...base.outbounds.slice(1)]};
  for(const enabled of [false,true]){
    writeFileSync(file,JSON.stringify(collision));
    writeFileSync(pfile,JSON.stringify({...profile,enabled}));
    const original=readFileSync(file,"utf8");
    for(const operation of [apply,applyBoth]){
      const attempted=operation();
      assert.notEqual(attempted.status,0,"must reject another owner's reserved endpoint");
      assert.equal(readFileSync(file,"utf8"),original,"must retain exact prior runtime bytes, including WARP");
      assert.doesNotMatch(attempted.stdout+attempted.stderr,/fixture-only|existing-fixture/);
    }
  }

  // The full startup/runtime orchestrators reject before any later policy
  // writer, not just before the WARP helper's own first write.
  for(const orchestrator of ["magicnet_materialize_singbox_runtime","magicnet_apply_runtime_config_unlocked"]){
    writeFileSync(file,JSON.stringify(collision));
    writeFileSync(pfile,JSON.stringify(profile));
    const original=readFileSync(file,"utf8");
    const run=spawnSync("sh",["-s"],{input:[bootstrap,shell,core,runtime,`
      magicnet_prepare_singbox_nodes_unlocked() { :; }
      magicnet_singbox_config_source() { echo magicnet; }
      magicnet_module_disabled() { return 1; }
      magicnet_warn() { :; }
      magicnet_ipset_lkm_prepare() { echo unexpected-writer; }
      magicnet_singbox_chain_apply() { echo unexpected-writer; }
      ${orchestrator}
    `].join("\n"),env:{...process.env,MODDIR:root},encoding:"utf8",timeout:5000});
    assert.notEqual(run.status,0);
    assert.doesNotMatch(run.stdout+run.stderr,/unexpected-writer/);
    assert.equal(readFileSync(file,"utf8"),original);
  }
  const conflicts = [
    {...base,endpoints:[],outbounds:[{...base.outbounds[0],outbounds:["wireguard-import"]},...base.outbounds.slice(1)]},
    {...base,endpoints:[profile.endpoint,profile.endpoint]},
    {...base,outbounds:[...base.outbounds,{type:"direct",tag:"wireguard-import"}]},
  ];
  for(const config of conflicts){
    writeFileSync(file,JSON.stringify(config));
    writeFileSync(pfile,JSON.stringify(profile));
    const before=readFileSync(file,"utf8");
    assert.notEqual(applyBoth().status,0);
    assert.equal(readFileSync(file,"utf8"),before);
  }

  // Fresh-install template: no URLs, no cached subscription nodes, no
  // standalone-config marker. Only an explicitly enabled profile satisfies the source gate.
  const standalone = {
    inbounds:[{type:"mixed",tag:"test-in",listen:"127.0.0.1",listen_port:18080}],
    outbounds:[{type:"selector",tag:"proxy",outbounds:["block"],default:"block"},{type:"block",tag:"block"},{type:"direct",tag:"direct"}],
    route:{final:"proxy"}
  };
  const standaloneProfile={enabled:true,standalone:true,endpoint:{
    tag:"wireguard-import",type:"wireguard",system:false,mtu:1280,
    private_key:Buffer.alloc(32,7).toString("base64"),address:["10.1.2.3/32"],
    peers:[{public_key:Buffer.alloc(32,8).toString("base64"),address:"192.0.2.1",port:51820,allowed_ips:["0.0.0.0/0"],persistent_keepalive_interval:25}]
  }};
  writeFileSync(join(root,"subscribe_bootstrap.sh"),bootstrap);
  const gate=()=>spawnSync("sh",["-s"],{input:'magicnet_source_primitives() { :; }\nmagicnet_lib_dir() { printf "%s\\n" "$MODDIR"; }\nimport() { :; }\n'+common+"\n"+shell+`
    magicnet_singbox_config_source() { echo magicnet; }
    magicnet_singbox_has_subscription() { return 1; }
    magicnet_singbox_config_has_nodes() { return 1; }
    magicnet_cmd_exists() { return 1; }
    magicnet_singbox_restore_last_good() { return 1; }
    magicnet_log() { :; }
    magicnet_singbox_api_has_nodes() { return 1; }
    magicnet_any_subscription_ready && magicnet_prepare_singbox_nodes_unlocked && magicnet_singbox_running_has_nodes
  `,env:{...process.env,MODDIR:root},encoding:"utf8",timeout:5000});
  writeFileSync(file,JSON.stringify(standalone));
  writeFileSync(pfile,JSON.stringify(standaloneProfile));
  const g=gate(); assert.equal(g.status,0,g.stderr);
  assert.equal(apply().status,0);
  const sole=JSON.parse(readFileSync(file,"utf8"));
  assert.equal(sole.outbounds[0].default,"wireguard-import");
  assert.deepEqual(sole.outbounds[0].outbounds,["block","wireguard-import"]);
  if(process.env.MAGICNET_TEST_WIREGUARD_CORE){
    const checked=spawnSync(process.env.MAGICNET_TEST_WIREGUARD_CORE,["check","-c",file],{encoding:"utf8",timeout:20000});
    assert.equal(checked.status,0,checked.stderr);
    console.log("Pinned sing-box core accepted the standalone WireGuard endpoint");
  }
  writeFileSync(pfile,JSON.stringify({...standaloneProfile,enabled:false,standalone:false}));
  assert.notEqual(gate().status,0);
  assert.equal(apply().status,0);
  assert.deepEqual(JSON.parse(readFileSync(file,"utf8")),standalone);


  // Split-tunnel route_cidrs must be inserted before ip_is_private and removed on disable.
  const splitBase = {
    outbounds:[{tag:"proxy",type:"selector",outbounds:["direct"]},{tag:"direct",type:"direct"}],
    route:{final:"proxy",rules:[{action:"sniff"},{ip_is_private:true,outbound:"direct"}]},
    dns:{final:"remote"}
  };
  const splitProfile = {
    enabled:true, standalone:false, route_cidrs:["10.8.0.0/24","192.168.32.0/24"],
    endpoint:{tag:"wireguard-import",type:"wireguard",system:true,name:"wg-magicnet",
      private_key:"fixture-only",address:["10.8.0.2/32"],
      peers:[{address:"192.0.2.1",port:51820,allowed_ips:["10.8.0.0/24","192.168.32.0/24"]}]}
  };
  writeFileSync(file, JSON.stringify(splitBase));
  writeFileSync(pfile, JSON.stringify(splitProfile));
  assert.equal(apply().status, 0);
  const splitActive = JSON.parse(readFileSync(file, "utf8"));
  assert.deepEqual(splitActive.route.rules, [
    {action:"sniff"},
    {ip_cidr:["10.8.0.0/24","192.168.32.0/24"],outbound:"wireguard-import"},
    {ip_is_private:true,outbound:"direct"}
  ]);
  writeFileSync(pfile, JSON.stringify({...splitProfile, enabled:false}));
  assert.equal(apply().status, 0);
  assert.deepEqual(JSON.parse(readFileSync(file, "utf8")).route.rules, splitBase.route.rules);

  // System WireGuard return-path policy routing: sync, table ID rotation on network switch, and cleanup.
  const wgSysConfig = {
    endpoints:[{tag:"wg-home",type:"wireguard",system:true,name:"wghome",address:["10.8.0.2/32"]}],
    outbounds:[{tag:"direct",type:"direct"}],
    route:{final:"direct"}
  };
  writeFileSync(file, JSON.stringify(wgSysConfig));
  const fakeIpDir = join(root, "fake-ip");
  mkdirSync(fakeIpDir, {recursive:true});
  const rulesDb = join(root, "rules4.db");
  const tableFile = join(root, "wghome.table");
  writeFileSync(rulesDb, "0:\tfrom all lookup local\n");
  writeFileSync(tableFile, "440269243\n");
  writeFileSync(join(fakeIpDir, "ip"), `#!/bin/sh
if [ "$1" = "-4" ] || [ "$1" = "-6" ]; then fam="$1"; shift; else fam="-4"; fi
if [ "$1" = "route" ] && [ "$2" = "show" ]; then
  tbl=$(cat "${tableFile}")
  if [ "$fam" = "-4" ] && [ -n "$tbl" ]; then
    echo "10.8.0.0/24 dev wghome table $tbl"
    echo "192.168.32.0/24 dev wghome table $tbl"
  fi
  exit 0
fi
if [ "$1" = "rule" ] && [ "$2" = "show" ]; then
  [ "$fam" = "-4" ] && cat "${rulesDb}"
  exit 0
fi
if [ "$1" = "rule" ] && [ "$2" = "add" ]; then
  # priority P from ADDR lookup TBL
  echo "$4:	from $6 lookup $8" >> "${rulesDb}"
  exit 0
fi
if [ "$1" = "rule" ] && [ "$2" = "del" ]; then
  grep -v -F "$4:	from $6 lookup $8" "${rulesDb}" > "${rulesDb}.tmp" || true
  mv "${rulesDb}.tmp" "${rulesDb}"
  exit 0
fi
exit 0
`, {mode:0o755});
  const runWgRoutes = (fn) => spawnSync("sh", ["-s"], {
    input: bootstrap + "\n" + shell + "\n" + fn + "\n",
    env: {...process.env, MODDIR: root, PATH: fakeIpDir + ":" + process.env.PATH},
    encoding: "utf8",
    timeout: 5000
  });
  let rr = runWgRoutes("magicnet_wireguard_return_routes_sync");
  assert.equal(rr.status, 0, rr.stderr);
  assert.match(readFileSync(rulesDb, "utf8"), /8995:	from 10\.8\.0\.2\/32 lookup 440269243/);
  assert.equal(readFileSync(join(root, ".state", "wireguard-return-rules"), "utf8").trim(), "4|8995|10.8.0.2/32|440269243");
  // Simulate network switch causing sing-box to recreate wghome with a new table ID.
  writeFileSync(tableFile, "1939188722\n");
  rr = runWgRoutes("magicnet_wireguard_return_routes_sync");
  assert.equal(rr.status, 0, rr.stderr);
  const rotatedRules = readFileSync(rulesDb, "utf8");
  assert.doesNotMatch(rotatedRules, /lookup 440269243/);
  assert.match(rotatedRules, /8995:	from 10\.8\.0\.2\/32 lookup 1939188722/);
  // Cleanup on core stop removes rule and state file.
  rr = runWgRoutes("magicnet_wireguard_return_routes_cleanup");
  assert.equal(rr.status, 0, rr.stderr);
  assert.doesNotMatch(readFileSync(rulesDb, "utf8"), /lookup 1939188722/);
  assert.equal(existsSync(join(root, ".state", "wireguard-return-rules")), false);

} finally { rmSync(root,{recursive:true,force:true}); }
