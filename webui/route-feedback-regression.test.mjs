import { enrichPlayPackages } from "./src/composables/networkEvidence.ts";
import assert from "node:assert/strict";
import { summarizeRoutingFeedback, sanitizeRoutingFeedbackLog } from "./src/composables/issueDrafts.ts";

// Reproduce #304/#305: oldest Google connection must survive unrelated recent noise.
const many = [{metadata:{host:'play.google.com',processPath:'/system/bin/app_process64 (10093)',network:'tcp',type:'tun/tun-in'},chains:['private-provider','google-proxy'],rule:'route(google-proxy)'},
  ...Array.from({length:100},(_,i)=>({metadata:{host:`domestic${i}.example.cn`,processName:'other',network:'tcp'},chains:['direct','cn-direct'],rule:'route(cn-direct)'}))];
const focused = summarizeRoutingFeedback(JSON.stringify({connections:many}));
assert.match(focused,/route\.1 .*play\.google\.com/);
assert.match(focused,/google_related_routes=1/);
assert.match(focused,/package-unavailable app_process64/);
assert.doesNotMatch(focused,/private-provider/);
assert.match(sanitizeRoutingFeedbackLog('outbound/trojan[PrivateProviderUnusualName] failed'),/\[selected-node\]/);
assert.doesNotMatch(sanitizeRoutingFeedbackLog('outbound/trojan[PrivateProviderUnusualName] failed'),/PrivateProviderUnusualName/);

// #467: an autofill domain is not evidence that the Play Store connected.
const ids = new Map([[10123, ["com.android.vending"]], [10124, ["com.google.android.gms"]]]);
function report(metadata, limit = 24) {
  const payload = JSON.stringify({ connections: metadata.map(item => ({ metadata: item })) });
  return summarizeRoutingFeedback(enrichPlayPackages(payload, ids), limit);
}
const autofill = { host: "content-autofill.googleapis.com", processPath: "10999" };
const missing = report([autofill, { processName: "10123" }, { processPath: "app_process64 (10997)" }]);
assert.match(missing, /google_related_routes=1/);
assert.match(missing, /play_store_routes=0/);
assert.match(missing, /play_services_routes=0/);
assert.match(missing, /play_app_status=not_tested/);
assert.doesNotMatch(missing, /10999|10123|10997/);

const priority = report([autofill, { uid: "10124" }, { processPath: "10123" }, { processPath: "10123" }], 2);
assert.match(priority, /play_store_routes=1/);
assert.match(priority, /play_services_routes=1/);
assert.match(priority, /route\.1 seen=2 app=com\.android\.vending /);
assert.match(priority, /route\.2 seen=1 app=com\.google\.android\.gms /);
assert.doesNotMatch(priority, /1012[34]|10999|autofill/);
const unrelated = report([
  { processPath: "com.android.vending.other (10123)" },
  { processPackageName: "com.example.app", uid: 10123 },
  { processName: "com.example.other", uid: 10123 },
  { packageNames: ["com.example.another"], uid: 10123 },
  { uid: 10123, processPath: "10124" },
]);
assert.match(unrelated, /play_store_routes=0/);
assert.match(unrelated, /play_services_routes=0/);
assert.match(unrelated, /app=com\.example\.app /);
assert.doesNotMatch(unrelated, /10123|10124/);
