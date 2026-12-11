import assert from 'node:assert/strict';
import test from 'node:test';
import { automaticRecoveryCommand, availableRecoveryActions, checkedPolicy, parseAutomaticRecovery, parsePlayPolicies, recoveryCommand, watchAutomaticRecoveryStatus } from './src/components/pages/playNetworkRecovery.ts';

const candidate = 'a'.repeat(64);
const entry = { candidate, provider:'oplus', packages:['com.google.android.gms','com.google.android.gsf'], configured:'reject_all', manual_repair_supported:true };
const encode = (data, command = 'network-access.inspect') => JSON.stringify({schema:1, ok:true, command, data});
const inspection = (entries = [entry], records = []) => encode({package_inventory:'observed', providers:[{provider:'oplus',status:'observed'}], entries, recovery:{status:'observed',records}});

test('Play repair dynamically retains the complete shared identity and excludes unrelated apps', () => {
  const parsed = parsePlayPolicies(inspection([entry, {...entry, candidate:'b'.repeat(64), packages:['app.unrelated']}, {...entry,candidate:'c'.repeat(64),packages:[]} ]));
  assert.equal(parsed.rows.length,1);
  assert.deepEqual(parsed.rows[0].packages, entry.packages);
  assert.deepEqual(availableRecoveryActions(parsed.rows[0]),['repair']);
  assert.equal(parsed.observed,true);
});
test('cleared policy remains discoverable via its original journal for rollback', () => {
  const parsed = parsePlayPolicies(inspection([], [{...entry,recorded_phase:'applied'}]));
  assert.equal(parsed.rows[0].candidate,candidate);
  assert.deepEqual(availableRecoveryActions(parsed.rows[0]),[]);
  parsed.rows[0].observed = checkedPolicy(encode({candidate,observed_policy:'recovered_policy'},'network-access.check'),candidate);
  assert.deepEqual(availableRecoveryActions(parsed.rows[0]),['rollback']);
  assert.equal(checkedPolicy(encode({candidate:'b'.repeat(64),observed_policy:'recovered_policy'},'network-access.check'),candidate),'unknown');
});
test('restriction reapplication requires a separate explicit action; uncertain writes allow only rollback', () => {
  const [row] = parsePlayPolicies(inspection([entry],[{...entry,recorded_phase:'applied'}])).rows;
  assert.deepEqual(availableRecoveryActions({...row,observed:'original_policy'}),['reapply','rollback']);
  for(const phase of ['prepared','rollback_prepared']) assert.deepEqual(availableRecoveryActions({...row,phase,observed:'original_policy'}),['rollback']);
  assert.deepEqual(availableRecoveryActions({...row,observed:'policy_conflict'}),[]);
  assert.deepEqual(availableRecoveryActions({...row,observed:'unknown'}),[]);
});
test('malformed identities and failed recovery scans never become a usable repair plan', () => {
  for(const bad of [{...entry,candidate:';id'}, {...entry,packages:['com.google.android.gsf','com.google.android.gms']}, {...entry,provider:'unknown'}]) assert.equal(parsePlayPolicies(inspection([bad])),null);
  assert.equal(parsePlayPolicies(encode({entries:[],providers:[],recovery:{status:'unknown'}})),null);
  assert.equal(parsePlayPolicies(encode({},'service.status')),null);
});
test('machine writes carry explicit confirmation and candidate tokens cannot inject shell commands', () => {
  assert.equal(recoveryCommand('repair',candidate),`--json network-access repair ${candidate} --confirm`);
  assert.equal(recoveryCommand('reapply',candidate),`--json network-access reapply ${candidate} --confirm`);
  assert.equal(recoveryCommand('rollback',candidate),`--json network-access rollback ${candidate} --confirm`);
  assert.equal(recoveryCommand('check',candidate),`--json network-access check ${candidate}`);
  assert.throws(()=>recoveryCommand('repair',';id'));
  assert.throws(()=>recoveryCommand('allow',candidate));
});

test('verified vendor adapters retain Play policies and count as observed', () => {
  for (const provider of ['oplus', 'huawei', 'samsung_wifi', 'samsung_mobile', 'miui_wifi', 'miui_mobile_0', 'miui_mobile_1']) {
    const parsed = parsePlayPolicies(encode({
      package_inventory:'observed', providers:[{provider,status:'observed'}],
      entries:[{...entry,provider}], recovery:{status:'observed',records:[]},
    }));
    assert.equal(parsed.observed,true,provider);
    assert.equal(parsed.rows[0].provider,provider);
    assert.deepEqual(availableRecoveryActions(parsed.rows[0]),['repair']);
  }
  for (const providers of [[{provider:'android',status:'observed'}], [{provider:'huawei',status:'unknown'}], [{provider:'unknown',status:'observed'}]]) {
    assert.equal(parsePlayPolicies(encode({package_inventory:'observed',providers,entries:[],recovery:{status:'observed',records:[]}})).observed,false);
  }
  assert.equal(parsePlayPolicies(inspection([{...entry,provider:['oplus']}])) ,null);
});

test('ConfigUpdater and legacy Google login remain visible without matching similarly named apps', () => {
  for (const name of ['com.google.android.configupdater','com.google.android.gsf.login']) {
    assert.deepEqual(parsePlayPolicies(inspection([{...entry,packages:[name]}])).rows[0].packages,[name]);
  }
  assert.equal(parsePlayPolicies(inspection([{...entry,packages:['com.google.android.gms.fake']}])).rows.length,0);
});

const automatic = {
  enabled:true, phase:'repaired', next_check_seconds:60, last_checked_at:1780000000,
  checked_provider_count:3, restricted_count:2, repaired_count:1, skipped_count:1,
  schedule_seconds:[60,300,900,3600,21600],
};
const autoStatus = (data = automatic, command = 'network-access.automatic') => encode(data,command);

test('automatic status preserves saved scheduler state and nullable unknown values', () => {
  assert.deepEqual(parseAutomaticRecovery(autoStatus()),automatic);
  for (const [enabled, phase, next_check_seconds, last_checked_at] of [
    [true,'waiting',0,null], [true,'clear',21600,1780000000], [true,'partial',300,1780000000],
    [null,'unknown',null,null], [false,'disabled',null,1780000000],
  ]) {
    const data = {...automatic,enabled,phase,next_check_seconds,last_checked_at};
    assert.deepEqual(parseAutomaticRecovery(autoStatus(data)),data);
  }
});

test('malformed automatic status cannot appear enabled or successfully repaired', () => {
  const invalid = [
    {enabled:'true'}, {enabled:undefined}, {phase:'success'}, {phase:['clear']},
    {next_check_seconds:-1}, {next_check_seconds:21601}, {next_check_seconds:0.5},
    {last_checked_at:-1}, {last_checked_at:8640000000001}, {last_checked_at:'1780000000'},
    {checked_provider_count:-1}, {restricted_count:0}, {repaired_count:3},
    {skipped_count:Number.MAX_SAFE_INTEGER+1}, {skipped_count:undefined},
    {schedule_seconds:[]}, {schedule_seconds:[60,300,900,3600]},
    {schedule_seconds:[60,300,900,3600,21601]}, {schedule_seconds:['60',300,900,3600,21600]},
  ];
  for (const fields of invalid) assert.equal(parseAutomaticRecovery(autoStatus({...automatic,...fields})),null,JSON.stringify(fields));
  assert.equal(parseAutomaticRecovery(autoStatus(automatic,'network-access.inspect')),null);
  assert.equal(parseAutomaticRecovery(JSON.stringify({schema:1,ok:false,command:'network-access.automatic',data:automatic})),null);
  assert.equal(parseAutomaticRecovery('not-json'),null);
});

test('automatic status reads are mutation-free and only explicit boolean writes carry confirmation', () => {
  assert.equal(automaticRecoveryCommand(),'--json network-access automatic');
  assert.equal(automaticRecoveryCommand(undefined),'--json network-access automatic');
  assert.equal(automaticRecoveryCommand(true),'--json network-access automatic on --confirm');
  assert.equal(automaticRecoveryCommand(false),'--json network-access automatic off --confirm');
  for (const value of [null,'on','off',';id',0,1,{},[]]) assert.throws(()=>automaticRecoveryCommand(value));
});

test('saved status refresh waits a minute, skips hidden or busy pages, and cleans up on unmount', (context) => {
  context.mock.timers.enable({apis:['setInterval']});
  const visibility = Object.assign(new EventTarget(), {visibilityState:'visible'});
  const commands = [];
  let supported = true;
  let busy = false;
  const stop = watchAutomaticRecoveryStatus(
    () => commands.push(automaticRecoveryCommand()),
    () => supported && !busy,
    visibility,
  );
  context.mock.timers.tick(59_999);
  assert.deepEqual(commands,[]);
  context.mock.timers.tick(1);
  assert.deepEqual(commands,['--json network-access automatic']);

  busy = true;
  context.mock.timers.tick(60_000);
  assert.equal(commands.length,1);
  busy = false;
  visibility.visibilityState = 'hidden';
  context.mock.timers.tick(120_000);
  visibility.dispatchEvent(new Event('visibilitychange'));
  assert.equal(commands.length,1);

  visibility.visibilityState = 'visible';
  visibility.dispatchEvent(new Event('visibilitychange'));
  assert.equal(commands.length,2);
  supported = false;
  context.mock.timers.tick(60_000);
  assert.equal(commands.length,2);

  supported = true;
  stop();
  context.mock.timers.tick(120_000);
  visibility.dispatchEvent(new Event('visibilitychange'));
  assert.deepEqual(commands,Array(2).fill('--json network-access automatic'));
});
