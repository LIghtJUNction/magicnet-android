import { expect, test } from '@playwright/test';

async function mount(page, failure = '', {automatic = false, inspect = true} = {}) {
  await page.addInitScript(({failure,automatic}) => {
    localStorage.setItem('magicnet.webui.onboarding.v1','dismissed');
    window.__playRecovery = {
      phase:'new',restricted:true,writes:[],failure,commands:[],
      automaticEnabled:true,automaticReads:0,automaticWrites:[],automaticFailure:'',
    };
    const candidate='a'.repeat(64);
    const packages=['com.google.android.gms','com.google.android.gsf'];
    window.ksu={spawn(command,_args,_options,callbackName){setTimeout(()=>{
      const f=window.__playRecovery;
      let output='', errno=0;
      const envelope=(command,data)=>JSON.stringify({schema:1,ok:true,command,data});
      const request=command.match(/--json capabilities|--json network-access (?:automatic(?: (?:on|off))?(?: --confirm)?|[a-z-]+)/)?.[0];
      if(request) f.commands.push(request);
      if(command.includes('--json capabilities')) output=envelope('machine.capabilities',{
        commands:[...['repair','check','reapply','rollback'].map(a=>`network-access.${a}`),...(automatic?['network-access.automatic']:[])],
      });
      else if(command.includes('--json network-access automatic')) {
        const setting=command.match(/--json network-access automatic (on|off)/)?.[1];
        if(setting) {
          f.automaticWrites.push(request);
          if(!command.includes(' --confirm')) {
            errno=1;
            output=JSON.stringify({schema:1,ok:false,command:'machine.error',error:{code:'confirmation_required'}});
          } else f.automaticEnabled=setting==='on';
        } else f.automaticReads++;
        if(!errno) {
          const status={
            enabled:f.automaticEnabled,phase:f.automaticEnabled?'clear':'disabled',
            next_check_seconds:f.automaticEnabled?60:null,last_checked_at:Math.floor(Date.now()/1000),
            checked_provider_count:2,restricted_count:0,repaired_count:0,skipped_count:0,
            schedule_seconds:[60,300,900,3600,21600],
          };
          if(f.automaticFailure==='malformed') {status.phase='repaired';status.repaired_count=1;}
          output=envelope('network-access.automatic',status);
        }
      }
      else if(command.includes('--json network-access inspect')) output=envelope('network-access.inspect',{
        package_inventory:'observed',providers:[{provider:'oplus',status:failure==='unsupported'?'unsupported':'observed'}],
        entries: f.restricted && failure!=='unsupported' ? [{candidate,provider:'oplus',packages,configured:'reject_all',manual_repair_supported:true}] : [],
        recovery:{status:'observed',records:f.phase==='new'?[]:[{candidate,provider:'oplus',packages,recorded_phase:f.phase}]},
      });
      else if(command.includes('--json network-access check')) output=envelope('network-access.check',{candidate,observed_policy:f.restricted?'original_policy':'recovered_policy'});
      else if(/--json network-access (repair|reapply|rollback)/.test(command)){
        const action=command.match(/--json network-access (repair|reapply|rollback)/)[1];
        f.writes.push(action);
        if(f.failure==='write') {errno=1;output=JSON.stringify({schema:1,ok:false,command:'machine.error',error:{code:'repair_not_effective',message:'private device exception'}});}
        else {f.restricted=action==='rollback';f.phase=action==='rollback'?'rolled_back':'applied';output=envelope(`network-access.${action}`,{candidate,configured_verified:true,changed:true});}
      }
      const cb=window[callbackName];if(output) cb.stdout.emit('data',output);cb.emit('exit',errno);
    },0);}};
  },{failure,automatic});
  await page.goto('/#/tools',{waitUntil:'networkidle'});
  await page.getByText('Play 商店联网修复',{exact:true}).click();
  if(inspect) await page.getByRole('button',{name:'检查联网限制',exact:true}).click();
}

test('confirmed Play recovery, explicit reapplication and rollback retain the shared scope',async({page})=>{
  await mount(page);
  await expect(page.getByRole('button',{name:'解除联网限制',exact:true})).toBeVisible();
  expect(await page.evaluate(()=>window.__playRecovery.writes)).toEqual([]);
  await page.getByRole('button',{name:'解除联网限制',exact:true}).click();
  const panel=page.locator('.mn-panel-warn');
  await expect(panel).toContainText('com.google.android.gms');
  await expect(panel).toContainText('com.google.android.gsf');
  expect(await page.evaluate(()=>window.__playRecovery.writes)).toEqual([]);
  await page.getByRole('button',{name:'确认执行',exact:true}).click();
  await expect(page.getByText('系统策略已回读确认。现在打开 Play 商店，测试搜索和下载。',{exact:true})).toBeVisible();
  await expect(page.getByRole('button',{name:'恢复原限制',exact:true})).toBeVisible();
  expect(await page.evaluate(()=>window.__playRecovery.writes)).toEqual(['repair']);
  await page.evaluate(()=>{window.__playRecovery.restricted=true;});
  await page.getByRole('button',{name:'检查联网限制',exact:true}).click();
  await expect(page.getByRole('button',{name:'重新解除限制',exact:true})).toBeVisible();
  expect(await page.evaluate(()=>window.__playRecovery.writes)).toEqual(['repair']);
  await page.getByRole('button',{name:'重新解除限制',exact:true}).click();
  await page.getByRole('button',{name:'确认执行',exact:true}).click();
  await expect(page.getByText('系统策略已解除',{exact:true})).toBeVisible();
  await page.getByRole('button',{name:'恢复原限制',exact:true}).click();
  await page.getByRole('button',{name:'确认执行',exact:true}).click();
  await expect(page.getByText('已恢复原联网策略。',{exact:true})).toBeVisible();
  expect(await page.evaluate(()=>window.__playRecovery.writes)).toEqual(['repair','reapply','rollback']);
  const publicState=await page.evaluate(async()=>{
    const {state}=(await import('/src/composables/useMagicNet.ts')).useMagicNet();
    return JSON.stringify([state.output,state.lastCommand,state.operationCapture,localStorage,sessionStorage]);
  });
  expect(publicState).not.toContain('com.google.android');
  expect(publicState).not.toContain('a'.repeat(64));
  expect(await page.evaluate(()=>document.documentElement.scrollWidth>document.documentElement.clientWidth+1)).toBe(false);
});

test('unsupported platforms have no write button or success claim',async({page})=>{
  await mount(page,'unsupported');
  await expect(page.getByText(/无法确认厂商联网限制。.*移动数据、Wi-Fi 和后台联网权限/)).toBeVisible();
  await expect(page.getByRole('button',{name:'解除联网限制',exact:true})).toHaveCount(0);
  expect(await page.evaluate(()=>window.__playRecovery.writes)).toEqual([]);
});

test('failed policy writes stay visible as failures without publishing device errors',async({page})=>{
  await mount(page,'write');
  await page.getByRole('button',{name:'解除联网限制',exact:true}).click();
  await page.getByRole('button',{name:'确认执行',exact:true}).click();
  await expect(page.getByRole('status').filter({hasText:'操作未确认成功，请重新检查。'})).toBeVisible();
  await expect(page.locator('body')).not.toContainText('private device exception');
  expect(await page.evaluate(()=>window.__playRecovery.restricted)).toBe(true);
});

test('automatic recovery negotiates capability, opens read-only and confirms a persistent off setting',async({page})=>{
  await mount(page,'',{automatic:true,inspect:false});
  const toggle=page.getByRole('checkbox',{name:'自动恢复联网',exact:true});
  await expect(toggle).toBeChecked();
  await expect(toggle).toBeEnabled();
  await expect(page.getByText('已检查的系统策略正常',{exact:true})).toBeVisible();
  const initial=await page.evaluate(()=>window.__playRecovery);
  expect(initial.commands.indexOf('--json capabilities')).toBeGreaterThanOrEqual(0);
  expect(initial.commands.indexOf('--json network-access automatic')).toBeGreaterThan(initial.commands.indexOf('--json capabilities'));
  expect(initial.commands.filter(command=>command.startsWith('--json network-access'))).toEqual(['--json network-access automatic']);
  expect(initial.automaticWrites).toEqual([]);
  expect(initial.writes).toEqual([]);

  await toggle.click();
  await expect(toggle).not.toBeChecked();
  await expect(toggle).toBeEnabled();
  await expect(page.getByText('自动恢复已关闭',{exact:true})).toBeVisible();
  expect(await page.evaluate(()=>window.__playRecovery.automaticWrites)).toEqual(['--json network-access automatic off --confirm']);
  expect(await page.evaluate(()=>window.__playRecovery.automaticEnabled)).toBe(false);

  // The existing visibility refresh reads the saved setting without a policy probe.
  await page.evaluate(()=>document.dispatchEvent(new Event('visibilitychange')));
  await expect.poll(()=>page.evaluate(()=>window.__playRecovery.automaticReads)).toBe(2);
  await expect(toggle).not.toBeChecked();
  await expect(page.getByText('自动恢复已关闭',{exact:true})).toBeVisible();
  expect(await page.evaluate(()=>window.__playRecovery.commands.filter(command=>command.startsWith('--json network-access')))).toEqual([
    '--json network-access automatic',
    '--json network-access automatic off --confirm',
    '--json network-access automatic',
  ]);
  expect(await page.evaluate(()=>window.__playRecovery.writes)).toEqual([]);
});

test('malformed automatic status clears stale success and does not confirm the setting',async({page})=>{
  await mount(page,'',{automatic:true,inspect:false});
  const toggle=page.getByRole('checkbox',{name:'自动恢复联网',exact:true});
  await expect(toggle).toBeChecked();
  await expect(toggle).toBeEnabled();
  await expect(page.getByText('已检查的系统策略正常',{exact:true})).toBeVisible();
  await page.evaluate(()=>{window.__playRecovery.automaticFailure='malformed';});
  await toggle.click();

  await expect(page.getByText('自动恢复设置未确认，请重试。',{exact:true})).toBeVisible();
  await expect(page.getByText('自动恢复状态暂不可用。',{exact:true})).toBeVisible();
  await expect(toggle).toBeDisabled();
  expect(await toggle.evaluate(input=>input.indeterminate)).toBe(true);
  await expect(page.getByText('已检查的系统策略正常',{exact:true})).toHaveCount(0);
  await expect(page.getByText('自动恢复已关闭',{exact:true})).toHaveCount(0);
  await expect(page.getByText('已解除 1 项系统限制',{exact:true})).toHaveCount(0);
  expect(await page.evaluate(()=>window.__playRecovery.automaticWrites)).toEqual(['--json network-access automatic off --confirm']);
  expect(await page.evaluate(()=>window.__playRecovery.automaticReads)).toBe(2);
  expect(await page.evaluate(()=>window.__playRecovery.writes)).toEqual([]);
});

test('Play feedback shortcut preserves an existing report and explains how to check access', async ({ page }) => {
  await page.addInitScript(() => localStorage.setItem('magicnet.webui.onboarding.v1', 'dismissed'));
  await page.goto('/', { waitUntil: 'networkidle' });
  await page.evaluate(async () => {
    const { state } = (await import('/src/composables/useMagicNet.ts')).useMagicNet();
    state.issueReporter.open = true;
  });
  const shortcut = page.getByRole('button', { name: '填写 Google Play 故障' });
  const note = page.locator('#issue-summary');
  await note.fill('商店可以搜索，无法下载');
  await expect(shortcut).toBeDisabled();
  await expect(note).toHaveValue('商店可以搜索，无法下载');
  await note.fill('');
  await shortcut.click();
  await expect(note).toHaveValue('Google Play 商店加载失败');
  await expect(page.getByText(/先到「工具 → Play 商店联网修复」/)).toBeVisible();
  await expect(shortcut).toBeDisabled();
});
