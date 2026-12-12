#!/usr/bin/env python3
"""Exercise persistent intent and ownership using real X.509 fixtures."""
import pathlib, subprocess, tempfile
ROOT=pathlib.Path(__file__).resolve().parents[1]
with tempfile.TemporaryDirectory(prefix='magicnet-cert-test-') as tmp:
    root=pathlib.Path(tmp)
    classes=root/'classes'; classes.mkdir()
    subprocess.run(['javac','--release','8','-d',str(classes),str(ROOT/'crates/magicnet-cli/android/CertificatePolicy.java')],check=True)
    # Boot apply must return before invoking Android tools or creating state.
    boot=root/'boot'; boot.mkdir()
    boot_wrapper=boot/'certificate-policy'
    boot_wrapper.write_bytes((ROOT/'src/MagicNet/certificate-policy').read_bytes())
    tools=root/'tools'; tools.mkdir()
    (tools/'id').write_text('#!/bin/sh\nprintf "0\\n"\n')
    (tools/'id').chmod(0o755)
    import os
    env=dict(os.environ, PATH=str(tools)+os.pathsep+os.environ['PATH'])
    subprocess.run(['sh',str(boot_wrapper),'apply'],env=env,check=True)
    assert list(boot.iterdir())==[boot_wrapper]
    boot_config=boot/'.config/magicnet/certificate-policy'
    boot_config.mkdir(parents=True)
    (boot_config/'enabled').write_text('false\n')
    subprocess.run(['sh',str(boot_wrapper),'apply'],env=env,check=True)
    assert not (boot/'.state').exists()
    module=root/'module'; store=root/'store'; removed=root/'removed'
    store.mkdir(); removed.mkdir()
    config=module/'.config/magicnet/certificate-policy'; config.mkdir(parents=True)
    for name,subject in [('11111111.0','/CN=China Test/O=Fixture'),('22222222.0','/CN=Other Test/O=Fixture')]:
        subprocess.run(['openssl','req','-x509','-newkey','rsa:2048','-nodes','-keyout',str(root/'key'),'-out',str(store/name),'-days','1','-subj',subject],check=True,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
    def run(action,ok=True):
        result=subprocess.run(['java','-cp',str(classes),'io.github.magicnet.CertificatePolicy',str(module),str(store),str(removed),action],capture_output=True,text=True)
        assert (result.returncode==0)==ok,result.stderr
        return result.stdout
    (config/'rules').write_text('keyword=CHINA\n')
    assert 'configured=false' in run('status')
    run('apply'); assert not list(removed.iterdir())
    assert 'matched=1' in run('preview')
    run('disable'); run('apply')
    assert [p.name for p in removed.iterdir()]==['11111111.0']
    run('restore'); run('restore'); run('apply'); assert not list(removed.iterdir())
    # Existing user disable must never become module-owned.
    (removed/'11111111.0').write_bytes((store/'11111111.0').read_bytes())
    run('disable'); run('restore'); assert (removed/'11111111.0').exists()
    (removed/'11111111.0').unlink()
    fp=subprocess.check_output(['openssl','x509','-in',str(store/'22222222.0'),'-noout','-fingerprint','-sha256'],text=True).strip().split('=',1)[1]
    (config/'rules').write_text('sha256='+fp+'\n')
    run('disable'); assert (removed/'22222222.0').exists()
    # Changed evidence blocks destructive restore and retains ownership.
    (removed/'22222222.0').write_text('changed')
    run('restore',False)
    assert (module/'.state/certificate-policy/owned/22222222.0').exists()
    (removed/'22222222.0').write_bytes((store/'22222222.0').read_bytes())
    (config/'rules').unlink(); run('restore'); assert not list(removed.iterdir())
    (config/'rules').write_text('subject=O=Fixture,CN=Other Test\n')
    assert 'matched=1' in run('preview')
    # Invoke the production uninstall helper with an isolated module and real backend.
    (config/'rules').write_text('keyword=china\n')
    run('disable')
    wrapper=module/'certificate-policy'
    wrapper.write_text('#!/bin/sh\nexec java -cp "'+str(classes)+'" io.github.magicnet.CertificatePolicy "'+str(module)+'" "'+str(store)+'" "'+str(removed)+'" "$1"\n')
    wrapper.chmod(0o755)
    cli=module/'cli'; cli.write_text('#!/bin/sh\nexit 0\n'); cli.chmod(0o755)
    subprocess.run(['sh','-c','. "$1"; MODDIR=$2; export MODDIR; magicnet_uninstall_cleanup','sh',str(ROOT/'src/MagicNet/lib/magicnet/uninstall.sh'),str(module)],check=True)
    assert not list(removed.iterdir())
    print('PASS: keyword, exact subject/fingerprint, idempotence, durable restore, ownership, conflict recovery')

    # --- Issue 1: status reconciles external trust-store changes (configured vs effective) ---
    (config/'rules').write_text('keyword=O=Fixture\n')   # matches both certificates
    (config/'max-targets').unlink(missing_ok=True)
    run('restore')
    run('disable')
    assert len(list(removed.iterdir())) == 2
    st = run('status')
    assert 'configured=true' in st and 'effective_owned=2' in st and 'drift=false' in st, st
    (removed/'11111111.0').unlink()   # an external actor restored one marker
    st = run('status')
    assert 'effective_owned=1' in st and 'drift=true' in st, st
    (config/'rules').write_text('keyword=china\n')
    run('restore')

    # --- Issue 2: a failed operation publishes normalized state, no raw reason ---
    (config/'rules').write_text('keyword=china\n')
    run('disable')
    (removed/'11111111.0').write_text('changed')   # conflicting external edit
    run('apply', ok=False)
    st = (module/'.state/machines/certificate-policy.state').read_text()
    assert 'phase=failed' in st and 'error=marker_conflict' in st, st
    assert 'changed' not in st and 'Exception' not in st   # raw reason never persisted
    (removed/'11111111.0').write_bytes((store/'11111111.0').read_bytes())
    run('restore')
    assert 'phase=restored' in (module/'.state/machines/certificate-policy.state').read_text()

    # --- Issue 3: excessive matches are refused before any trust-store write ---
    (config/'rules').write_text('keyword=O=Fixture\n')   # matches both certificates
    (config/'max-targets').write_text('1\n')
    before = sorted(p.name for p in removed.iterdir())
    run('disable', ok=False)
    assert sorted(p.name for p in removed.iterdir()) == before   # no partial write
    st = (module/'.state/machines/certificate-policy.state').read_text()
    assert 'phase=failed' in st and 'error=match_limit' in st, st
    (config/'max-targets').unlink()
    run('restore')

    # --- Issue 4: production wrapper treats missing restorecon/am as best-effort ---
    import re, shutil
    java_bin = shutil.which('java')
    tools2 = root/'tools2'; tools2.mkdir()
    (tools2/'id').write_text('#!/bin/sh\nprintf "0\\n"\n')
    (tools2/'id').chmod(0o755)
    (tools2/'java').write_text('#!/bin/sh\nexec "'+java_bin+'" "$@"\n')
    (tools2/'java').chmod(0o755)
    prod = (ROOT/'src/MagicNet/certificate-policy').read_text()
    prod = prod.replace('store=/apex/com.android.conscrypt/cacerts', 'store="'+str(store)+'"')
    prod = prod.replace('[ -d "$store" ] || store=/system/etc/security/cacerts', ':')
    prod = prod.replace('removed=/data/misc/user/0/cacerts-removed', 'removed="'+str(removed)+'"')
    prod = re.sub(
        r'CLASSPATH="\$bridge" /system/bin/app_process[^\n]*\n\s*io\.github\.magicnet\.CertificatePolicy[^\n]*\n',
        'CLASSPATH="$bridge" "'+java_bin+'" -cp "'+str(classes)+'" io.github.magicnet.CertificatePolicy "$MODDIR" "$store" "$removed" "$action"\n',
        prod)
    assert 'app_process' not in prod
    prod_wrapper = module/'certificate-policy-prod'
    prod_wrapper.write_text(prod); prod_wrapper.chmod(0o755)
    (config/'rules').write_text('keyword=china\n')
    run('restore')
    env2 = dict(os.environ, PATH=str(tools2)+os.pathsep+'/bin:/usr/bin')  # sh/java present, no restorecon/am
    result = subprocess.run(['sh', str(prod_wrapper), 'disable'], env=env2, capture_output=True, text=True)
    assert result.returncode == 0, result.stderr + result.stdout
    assert (removed/'11111111.0').exists()
    print('PASS: status drift, normalized failed state, match limit, best-effort post-actions')

    # === Sourcery review follow-ups ===

    # R1: unavailable trust store must be unknown/error, never an empty match set
    # that silently re-enables owned roots.
    (config/'rules').write_text('keyword=china\n')
    (config/'max-targets').unlink(missing_ok=True)
    run('restore'); run('disable')
    assert (removed/'11111111.0').exists()
    store_backup = root/'store_backup'
    shutil.move(str(store), str(store_backup))
    run('apply', ok=False)
    st = (module/'.state/machines/certificate-policy.state').read_text()
    assert 'phase=failed' in st and 'error=store_unavailable' in st, st
    assert (removed/'11111111.0').exists()   # marker preserved, roots not silently re-enabled
    st = run('status')
    assert 'store=unavailable' in st and 'drift=true' in st, st
    shutil.move(str(store_backup), str(store))
    run('restore')

    # R2: malformed/irrelevant max-targets must not block restore.
    run('disable')
    assert (removed/'11111111.0').exists()
    (config/'max-targets').write_text('not-a-number\n')
    run('restore')   # limit is irrelevant when intent is disabled
    assert not (removed/'11111111.0').exists()
    (config/'max-targets').unlink()

    # R3: zero limit is rejected and writes no marker.
    (config/'max-targets').write_text('0\n')
    run('disable', ok=False)
    st = (module/'.state/machines/certificate-policy.state').read_text()
    assert 'phase=failed' in st, st
    assert not (removed/'11111111.0').exists()
    (config/'max-targets').unlink()

    # R4: status reports recorded state even with invalid rules, instead of crashing.
    (config/'rules').write_text('bogus-rule-without-equals\n')
    run('disable', ok=False)
    st = run('status')
    assert 'configured=true' in st and 'rules=invalid' in st and 'drift=true' in st, st
    assert 'phase=' in st
    (config/'rules').write_text('keyword=china\n')
    run('restore')

    # R5: status survives a tampered (symlink) owned marker and reports drift.
    run('disable')
    (removed/'11111111.0').unlink()
    (removed/'11111111.0').symlink_to(root/'does-not-exist')
    st = run('status')
    assert 'effective_owned=0' in st and 'drift=true' in st, st
    (removed/'11111111.0').unlink()
    run('restore')

    # R6/R7: status detects new matching roots and external (unmatched) markers.
    run('disable')
    st = run('status')
    assert 'drift=false' in st, st
    shutil.copy(store/'11111111.0', store/'33333333.0')   # new matching root
    st = run('status')
    assert 'drift=true' in st, st
    (store/'33333333.0').unlink()
    st = run('status')
    assert 'drift=false' in st, st
    shutil.copy(store/'22222222.0', removed/'22222222.0')  # external unmatched marker
    st = run('status')
    assert 'drift=true' in st, st
    (removed/'22222222.0').unlink()
    st = run('status')
    assert 'drift=false' in st, st
    run('restore')

    # R8: lock contention on a mutating action publishes normalized failed state.
    import fcntl
    lock_path = module/'.state/certificate-policy/lock'
    lf = open(lock_path, 'a+')
    fcntl.lockf(lf, fcntl.LOCK_EX | fcntl.LOCK_NB)
    run('disable', ok=False)   # busy lock -> publish failed, do not exit silently
    st = (module/'.state/machines/certificate-policy.state').read_text()
    assert 'phase=failed' in st, st
    fcntl.lockf(lf, fcntl.LOCK_UN); lf.close()
    run('restore')

    # R9: intent/phase disagreement (interrupt between intent write and pending) is drift.
    (config/'enabled').write_text('true\n')
    st = run('status')
    assert 'configured=true' in st and 'drift=true' in st, st
    run('restore')

    # R10: wrapper ignores a present-but-failing am (best-effort, no rc=1).
    tools3 = root/'tools3'; tools3.mkdir()
    (tools3/'id').write_text('#!/bin/sh\nprintf "0\\n"\n'); (tools3/'id').chmod(0o755)
    (tools3/'java').write_text('#!/bin/sh\nexec "'+java_bin+'" "$@"\n'); (tools3/'java').chmod(0o755)
    am_marker = root/'am-called'
    (tools3/'am').write_text('#!/bin/sh\necho called >> "'+str(am_marker)+'"\nexit 1\n'); (tools3/'am').chmod(0o755)
    env3 = dict(os.environ, PATH=str(tools3)+os.pathsep+'/bin:/usr/bin')
    result = subprocess.run(['sh', str(prod_wrapper), 'disable'], env=env3, capture_output=True, text=True)
    assert result.returncode == 0, result.stderr + result.stdout  # failing am ignored
    assert am_marker.exists()   # am was invoked; its failure must not change rc
    print('PASS: sourcery review follow-ups (store unknown, restore limit, zero limit, status resilience, drift coverage, lock failure, intent drift, best-effort am)')
