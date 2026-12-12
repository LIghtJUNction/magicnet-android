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
