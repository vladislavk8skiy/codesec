#!/usr/bin/env python3
"""Verify the real Compose stack after scripts/gitlab-setup.py push/verify.

Creates a business report, records an uncertain expert decision and performs
another real scan of the same commit. --fault-isolation additionally stops only
expert-db, sends a real GitLab push, and always restarts the database.
"""
import argparse
import hashlib
import importlib.util
import json
from pathlib import Path
import re
import subprocess
import time
import urllib.request

ROOT = Path(__file__).resolve().parents[1]

def load_setup():
    spec = importlib.util.spec_from_file_location('gitlab_setup', ROOT/'scripts/gitlab-setup.py')
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module

SETUP = load_setup()
ENV = SETUP.read_env(ROOT/'.local/compose.env')
BASE = 'http://127.0.0.1:' + ENV.get('EXPERT_PORT', '8080')

def request(path, method='GET', data=None):
    body = json.dumps(data).encode() if data is not None else None
    with urllib.request.urlopen(urllib.request.Request(BASE+path, body, {'Content-Type':'application/json'}, method=method), timeout=15) as r:
        return r.read()

def api(path, method='GET', data=None):
    return json.loads(request(path, method, data))

def until(fn, timeout=180):
    end=time.monotonic()+timeout
    while time.monotonic()<end:
        result=fn()
        if result:
            return result
        time.sleep(1)
    raise RuntimeError('Timed out waiting for asynchronous projection')

def complete(scan):
    result=api('/scans/'+scan+'/findings')
    if result['status'] in ('FAILED','PARTIAL'):
        raise RuntimeError('Real analysis did not complete: '+json.dumps(result['summary']))
    if result['status']=='COMPLETED' and result['summary']['ml_scored']>0:
        return result

def registry(path):
    code='''import os,sys,urllib.request
r=urllib.request.Request(os.environ['MODEL_REGISTRY_URL']+sys.argv[1],headers={'Authorization':'Bearer '+os.environ['REGISTRY_READ_TOKEN']})
print(urllib.request.urlopen(r,timeout=10).read().decode())'''
    return json.loads(subprocess.check_output(['docker','exec','codesec-ml-inference-1','python3','-c',code,path],text=True))

def scan_from_state(state):
    target=state['verification']['codesec/analysis']['target_url']
    match=re.search(r'/scans/([0-9a-f-]+)',target)
    if not match:
        raise RuntimeError('Missing actual scan target URL')
    return match[1]

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--fault-isolation',action='store_true')
    args=parser.parse_args()
    state_path=ROOT/'.local/gitlab-demo.json'
    state=json.loads(state_path.read_text())
    scan=scan_from_state(state)
    first=until(lambda:complete(scan))
    assert api('/scans/'+scan)['commit_sha']==state['commit_sha']
    artifacts=api('/scans/'+scan+'/artifacts')
    native=[]
    for result in artifacts['results']:
        assert result['status']=='COMPLETED'
        assert result['reports'], 'Native SARIF must be archived even for zero warnings'
        for ref in result['reports']:
            assert ref['bucket']=='analyzer-results' and ref['kind']=='analyzer-sarif'
        content=request('/artifacts/analyzer-results/'+scan+'/'+result['job']['analyzer'])
        assert json.loads(content)['version']=='2.1.0'
        assert hashlib.sha256(content).hexdigest()==result['reports'][0]['sha256']
        native.append(result['job']['analyzer'])
    report=api('/reports','POST',{'repo_url':artifacts['scan']['repo_url']})
    for part,ref in report['artifacts'].items():
        assert ref['bucket']=='business-reports'
        content=request('/reports/'+report['id']+('/data' if part=='data' else ''))
        assert hashlib.sha256(content).hexdigest()==ref['sha256']
    finding=first['findings'][0]
    comment='Проверка обмена: для экспертного решения недостаточно оснований'
    api('/findings/'+finding['id']+'/label','PUT',{'label':'uncertain','comment':comment})
    def feedback():
        matches=[f for f in registry('/feedback') if f['finding_id']==finding['id']]
        return matches and matches[0]['label']=='uncertain' and matches[0]['comment']==comment
    until(feedback)
    second=api('/scans','POST',{'repo_url':artifacts['scan']['repo_url'],'commit_sha':state['commit_sha']})['scan_id']
    repeated=until(lambda:complete(second))
    inherited=next(f for f in repeated['findings'] if f['fingerprint']==finding['fingerprint'])
    assert inherited['label']=='uncertain' and inherited['label_source']=='inherited' and inherited['label_comment']==comment
    diff=api('/scans/'+scan+'/diff/'+second)
    assert diff['new_count']==0 and diff['fixed_count']==0
    proof={'source_commit':state['commit_sha'],'first_scan':scan,'repeat_scan':second,'findings':first['summary']['total'],'ml_scored':first['summary']['ml_scored'],'native_sarif':native,'business_report':report['id'],'feedback_received':True,'uncertain_inherited':True,'fault_isolation':False,
           'model_versions':sorted({f.get('model_version','') for f in first['findings'] if f.get('model_version')}),
           'source_revision':ENV.get('SOURCE_REVISION',''),'verified_at':time.strftime('%Y-%m-%dT%H:%M:%S%z')}
    if args.fault_isolation:
        subprocess.run(['docker','stop','codesec-expert-db-1'],check=True,stdout=subprocess.DEVNULL)
        try:
            subprocess.run(['python3',str(ROOT/'scripts/gitlab-setup.py'),'--phase','push'],check=True)
            subprocess.run(['python3',str(ROOT/'scripts/gitlab-setup.py'),'--phase','verify','--timeout','180'],check=True)
            proof['fault_isolation']=True
        finally:
            subprocess.run(['docker','start','codesec-expert-db-1'],check=True,stdout=subprocess.DEVNULL)
        state=json.loads(state_path.read_text())
        recovered=scan_from_state(state)
        def recovered_projection():
            try:
                return complete(recovered)
            except urllib.error.HTTPError as exc:
                if exc.code in (404,500,503):
                    return False
                raise
            except urllib.error.URLError:
                return False
        until(recovered_projection)
        proof['recovered_scan']=recovered
    (ROOT/'.local/platform-verification.json').write_text(json.dumps(proof,ensure_ascii=False,indent=2)+'\n')
    print(json.dumps(proof,ensure_ascii=False))

if __name__=='__main__':
    main()
