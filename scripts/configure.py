#!/usr/bin/env python3
"""Create private local configuration once; retain existing credentials."""
from pathlib import Path
import base64
import os
import secrets
import subprocess

ROOT=Path(__file__).resolve().parents[1]
def main():
    directory=ROOT/'.local';directory.mkdir(mode=0o700,exist_ok=True)
    path=directory/'compose.env';values={}
    if path.exists():
        for line in path.read_text().splitlines():
            if line.strip() and not line.startswith('#'):
                key,value=line.split('=',1);values[key]=value
    for role in ['integration','coordinator','expert','model-registry','ml-inference','clang','semgrep','gitleaks']:
        values.setdefault(role.replace('-','_').upper()+'_DB_PASSWORD',secrets.token_hex(24))
    for key in ['S3_ACCESS_KEY','S3_SECRET_KEY','REGISTRY_READ_TOKEN','REGISTRY_WRITE_TOKEN','GITLAB_WEBHOOK_SECRET']:
        values.setdefault(key,secrets.token_hex(24))
    values.setdefault('KAFKA_CLUSTER_ID',base64.urlsafe_b64encode(secrets.token_bytes(16)).decode().rstrip('='))
    values.setdefault('EXPERT_PORT','8080');values.setdefault('EXPERT_BASE_URL','http://localhost:8080')
    values.setdefault('GITLAB_BASE_URL','http://gitlab:8081');values.setdefault('GITLAB_PROJECT_IDS','*')
    values.setdefault('REGISTRY','mirror.gcr.io')
    revision=subprocess.check_output(['git','rev-parse','HEAD'],cwd=ROOT,text=True).strip()
    changed=subprocess.check_output(['git','status','--porcelain'],cwd=ROOT,text=True)
    values['SOURCE_REVISION']=revision+('-dirty' if changed else '')
    temporary=path.with_suffix('.env.tmp');temporary.write_text('\n'.join(f'{k}={v}' for k,v in values.items())+'\n');temporary.chmod(0o600);os.replace(temporary,path)
    print('Private configuration ready: .local/compose.env')
if __name__=='__main__':main()
