"""Optional OAuth resource server. A real external IdP issues tokens and handles PKCE/DCR/CIMD."""
from __future__ import annotations
import os,time,stat
from urllib.parse import urlsplit
from pathlib import Path
import httpx
from mcp.server.auth.provider import AccessToken
from common import require,exact,Denied

def https_url(url):
    require(isinstance(url,str),"Invalid HTTPS URL.")
    parsed=urlsplit(url)
    require(parsed.scheme=="https" and parsed.hostname and not parsed.username and not parsed.password
        and not parsed.query and not parsed.fragment,"Require an exact HTTPS URL without credentials, query or fragment.")
    return url

class IntrospectionVerifier:
    def __init__(self,cfg,subjects,secret,*,transport=None,clock=time.time):
        exact(cfg,("issuer","resource","introspection_url","introspection_client_id","secret_file","allowed_hosts"))
        self.issuer=https_url(cfg["issuer"])
        self.resource=https_url(cfg["resource"])
        require(urlsplit(self.resource).path=="/mcp","Resource URL must end in /mcp.")
        self.endpoint=https_url(cfg["introspection_url"])
        self.client_id=cfg["introspection_client_id"]
        require(isinstance(self.client_id,str) and self.client_id and secret,"Introspection credentials required.")
        self.secret=secret
        self.subjects=dict(subjects)
        self.clock=clock
        self.transport=transport
    async def verify_token(self,token):
        if not isinstance(token,str) or not 1<=len(token)<=16384:
            return None
        try:
            async with httpx.AsyncClient(timeout=5,follow_redirects=False,trust_env=False,transport=self.transport) as client:
                async with client.stream("POST",self.endpoint,data={"token":token,"token_type_hint":"access_token"},
                      auth=httpx.BasicAuth(self.client_id,self.secret),headers={"Accept":"application/json"}) as response:
                    if response.status_code!=200: return None
                    buff=bytearray()
                    async for chunk in response.aiter_bytes():
                        buff.extend(chunk)
                        if len(buff)>32768: return None
                    import json
                    data=json.loads(buff)
            if not isinstance(data,dict) or data.get("active") is not True: return None
            aud=data.get("aud")
            if isinstance(aud,str): aud=[aud]
            if not isinstance(aud,list) or self.resource not in aud or data.get("iss")!=self.issuer: return None
            subject=data.get("sub"); client_id=data.get("client_id"); exp=data.get("exp")
            if not isinstance(subject,str) or subject not in self.subjects: return None
            if not isinstance(client_id,str) or not client_id or type(exp) is not int or exp<=self.clock(): return None
            nbf=data.get("nbf",0)
            if type(nbf) is not int or nbf>self.clock(): return None
            # Require type indication to prevent accepting an introspectable refresh token.
            if str(data.get("token_type","")).lower()!="bearer" or data.get("token_use")!="access": return None
            scope=data.get("scope")
            if not isinstance(scope,str): return None
            scopes=scope.split()
            if "mcp:l1" not in scopes: return None
            return AccessToken(token=token,client_id=client_id,scopes=scopes,expires_at=exp,
                               resource=self.resource,subject=subject)
        except (httpx.HTTPError,ValueError,TypeError,OverflowError,UnicodeError):
            return None

def load_secret(path):
    p=Path(path)
    require(p.is_absolute(),"Introspection secret must be a local absolute file path.")
    st=p.stat()
    require(stat.S_ISREG(st.st_mode) and st.st_uid==0 and st.st_mode & 0o027 == 0,"OAuth secret must be root-owned and not group-writable or world-readable.")
    value=p.read_text(encoding="utf-8").strip()
    require(bool(value),"Empty introspection secret.")
    return value
