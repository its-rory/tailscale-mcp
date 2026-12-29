import { Miniflare } from "miniflare";
import { generateKeyPair, exportJWK, SignJWT } from "jose";
import { createHash,randomBytes } from "node:crypto";
import assert from "node:assert/strict";
const issuer="https://mcp.example.test", authIssuer="https://auth.example.test", owner="owner@example.test", secret="a".repeat(64);
const {privateKey,publicKey}=await generateKeyPair("RS256");
const jwk=await exportJWK(publicKey);jwk.kid="test-key";jwk.alg="RS256";jwk.use="sig";
const jwt=await new SignJWT({email:owner}).setProtectedHeader({alg:"RS256",kid:"test-key"}).setIssuer(authIssuer).setAudience("fake").setSubject("test-user").setIssuedAt().setExpirationTime("10m").sign(privateKey);
const otherJwt=await new SignJWT({email:owner,identity_nonce:"other-session"}).setProtectedHeader({alg:"RS256",kid:"test-key"}).setIssuer(authIssuer).setAudience("fake").setSubject("test-user").setIssuedAt().setExpirationTime("10m").sign(privateKey);
const clientDoc={client_id:"https://chatgpt.com/oauth/client.json",client_uri:"https://chatgpt.com/",client_ip_ranges_uri:"https://openai.com/chatgpt-connectors-oauth.json",redirect_uris:["https://chatgpt.com/connector_platform_oauth_redirect"],client_name:"ChatGPT",logo_uri:"https://persistent.oaistatic.com/sonic/misc/openai-logo.png",token_endpoint_auth_method:"private_key_jwt",token_endpoint_auth_methods_supported:["none","private_key_jwt"],grant_types:["authorization_code","refresh_token","urn:ietf:params:oauth:grant-type:jwt-bearer"],response_types:["code"],token_endpoint_auth_signing_alg:"RS256",jwks_uri:"https://chatgpt.com/oauth/jwks.json"};
const mf = new Miniflare({workers:[{modules:true,scriptPath:"worker.bundle.mjs",compatibilityDate:"2026-07-30",compatibilityFlags:["nodejs_compat","global_fetch_strictly_public"],kvNamespaces:["OAUTH_KV"],bindings:{ISSUER:issuer,ORIGIN:"https://origin.example.test",ACCESS_ISSUER:authIssuer,ACCESS_AUD:"fake",OWNER_EMAIL:owner,ENABLED:"yes",CF_ACCESS_CLIENT_ID:"fake",CF_ACCESS_CLIENT_SECRET:"fake",INTROSPECTION_SECRET:secret,CONSENT_SEAL_KEY:"b".repeat(64)},outboundService:async req=>{const u=new URL(req.url);if(u.origin===authIssuer&&u.pathname==="/cdn-cgi/access/certs")return Response.json({keys:[jwk]});if(u.href===clientDoc.client_id)return Response.json(clientDoc);if(u.href===clientDoc.jwks_uri)return Response.json({keys:[jwk]});if(u.href==="https://origin.example.test/mcp"){return new Response("origin ok",{status:200});}return new Response("mock refused",{status:403});}}]});
const api=(path,opts={})=>mf.dispatchFetch(issuer+path,opts);
try{
let error=await api("/authorize",{headers:{"Cf-Access-Jwt-Assertion":jwt}});
assert.equal(error.status,400);assert.match(await error.text(),/^AUTH_PARAMETERS_MISSING/);
error=await api("/authorize?client_id=unregistered-probe",{headers:{"Cf-Access-Jwt-Assertion":jwt}});
assert.equal(error.status,400);assert.match(await error.text(),/^AUTH_CLIENT_UNKNOWN/);
let metadata=await (await api("/.well-known/oauth-authorization-server")).json();
assert.ok(!metadata.client_id_metadata_document_supported);
assert.equal(metadata.registration_endpoint,issuer+"/oauth/register");
error=await api("/authorize?client_id="+encodeURIComponent(clientDoc.client_id),{headers:{"Cf-Access-Jwt-Assertion":jwt}});
assert.equal(error.status,400);assert.match(await error.text(),/^AUTH_DCR_REQUIRED/);
const cases=[
  {name:"ChatGPT Test",callback:clientDoc.redirect_uris[0],level:"5"},
  {name:"Independent Agent",callback:"https://agent.example.test/oauth/callback?channel=mcp",level:"1"},
  {name:"Another Agent",callback:"https://client.example.test/return",level:"5"},
  {name:"Google",callback:"https://oauth-redirect.googleusercontent.com/r/user_bound_custom-mcp-test",level:"5",authMethod:"client_secret_post",google:true},
  {name:"Local Desktop Agent",callback:"http://127.0.0.1:38941/callback",application_type:"native",level:"1"}
];
const authHeaders={"Cf-Access-Jwt-Assertion":jwt};
const register=async (name,callback,application_type,authMethod="none")=>api("/oauth/register",{method:"POST",headers:{"content-type":"application/json"},body:JSON.stringify({client_name:name,redirect_uris:[callback],grant_types:["authorization_code","refresh_token"],response_types:["code"],token_endpoint_auth_method:authMethod,...(application_type?{application_type}:{})})});
for (const bad of ["http://remote.example.test/callback","javascript:alert(1)","https://agent.example.test/callback#frag","https://user@agent.example.test/callback"]){
 const r=await register("Invalid client",bad);
 assert.ok(r.status>=400&&r.status<500,"invalid callback unexpectedly registered");
}
for(const {name,callback,level,application_type,authMethod,google} of cases){
 const rr=await register(name,callback,application_type,authMethod);assert.equal(rr.status,201);const registered=await rr.json();const client=registered.client_id;const confidential=authMethod==="client_secret_post"?{client_secret:registered.client_secret}:{};if(google)assert.ok(registered.client_secret);
 const verifier=randomBytes(32).toString("base64url"), challenge=createHash("sha256").update(verifier).digest("base64url");
 const qs=new URLSearchParams({client_id:client,redirect_uri:callback,response_type:"code",scope:"mcp:l1",state:"state123",code_challenge:challenge,code_challenge_method:"S256",resource:issuer+"/mcp"});
 const noIdentity=await api("/authorize?"+qs,{redirect:"manual"});assert.equal(noIdentity.status,403);
 const mismatch=new URLSearchParams(qs);mismatch.set("redirect_uri","https://attacker.example.test/oauth");
 const rejectedCallback=await api("/authorize?"+mismatch,{headers:authHeaders,redirect:"manual"});
 assert.equal(rejectedCallback.status,400);assert.equal(rejectedCallback.headers.get("location"),null);
 for(const invalid of [{code_challenge_method:"plain"},{code_challenge:""},{resource:"https://unrelated.example.test/mcp"}]){
   const badQs=new URLSearchParams(qs);for(const [key,val] of Object.entries(invalid))badQs.set(key,val);
   const res=await api("/authorize?"+badQs,{headers:authHeaders,redirect:"manual"});
   assert.notEqual(res.status,200);const dest=res.headers.get("location");if(dest){assert.equal(new URL(dest).origin,new URL(callback).origin);assert.ok(!new URL(dest).searchParams.has("code"));}
 }
 let r=await api("/authorize?"+qs,{headers:authHeaders,redirect:"manual"});
 const html=await r.text(); console.log("GET",name,r.status);assert.equal(r.status,200);assert.equal(r.headers.get("referrer-policy"),"same-origin");assert.ok(r.headers.get("content-security-policy").includes("form-action 'self' "+new URL(callback).origin+";"));assert.match(html,/<form method="post" action="\/authorize">/);assert.ok(html.includes('name="level" value="1" checked'));
 const handle=html.match(/name="handle" value="([^"]+)"/)?.[1];assert.ok(handle);
 const cookie=r.headers.get("set-cookie")?.split(";")[0];assert.ok(cookie);
 const proof=html.match(/name="proof" value="([^"]+)"/)?.[1];assert.ok(proof&&!proof.includes(cookie)&&!proof.includes(jwt));
 const post=(assertion,origin,form)=>api("/authorize",{method:"POST",headers:{"Cf-Access-Jwt-Assertion":assertion,"Origin":origin,"Content-Type":"application/x-www-form-urlencoded"},body:new URLSearchParams({handle,decision:"approve",level,...form}).toString(),redirect:"manual"});
 let rejected=await post(jwt,issuer,{});assert.equal(rejected.status,403);assert.match(await rejected.text(),/^AUTH_CONSENT_SESSION/);
 rejected=await post(jwt,issuer,{proof:proof.replace(/^./,proof[0]==="A"?"B":"A")});assert.equal(rejected.status,403);
 rejected=await post(otherJwt,issuer,{proof});assert.equal(rejected.status,403);
 rejected=await post(jwt,"https://other.example.test",{proof});assert.equal(rejected.status,403);
 rejected=await post(jwt,"null",{proof});assert.equal(rejected.status,403);
 rejected=await post(jwt,issuer,{proof,handle:"invalid-handle"});assert.equal(rejected.status,403);
 // Same validated Access session, valid sealed consent, no browser Cookie.
 r=await post(jwt,issuer,{proof});
 let loc=r.headers.get("location");
 if(google){
   assert.equal(r.status,200);assert.equal(loc,null);assert.equal(r.headers.get("cache-control"),"no-store");assert.equal(r.headers.get("referrer-policy"),"no-referrer");
   const html=await r.text();const href=html.match(/id="continue" rel="noreferrer" href="([^"]+)"/)?.[1];assert.ok(href);loc=href.replace(/&#(\d+);/g,(_,n)=>String.fromCharCode(Number(n)));
   const nonce=html.match(/<script nonce="([^"]+)"/)?.[1];assert.ok(nonce);assert.ok(r.headers.get("content-security-policy").includes("script-src 'nonce-"+nonce+"'"));assert.match(html,/location\.replace/);
 }else{assert.equal(r.status,303);assert.ok(loc);}
 console.log("POST",r.status,google?"Google handoff":"redirect");
 const redirect=new URL(loc);assert.equal(redirect.origin,new URL(callback).origin);assert.equal(redirect.pathname,new URL(callback).pathname);const code=redirect.searchParams.get("code");assert.ok(code);assert.equal(redirect.searchParams.get("state"),"state123");
 const replay=await post(jwt,issuer,{proof});assert.equal(replay.status,400);assert.match(await replay.text(),/^AUTH_CONSENT_EXPIRED/);
 r=await api("/oauth/token",{method:"POST",headers:{"content-type":"application/x-www-form-urlencoded"},body:new URLSearchParams({client_id:client,...confidential,redirect_uri:callback,grant_type:"authorization_code",code,code_verifier:verifier,...(google?{}:{resource:issuer+"/mcp"})}).toString()});
 let out=await r.json();console.log("token",r.status,out.error||"success");assert.equal(r.status,200);assert.ok(out.access_token);
 r=await api("/oauth/introspect",{method:"POST",headers:{"content-type":"application/x-www-form-urlencoded",authorization:"Basic "+Buffer.from("vps-gateway:"+secret).toString("base64")},body:new URLSearchParams({token:out.access_token}).toString()});let v=await r.json();assert.equal(v.active,true);assert.ok(v.scope.split(" ").includes("mcp:l1"));assert.equal(v.scope.split(" ").includes("mcp:l5"),level==="5");
 r=await api("/mcp",{method:"POST",headers:{"authorization":"Bearer "+out.access_token,"content-type":"application/json"},body:"{}"});console.log("resource",r.status,await r.text());assert.equal(r.status,200);
 // Long-lived grant and dynamic registration must have no KV expiration.
 assert.equal(out.expires_in,3600);assert.ok(out.refresh_token);
 const kv=await mf.getKVNamespace("OAUTH_KV");
 const [userId,grantId]=out.refresh_token.split(":");
 const grantKey="grant:"+userId+":"+grantId;
 const grant=await kv.get(grantKey,{type:"json"});assert.ok(grant);
 assert.equal(grant.expiresAt,undefined);
 assert.equal((await kv.list({prefix:grantKey})).keys[0].expiration,undefined);
 const clientKey="client:"+client;
 assert.equal((await kv.list({prefix:clientKey})).keys[0].expiration,undefined);
 const tokenRequest=body=>api("/oauth/token",{method:"POST",headers:{"content-type":"application/x-www-form-urlencoded"},body:new URLSearchParams({client_id:client,...confidential,...body}).toString()});
 r=await tokenRequest({grant_type:"refresh_token",refresh_token:out.refresh_token,resource:issuer+"/mcp"});
 assert.equal(r.status,200);const renewed=await r.json();assert.equal(renewed.expires_in,3600);assert.ok(renewed.refresh_token);assert.notEqual(renewed.refresh_token,out.refresh_token);
 assert.equal((await kv.get(grantKey,{type:"json"})).expiresAt,undefined);
 assert.equal((await kv.list({prefix:grantKey})).keys[0].expiration,undefined);
 r=await tokenRequest({token:renewed.refresh_token,token_type_hint:"refresh_token"});assert.equal(r.status,200);
 r=await tokenRequest({grant_type:"refresh_token",refresh_token:renewed.refresh_token,resource:issuer+"/mcp"});assert.equal(r.status,400);
 r=await api("/mcp",{method:"POST",headers:{"authorization":"Bearer "+renewed.access_token,"content-type":"application/json"},body:"{}"});assert.equal(r.status,401);
 console.log("permanent grant, registration, refresh rotation and revocation passed",name);

}
}finally{await mf.dispose()}

