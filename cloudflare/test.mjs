import { Miniflare } from "miniflare";
import assert from "node:assert/strict";
const issuer="https://mcp.example.test";
const mf=new Miniflare({workers:[{modules:true,scriptPath:"worker.bundle.mjs",compatibilityDate:"2026-07-30",compatibilityFlags:["nodejs_compat","global_fetch_strictly_public"],kvNamespaces:["OAUTH_KV"],bindings:{ISSUER:issuer,ORIGIN:"https://origin.example.test",ACCESS_ISSUER:"https://auth.example.test",ACCESS_AUD:"fake",OWNER_EMAIL:"owner@example.test",ENABLED:"yes",CF_ACCESS_CLIENT_ID:"fake",CF_ACCESS_CLIENT_SECRET:"fake"}}]});
async function req(path,init){return mf.dispatchFetch(issuer+path,init)}
try{
  let r=await req("/mcp",{method:"POST",headers:{"content-type":"application/json","accept":"application/json, text/event-stream"},body:'{"jsonrpc":"2.0","id":1,"method":"tools/list"}'});assert.equal(r.status,401);assert.match(r.headers.get("www-authenticate"),/oauth-protected-resource/);
  r=await req("/.well-known/oauth-protected-resource/mcp");assert.equal(r.status,200);const meta=await r.json();assert.equal(meta.resource,issuer+"/mcp");assert.deepEqual(meta.authorization_servers,[issuer]);
  r=await req("/.well-known/oauth-authorization-server");assert.equal(r.status,200);const as=await r.json();assert.equal(as.issuer,issuer);assert.ok(as.code_challenge_methods_supported.includes("S256"));
  r=await req("/oauth/register",{method:"POST",headers:{"Content-Type":"application/json"},body:"{}"});assert.equal(r.status,503);
  r=await req("/authorize");assert.equal(r.status,503);
  r=await req("/oauth/introspect",{method:"POST"});assert.equal(r.status,503);
  console.log("6 fail-closed and discovery checks passed");
}finally{await mf.dispose()}
const secret="a".repeat(64);
const active=new Miniflare({workers:[{modules:true,scriptPath:"worker.bundle.mjs",compatibilityDate:"2026-07-30",compatibilityFlags:["nodejs_compat","global_fetch_strictly_public"],kvNamespaces:["OAUTH_KV"],bindings:{ISSUER:issuer,ORIGIN:"https://origin.example.test",ACCESS_ISSUER:"https://auth.example.test",ACCESS_AUD:"fake",OWNER_EMAIL:"owner@example.test",ENABLED:"yes",CF_ACCESS_CLIENT_ID:"fake",CF_ACCESS_CLIENT_SECRET:"fake",INTROSPECTION_SECRET:secret}}]});
try{
 const api=(path,opts)=>active.dispatchFetch(issuer+path,opts);
 const probe=key=>api("/oauth/introspect",{method:"POST",headers:{"content-type":"application/x-www-form-urlencoded",authorization:"Basic "+Buffer.from("vps-gateway:"+key).toString("base64")},body:"token=never-issued"});
 let r=await probe("wrong");assert.equal(r.status,401);
 r=await probe(secret);assert.equal(r.status,200);assert.deepEqual(await r.json(),{active:false});
 r=await api("/authorize");assert.equal(r.status,403);
 r=await api("/mcp",{method:"POST",headers:{"content-type":"application/json",authorization:"Bearer invented"},body:"{}"});assert.equal(r.status,401);
 r=await api("/oauth/register",{method:"POST",headers:{"content-type":"application/json"},body:JSON.stringify({client_name:"ChatGPT Test",redirect_uris:["https://chatgpt.com/connector_platform_oauth_redirect"],grant_types:["authorization_code","refresh_token"],response_types:["code"],token_endpoint_auth_method:"none"})});assert.equal(r.status,201);assert.ok((await r.json()).client_id);
 console.log("5 enabled-mode checks passed");
}finally{await active.dispose()}
