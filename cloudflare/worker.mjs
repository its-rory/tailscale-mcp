import { OAuthAuthorizationServer, OAuthResourceServer, AuthorizationError, CimdFetchError, insufficientScope } from "@cloudflare/workers-oauth-provider";
import { createRemoteJWKSet, jwtVerify } from "jose";

const SCOPES = ["mcp:l1","mcp:l2","mcp:l3","mcp:l4","mcp:l5"];
const OWNER = "vps-owner";
const CLIENT_ID = "vps-gateway";
const escape = (x) => String(x).replace(/[&<>"']/g, c => "&#"+c.charCodeAt(0)+";");
const reply = (message,status=400,headers={}) => new Response(message,{status,headers:{"Cache-Control":"no-store","Content-Type":"text/plain; charset=utf-8",...headers}});
const json = (value,status=200) => new Response(JSON.stringify(value),{status,headers:{"Cache-Control":"no-store","Content-Type":"application/json"}});
const validSecret = s => typeof s === "string" && /^[a-f0-9]{64}$/.test(s);
function ctEqual(a,b) {
  if(typeof a !== "string" || typeof b !== "string" || a.length !== b.length || a.length > 1024) return false;
  let n=0; for(let i=0;i<a.length;i++) n |= a.charCodeAt(i)^b.charCodeAt(i);
  return n===0;
}
// The OAuth provider validates the requested callback against the registered client
// before we apply this transport/CSP policy. Do not use unverified client names as identity.
function redirectAllowed(uri) {
  try {
    if(typeof uri!=="string" || uri!==uri.trim() || uri.length>4096 ||
       /[\x00-\x20\x7f-\x9f\\]/.test(uri) || uri.includes("#"))return false;
    const u=new URL(uri);
    if(u.username || u.password || !u.hostname)return false;
    // Require a safe serialized host so the validated origin can be used as one CSP source.
    if(!/^[a-z0-9.-]+$/i.test(u.hostname)&&!/^\[[a-f0-9:.]+\]$/i.test(u.hostname))return false;
    const loopback=u.hostname==="localhost" || /^127(?:\.\d{1,3}){3}$/.test(u.hostname) || u.hostname==="[::1]";
    return u.protocol==="https:" || (u.protocol==="http:"&&loopback);
  } catch {return false;}
}
function ready(env) {
  return env.ENABLED==="yes" && validSecret(env.INTROSPECTION_SECRET) && !!env.CF_ACCESS_CLIENT_ID && !!env.CF_ACCESS_CLIENT_SECRET;
}
let cached;
function authSystem(env) {
  if(!cached || cached.issuer!==env.ISSUER) {
    const resource=env.ISSUER+"/mcp";
    const authorization = new OAuthAuthorizationServer({
      issuer:env.ISSUER, resources:[resource], defaultResource:resource,
      scopesSupported:SCOPES, accessTokenTTL:3600, refreshTokenTTL:undefined, clientRegistrationTTL:undefined,
      clientRegistrationEndpoint:"/oauth/register",
      // DCR-only: Cloudflare egress received HTTP 403 fetching ChatGPT's CIMD.
      // Do not bypass metadata validation or hardcode a client document.
      clientIdMetadataDocumentEnabled:false
    });
    const resourceServer=new OAuthResourceServer({
      resourceMetadata:{resource,authorization_servers:[env.ISSUER],resource_name:"VPS MCP"},
      requiredScopes:["mcp:l1"],
      validateToken:(e)=>(r,t)=>authorization.validateToken(r,t,e),
      handler:{fetch:async(req,e,ctx)=>{
        if(!ready(e)) return reply("Gateway not activated",503);
        if(ctx.auth.userId!==OWNER || ctx.props?.userId!==OWNER) return reply("Forbidden",403);
        if(!ctx.auth.scope.includes("mcp:l1")) return insufficientScope(ctx.auth,["mcp:l1"]);
        const u=new URL(req.url);
        if(u.pathname!=="/mcp" || u.search || !["GET","POST","DELETE"].includes(req.method)) return reply("Not found",404);
        const headers=new Headers();
        for(const key of ["content-type","accept","mcp-protocol-version","mcp-session-id","last-event-id"]){
          const v=req.headers.get(key); if(v) headers.set(key,v);
        }
        headers.set("Authorization","Bearer "+ctx.auth.token);
        headers.set("CF-Access-Client-Id",e.CF_ACCESS_CLIENT_ID);
        headers.set("CF-Access-Client-Secret",e.CF_ACCESS_CLIENT_SECRET);
        let body;
        if(req.method==="POST"){
          const stream=req.body?.getReader(); if(!stream) return reply("Missing body",400);
          let parts=[],size=0;
          try {while(true){const {value,done}=await stream.read();if(done)break;size+=value.length;if(size>262144){await stream.cancel();return reply("Request too large",413);}parts.push(value);}}
          catch{return reply("Invalid body",400);}
          body=new Uint8Array(size);let offset=0;for(const p of parts){body.set(p,offset);offset+=p.length;}
        }
        try{
          const out=await fetch(e.ORIGIN+"/mcp",{method:req.method,headers,body,redirect:"manual",cache:"no-store"});
          if(out.status>=300&&out.status<400)return reply("Origin unavailable",502);
          const h=new Headers({"Cache-Control":"no-store"});
          for(const k of ["content-type","mcp-session-id","mcp-protocol-version","www-authenticate","retry-after"]){const v=out.headers.get(k);if(v)h.set(k,v);}
          return new Response(out.body,{status:out.status,headers:h});
        }catch{return reply("Origin unavailable",502);}
      }}
    });
    cached={issuer:env.ISSUER,resource,authorization,resourceServer};
  }
  return cached;
}
// Cloudflare Access validates a separate application session on each request.
// When the browser does not return the OAuth Provider's extra consent cookie,
// carry that binding in an authenticated encrypted form value instead. The
// envelope is bound to the *exact verified Access JWT*, not merely to an email.
const enc=new TextEncoder(), dec=new TextDecoder();
const b64u=bytes=>btoa(String.fromCharCode(...bytes)).replace(/\+/g,"-").replace(/\//g,"_").replace(/=+$/,"");
function unb64u(s){
  if(typeof s!=="string"||!s||!/^[-_A-Za-z0-9]+$/.test(s)||s.length>4096)throw Error("Invalid envelope");
  return Uint8Array.from(atob(s.replace(/-/g,"+").replace(/_/g,"/")+"=".repeat((4-s.length%4)%4)),c=>c.charCodeAt(0));
}
async function sealKey(env){
  if(!validSecret(env.CONSENT_SEAL_KEY))throw Error("Consent key unavailable");
  const bytes=Uint8Array.from(env.CONSENT_SEAL_KEY.match(/../g),s=>parseInt(s,16));
  return crypto.subtle.importKey("raw",bytes,"AES-GCM",false,["encrypt","decrypt"]);
}
const cookiePattern=/^__Host-[A-Za-z0-9_-]+=[A-Fa-f0-9]{64}$/;
function consentAAD(env,session){return enc.encode("vps-mcp:consent:v1:"+env.ISSUER+":"+session.binding);}
async function sealConsent(env,session,handle,cookie){
  if(!cookiePattern.test(cookie)||typeof handle!=="string"||!handle||handle.length>512)throw Error("Invalid consent binding");
  const iv=crypto.getRandomValues(new Uint8Array(12));
  const expires=Math.min(Math.floor(Date.now()/1000)+300,session.exp);
  const data=enc.encode(JSON.stringify({handle,cookie,expires}));
  const sealed=new Uint8Array(await crypto.subtle.encrypt({name:"AES-GCM",iv,additionalData:consentAAD(env,session)},await sealKey(env),data));
  return b64u(iv)+"."+b64u(sealed);
}
async function openConsent(env,session,handle,envelope){
  try{
    if(typeof envelope!=="string"||envelope.length>4096)return null;
    const parts=envelope.split(".");if(parts.length!==2)return null;
    const iv=unb64u(parts[0]);if(iv.length!==12)return null;
    const raw=await crypto.subtle.decrypt({name:"AES-GCM",iv,additionalData:consentAAD(env,session)},await sealKey(env),unb64u(parts[1]));
    const data=JSON.parse(dec.decode(raw));
    if(data.handle!==handle||typeof data.cookie!=="string"||!cookiePattern.test(data.cookie)||!Number.isInteger(data.expires)||data.expires<Math.floor(Date.now()/1000)||data.expires>session.exp)return null;
    return data.cookie;
  }catch{return null;}
}
// Google's browser callback may traverse additional origins after the registered
// redirect. A successful form POST must not be stranded by form-action CSP.
// Keep ordinary OAuth clients on the existing 303 path.
function googleCallback(uri){
  try{const u=new URL(uri);return u.protocol==="https:"&&["oauth-redirect.googleusercontent.com","oauth-redirect-test.googleusercontent.com","oauth-redirect-sandbox.googleusercontent.com"].includes(u.hostname)&&/^\/[ra]\/user_bound_custom-mcp-[A-Za-z0-9_-]+$/.test(u.pathname);}
  catch{return false;}
}
function finishGoogleConsent(uri,headers){
  // uri is generated by completeAuthorization from the validated registered
  // redirect. No request parameters or credentials are logged.
  const nonce=b64u(crypto.getRandomValues(new Uint8Array(18)));
  headers.delete("Location");
  headers.set("Content-Type","text/html; charset=utf-8");
  headers.set("Cache-Control","no-store");
  headers.set("Referrer-Policy","no-referrer");
  headers.set("Content-Security-Policy","default-src 'none'; script-src 'nonce-"+nonce+"'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'");
  return new Response('<!doctype html><html lang="zh-CN"><meta charset="utf-8"><title>授权成功</title><h1>授权已确认</h1><p>正在返回 Google Gemini。如果没有自动跳转，请点击下方链接，不要重复提交授权。</p><p><a id="continue" rel="noreferrer" href="'+escape(uri)+'">返回 Google Gemini</a></p><script nonce="'+nonce+'">location.replace(document.getElementById("continue").href);</script></html>',{status:200,headers});
}
const oauthErrorCodes=new Set(["invalid_request","invalid_client","invalid_grant","unauthorized_client","unsupported_grant_type","invalid_scope","invalid_target","server_error","temporarily_unavailable"]);
async function diagnoseToken(response){
  let error;
  if(response.status>=400&&response.headers.get("content-type")?.includes("application/json")){
    try{const value=await response.clone().json();if(oauthErrorCodes.has(value.error))error=value.error;}catch{}
  }
  console.log(JSON.stringify({event:"oauth_token_response",status:response.status,...(error?{error}:{})}));
  return response;
}
let jwks, jwksIssuer;
async function identity(req,env){
  try{
    const token=req.headers.get("Cf-Access-Jwt-Assertion");
    if(!token||!env.ACCESS_AUD||!env.ACCESS_ISSUER||!env.OWNER_EMAIL)return false;
    if(!jwks||jwksIssuer!==env.ACCESS_ISSUER){
      jwks=createRemoteJWKSet(new URL(env.ACCESS_ISSUER+"/cdn-cgi/access/certs"));jwksIssuer=env.ACCESS_ISSUER;
    }
    const {payload}=await jwtVerify(token,jwks,{issuer:env.ACCESS_ISSUER,audience:env.ACCESS_AUD,algorithms:["RS256"],requiredClaims:["exp","iat","sub","email"]});
    if(typeof payload.email!=="string"||payload.email.toLowerCase()!==env.OWNER_EMAIL.toLowerCase()||!Number.isInteger(payload.exp))return false;
    return {binding:b64u(new Uint8Array(await crypto.subtle.digest("SHA-256",enc.encode(token)))),exp:payload.exp};
  }catch{return false;}
}
async function authorize(req,env,sys){
  if(!ready(env))return reply("Gateway not activated",503);
  const session=await identity(req,env);
  if(!session)return reply("Cloudflare Access login required",403);
  if(!validSecret(env.CONSENT_SEAL_KEY))return reply("AUTH_CONSENT_KEY_UNAVAILABLE: 授权服务尚未就绪。",503);
  const oauth=sys.authorization.getOAuthApi(env);
  let stage=req.method==="GET"?"request":"consent";
  try{
    if(req.method==="GET"){
      const incomingClient=new URL(req.url).searchParams.get("client_id");
      if(incomingClient?.startsWith("https://"))return reply("AUTH_DCR_REQUIRED: 此服务已改为动态客户端注册（DCR）。请移除之前未完成的 MCP 连接，重新添加并选择 DCR/OAuth 自动注册。",400);
      const ar=await oauth.parseAuthRequest(req);
      if(!redirectAllowed(ar.redirectUri)||ar.responseType!=="code"||ar.codeChallengeMethod!=="S256"||!ar.codeChallenge||ar.resource!==sys.resource)return reply("OAuth authorization code with PKCE S256 and a registered HTTPS or loopback callback is required",400);
      stage="consent-page";
      const d=await oauth.describeConsent(ar);
      const c=await oauth.beginConsent(ar);
      const cookie=c.headers.get("Set-Cookie")?.split(";")[0]||"";
      const proof=await sealConsent(env,session,c.handle,cookie);
      // no-referrer forces Origin:null on ordinary HTML POST forms. Keep
      // same-origin POST requests identifiable, while still suppressing
      // Referer on the cross-origin OAuth callback.
      c.headers.set("Referrer-Policy","same-origin");
      c.headers.set("Content-Type","text/html; charset=utf-8");c.headers.set("Cache-Control","no-store");
      // Chromium/Safari may apply form-action to redirects. Permit only the
      // exact origin of the callback already checked against DCR metadata by
      // parseAuthRequest() and against the secure-transport policy above.
      const callbackOrigin=new URL(ar.redirectUri).origin;
      c.headers.set("Content-Security-Policy","default-src 'none'; frame-ancestors 'none'; form-action 'self' "+callbackOrigin+"; base-uri 'none'");
      const html='<!doctype html><html lang="zh-CN"><meta charset="utf-8"><title>VPS MCP 授权</title><h1>VPS MCP 授权</h1><p>客户端：'+escape(d.clientName)+'</p><p>客户端域名：'+escape(d.clientDomain||"动态注册；客户端名称与身份未经独立验证")+'</p><p>回调：'+escape(new URL(ar.redirectUri).origin+new URL(ar.redirectUri).pathname)+'</p><p>仅授权你认识并信任的客户端，请核对回调地址。动态注册本身不证明客户端身份。</p><p>本次授权无固定到期时间，可撤销；访问令牌有效期仍为 60 分钟。请保护客户端凭据。L1 只读；L5 等同 root，可以修改或删除整个系统，项目内部不逐次审批。</p><form method="post" action="/authorize"><input type="hidden" name="handle" value="'+escape(c.handle)+'"><input type="hidden" name="proof" value="'+escape(proof)+'"><p><label><input type="radio" name="level" value="1" checked>L1 只读</label></p><p><label><input type="radio" name="level" value="5">L1–L5 完整 root（仅对我本人管理的服务器）</label></p><button name="decision" value="approve">授权</button> <button name="decision" value="deny">拒绝</button></form></html>';
      return new Response(html,{headers:c.headers});
    }
    if(req.method!=="POST")return reply("Method not allowed",405);
    if(req.headers.get("Origin")!==env.ISSUER)return reply("Invalid origin",403);
    if(!(req.headers.get("Content-Type")||"").startsWith("application/x-www-form-urlencoded"))return reply("Invalid form",400);
    const form=await req.formData(),handle=form.get("handle");
    if(typeof handle!=="string"||handle.length>512)return reply("Invalid authorization",400);
    const binding=await openConsent(env,session,handle,form.get("proof"));
    if(!binding)return reply("AUTH_CONSENT_SESSION: 授权页已过期或 Access 会话发生变化，请从原 MCP 客户端重新连接。",403);
    // Only the decrypted binding, produced by beginConsent in this Worker for
    // the same validated Access session, is passed to the official library.
    // The incoming request body has already been consumed; the library only
    // needs the cookie/header context. Do not copy client cookies or tokens.
    const consentRequest=new Request(req.url,{method:"POST",headers:{"Cookie":binding,"Origin":env.ISSUER}});
    if(form.get("decision")!=="approve"){
      const denied=await oauth.denyConsent(consentRequest,handle);denied.headers.set("Referrer-Policy","no-referrer");return new Response(null,{status:303,headers:denied.headers});
    }
    const level=form.get("level");if(level!=="1"&&level!=="5")return reply("Invalid level",400);
    const scope=level==="5"?SCOPES:["mcp:l1"];
    const approved=await oauth.approveConsent(consentRequest,handle,{scope});
    if(!redirectAllowed(approved.request.redirectUri)||approved.request.codeChallengeMethod!=="S256"||approved.request.resource!==sys.resource)return reply("Invalid authorization",400);
    stage="grant";
    const c=await oauth.completeAuthorization({request:approved.request,userId:OWNER,scope,metadata:{},props:{userId:OWNER}});
    const isGoogle=googleCallback(approved.request.redirectUri);
    console.log(JSON.stringify({event:"oauth_consent_completed",callback:isGoogle?"google":"other",navigation:isGoogle?"handoff":"redirect"}));
    if(isGoogle){
      if(!googleCallback(c.redirectTo))return reply("Invalid authorization",400);
      return finishGoogleConsent(c.redirectTo,approved.headers);
    }
    approved.headers.set("Location",c.redirectTo);
    approved.headers.set("Cache-Control","no-store");
    approved.headers.set("Referrer-Policy","no-referrer");
    return new Response(null,{status:303,headers:approved.headers});
  }catch(e){
    // Fixed safe diagnostic messages: never expose request parameters, codes, cookies,
    // tokens or exception details to the browser. Preserve the validated OAuth redirect.
    if(e instanceof AuthorizationError&&e.redirectTo&&redirectAllowed(e.redirectTo))return Response.redirect(e.redirectTo,302);
    if(e instanceof CimdFetchError){
      const http=/HTTP ([1-5][0-9]{2})/.exec(e.detail||"");
      return reply("AUTH_CLIENT_METADATA"+(http?"_HTTP_"+http[1]:"")+": 无法解析客户端元数据，请从原 MCP 客户端重新连接。",400);
    }
    if(e instanceof AuthorizationError){
      const d=e.description||"";
      if(d==="client_id is required")return reply("AUTH_PARAMETERS_MISSING: 授权请求缺少客户端参数，请从原 MCP 客户端重新发起连接，不要直接访问 /authorize。",400);
      if(d==="Invalid client_id")return reply("AUTH_CLIENT_UNKNOWN: 客户端未注册或已失效，请删除本次未完成的插件连接并重新添加。",400);
      if(d==="Invalid redirect URI")return reply("AUTH_CALLBACK_INVALID: 客户端回调地址与注册信息不匹配，请重新发起 OAuth。",400);
      if(d.includes("not started in this browser")||d.includes("different browser session"))return reply("AUTH_BROWSER_SESSION: 授权浏览器会话未匹配。请允许本网站 Cookie，并在发起连接的同一浏览器窗口完成授权。",400);
      if(d.includes("expired or was already used"))return reply("AUTH_CONSENT_EXPIRED: 授权请求已过期或已使用，请重新发起连接，不要刷新旧授权页。",400);
      if(d.includes("Approved scopes"))return reply("AUTH_SCOPE_INVALID: 授权作用域无效。",400);
      return reply("AUTH_"+stage.toUpperCase().replaceAll("-","_")+"_INVALID: 授权请求未通过检查，请从原 MCP 客户端重新连接。",400);
    }
    return reply("AUTH_"+stage.toUpperCase().replaceAll("-","_")+"_UNAVAILABLE: 授权服务暂时不可用，请重新发起连接。",503);
  }
}
async function introspect(req,env,sys){
  if(!ready(env))return reply("Gateway not activated",503);
  if(req.method!=="POST")return reply("Method not allowed",405);
  let auth="";try{auth=atob((req.headers.get("Authorization")||"").replace(/^Basic /,""));}catch{}
  if(!ctEqual(auth,CLIENT_ID+":"+env.INTROSPECTION_SECRET))return reply("Unauthorized",401);
  try{
    if(!(req.headers.get("Content-Type")||"").startsWith("application/x-www-form-urlencoded"))return json({active:false},400);
    const body=await req.text();if(body.length>20000)return json({active:false},400);
    const token=new URLSearchParams(body).get("token");
    if(!token||token.length>16384)return json({active:false});
    const v=await sys.authorization.validateToken(sys.resource,token,env);
    if(!v||v.userId!==OWNER||v.props?.userId!==OWNER||!v.scope.includes("mcp:l1"))return json({active:false});
    return json({active:true,iss:env.ISSUER,aud:sys.resource,sub:v.userId,client_id:v.clientId,exp:v.expiresAt,scope:v.scope.filter(s=>SCOPES.includes(s)).join(" "),token_type:"Bearer",token_use:"access"});
  }catch{return json({active:false},503);}
}
export default {async fetch(req,env,ctx){
  const u=new URL(req.url);
  if(u.origin!==env.ISSUER)return reply("Not found",404);
  try{
    const sys=authSystem(env);
    if(u.pathname==="/authorize")return authorize(req,env,sys);
    if(u.pathname==="/oauth/introspect")return introspect(req,env,sys);
    if(u.pathname==="/mcp"||u.pathname.startsWith("/.well-known/oauth-protected-resource"))return sys.resourceServer.fetch(req,env,ctx);
    if(u.pathname==="/oauth/token"||u.pathname==="/oauth/register"){
      if(!ready(env))return reply("Gateway not activated",503);
    }
    const response=await sys.authorization.fetch(req,env,ctx);
    return u.pathname==="/oauth/token"?diagnoseToken(response):response;
  }catch{return reply("Unavailable",503);}
}};
export { redirectAllowed, validSecret, ctEqual };

