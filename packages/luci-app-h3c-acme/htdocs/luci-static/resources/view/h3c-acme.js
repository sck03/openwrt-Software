'use strict';
'require view';
'require rpc';
'require ui';
'require poll';
'require dom';
var getStatus=rpc.declare({object:'luci.h3c-acme',method:'status',expect:{'':{}}});
var audit=rpc.declare({object:'luci.h3c-acme',method:'audit',expect:{'':{}}});
var retry=rpc.declare({object:'luci.h3c-acme',method:'retry',expect:{'':{}}});
var setEnabled=rpc.declare({object:'luci.h3c-acme',method:'set_enabled',params:['enabled'],expect:{'':{}}});
var labels={'deployed-and-saved':'已部署并保存','unchanged':'证书一致','unchanged-local-no-ssh-no-save':'指纹未变：未连接 H3C，未保存','audit-ok':'在线证书与保存配置核对通过','audit-failed':'核对失败，请查看详细状态','requires-review':'需要人工核查，自动重试已阻止','paused':'自动部署已暂停','deployment-finished':'部署完成','deployment-deferred-or-failed':'部署延后或失败'};
function date(s){return s?new Date(s).toLocaleString('zh-CN',{timeZone:'Asia/Shanghai',hour12:false}):'暂无';}
function text(s){return labels[s]||s||'暂无';}
function line(label,value){return E('div',{'style':'margin:8px 0;overflow-wrap:anywhere'},[E('strong',{},label+'：'),typeof value==='string'?value:value]);}
return view.extend({
 load:function(){return getStatus();},
 render:function(data){
  var root=E('div');
  var refresh=L.bind(function(){return getStatus().then(L.bind(function(s){this.draw(root,s,refresh);},this));},this);
  this.draw(root,data,refresh);poll.add(refresh,60);return root;
 },
 draw:function(root,data,refresh){
  var action=function(fn){return ui.createHandlerFn(this,function(){return fn().then(function(r){
   if(r && r.error)throw new Error(r.error);
   if(r)ui.addNotification(null,E('p',{},r.busy?'已有任务运行中。':r.started?'已开始后台检查，稍后刷新查看。':'设置已更新。'),'info');
   return refresh();
  });});};
  var controls=E('div',{'class':'cbi-page-actions'},[
   E('button',{'class':'cbi-button cbi-button-action','click':action(refresh)},'刷新状态'),
   ' ',E('button',{'class':'cbi-button cbi-button-action','click':action(audit),'disabled':data.busy||!L.hasViewPermission()?'':null},'只读核对 H3C'),
   ' ',E('button',{'class':'cbi-button cbi-button-apply','click':action(retry),'disabled':data.busy||!data.enabled||!L.hasViewPermission()?'':null},'检查待部署证书'),
   ' ',E('button',{'class':'cbi-button cbi-button-neutral','click':action(function(){return setEnabled(!data.enabled);}),'disabled':data.busy||!L.hasViewPermission()?'':null},data.enabled?'暂停自动部署':'启用自动部署')]);
  var nodes=[E('h2',{},'H3C 证书部署'),E('p',{},'主域名与 Dynu 备用域名分别签发、续期和部署。R1、R2 各有两个独立入口；一个目标失败不阻止其他目标检查。证书及目标配置未变时不连接、不导入、不保存。'),
   E('div',{'class':'cbi-section'},[line('自动部署',data.enabled?'已启用':'已暂停'),line('后台任务',data.busy?'运行中':'空闲'),line('ACME',data.schedule.acme),line('部署重试',data.schedule.retry),line('在线核对',data.schedule.audit),E('p',{},'发现在线 VPN 用户、未保存配置或不完整修改时延后。证书切换会短暂重启 HTTPS / SSL VPN；日常检查不会重启。时间均为北京时间。')]),controls];
  if(data.isolated_acme_runtime===false)nodes.push(E('div',{'class':'alert-message warning'},'原生 ACME 运行入口尚未启用独立锁和临时目录，可能是 ACME 软件包升级覆盖了补丁。请重新运行 /usr/libexec/unit-h3c-setup.sh 后核对。'));
  (data.routers||[]).forEach(function(r){
   var remaining=r.expires?Math.floor((Date.parse(r.expires)-Date.now())/86400000):null;
   nodes.push(E('div',{'class':'cbi-section'},[E('h3',{},(r.label||r.router.toUpperCase())+' · '+r.host),
    line('部署状态',r.requires_review?'需要人工核查':r.synchronized?'已同步':text(r.state)),
    line('证书入口',r.gateway+' · TCP '+r.vpn_port+(r.manage_https?' · 同时管理设备 HTTPS 443':'')),
    line('独立 DNS 验证',r.dns_provider==='dns_dynu'?'Dynu（不使用自有域名验证别名）':'Cloudflare（仅自有域名）'),
    line('最近签发／续期结果',r.acme&&r.acme.event?date(r.acme.checked_at)+' · '+(r.acme.success?'签发成功；部署状态单独核对':r.acme.reason):'暂无签发事件记录'),
    line('域名',r.domains.join('、')),line('签发机构',r.issuer||'暂无'),line('旁路由证书签发',date(r.issued_at)),line('旁路由证书到期',date(r.issued_expires)),line('H3C 已部署证书到期',date(r.expires)+(remaining===null?'':'（剩余 '+remaining+' 天）')),
    line('进入续期窗口',date(r.next_renewal)),line('上次成功部署',date(r.deployed_at)),
    line('旧证书自动清理',r.cleanup.state==='clean'?'已完成：旧服务器证书、专用私钥和无引用的 TLS 证书策略自动清理':r.cleanup.state==='requires-review'?'清理异常，需要核查':r.cleanup.state==='deferred'?'清理延后：'+(r.cleanup.reason||r.cleanup.error_type):'待首次检查'),
    line('清理结果','删除旧 PKI 域 '+(r.cleanup.deleted_domains||[]).length+' 个；保留仍有依赖的对象 '+(r.cleanup.retained||[]).length+' 个'),
    line('旁路由恢复归档',r.retained_versions+' 份（本入口部署及清理成功后只保留最近 1 份；异常时暂留待核查）'),
    line('归档清理',r.archive_retention.state==='clean'?'已完成，仅在旁路由操作；本次删除 '+(r.archive_retention.deleted||0)+' 份旧归档':r.archive_retention.state==='deferred'?'暂缓：'+(r.archive_retention.reason||'待核查'):'等待本地检查'),
    line('CA 有效期',E('div',{},((r.audit.details&&r.audit.details[0]&&r.audit.details[0].ca_certificates)||r.ca_certificates||[]).map(function(c){var days=Math.floor((Date.parse(c.expires)-Date.now())/86400000);return E('p',{},(c.domain?c.domain+' · ':'')+c.subject+' · '+date(c.expires)+'（'+(days<0?'已过期':days<=45?'临近到期，需取得替代链':'剩余 '+days+' 天')+'）');}))),
    line('最近本地检查',date(r.runtime.checked_at)+' · '+text(r.runtime.state)),
    line('最近在线核对',date(r.audit.checked_at)+' · '+text(r.audit.state)),
    line('旁路由证书 SHA-256',r.certificate_sha256||'暂无'),line('已部署 SHA-256',r.deployed_sha256||'暂无'),
    E('details',{},[E('summary',{},'详细状态（不含口令或私钥）'),E('pre',{'style':'white-space:pre-wrap;overflow-wrap:anywhere'},JSON.stringify({deployment:r.state,requires_review:r.requires_review,cleanup:r.cleanup,runtime:r.runtime,audit:r.audit},null,2))]) ]));
  });
  dom.content(root,nodes);
 },
 handleSaveApply:null,handleSave:null,handleReset:null
});
