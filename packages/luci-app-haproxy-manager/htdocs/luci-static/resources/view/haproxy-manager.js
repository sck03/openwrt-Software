'use strict';
'require view';
'require rpc';
'require ui';
'require dom';
var getStatus=rpc.declare({object:'luci.haproxy-manager',method:'status',expect:{'':{}}});
var applyConfig=rpc.declare({object:'luci.haproxy-manager',method:'apply',params:['config'],expect:{'':{}}});
var reload=rpc.declare({object:'luci.haproxy-manager',method:'reload',expect:{'':{}}});
function input(value,type){return E('input',{'class':'cbi-input-text','type':type||'text','value':String(value)});}
// LuCI E() omits null attributes; even disabled="false" disables an HTML control.
function flag(value){return value?'':null;}
function field(label,node,help){return E('div',{'class':'cbi-value'},[E('label',{'class':'cbi-value-title'},label),E('div',{'class':'cbi-value-field'},[node,help?E('div',{'class':'cbi-value-description'},help):''])]);}
function notify(error){ui.addNotification(null,E('p',{},String(error.message||error)),'error');}
function endpoint(host,port){return (host.indexOf(':')>=0?'['+host+']':host)+':'+port;}
return view.extend({
 load:function(){return getStatus();},
 render:function(data){this.root=E('div');this.update(data);return this.root;},
 refresh:function(){return getStatus().then(L.bind(this.update,this));},
 update:function(data){
  if(data.error)throw Error(data.error);
  this.data=data;this.config=JSON.parse(JSON.stringify(data.config));this.draw();
 },
 save:function(){
  return applyConfig(JSON.stringify(this.config)).then(L.bind(function(result){if(result.error)throw Error(result.error);ui.addNotification(null,E('p',{},result.message+(result.warnings?.length?'；'+result.warnings.join('；'):'')),'info');return this.refresh();},this)).catch(notify);
 },
 editor:function(index){
  var initial=index===null?{id:'proxy'+(this.config.listeners.length+1),enabled:true,mode:'https',bind:'0.0.0.0',port:18443,backendHost:'192.168.1.100',backendPort:18443,certificates:[],gatePolicy:false,healthPath:''}:this.config.listeners[index];
  var name=input(initial.id),enabled=E('input',{type:'checkbox',checked:flag(initial.enabled)}),mode=E('select',{'class':'cbi-input-select'},[
   E('option',{value:'https'},'HTTPS 反向代理 → HTTP后端'),E('option',{value:'http'},'HTTP 反向代理 → HTTP后端'),E('option',{value:'tcp'},'TCP 转发（可用于TLS透传）')]);mode.value=initial.mode;
  var bind=input(initial.bind),port=input(initial.port,'number'),backend=input(initial.backendHost),backendPort=input(initial.backendPort,'number'),health=input(initial.healthPath),gate=E('input',{type:'checkbox',checked:flag(initial.gatePolicy)});
  var certificates=E('textarea',{'class':'cbi-input-textarea',rows:5},initial.certificates.map(function(g){return g.join(', ');}).join('\n'));
  var note=E('p',{'class':'alert-message warning'},'修改监听地址或端口后，请同步上级路由器的IPv4映射或IPv6防火墙规则。此页面只管理N1上的代理服务。');
  var nodes=[field('规则名称',name,'使用英文小写字母、数字、横线或下划线'),field('启用规则',enabled),field('代理类型',mode),field('监听IP地址',bind,'0.0.0.0 监听所有IPv4接口；:: 仅监听IPv6。IPv4与IPv6规则可以共用端口。'),field('监听端口',port),field('后端IP地址',backend),field('后端端口',backendPort),field('健康检查路径',health,'留空使用TCP连接检查；HTTP可填 /health'),field('ACME证书组',certificates,'仅HTTPS需要。每行一张证书，同证书的域名以逗号分隔；第一项必须是ACME证书目录名。例：app.example.com, backup.example.com'),field('道闸访问策略',gate,'仅道闸服务启用：隐藏初始化/诊断路径，标记直连入口并核对视频策略健康状态。其他服务保持关闭。'),note];
  nodes.push(E('div',{'class':'right'},[E('button',{'type':'button','class':'cbi-button','click':ui.hideModal},'取消'),' ',E('button',{'type':'button','class':'cbi-button cbi-button-positive','click':ui.createHandlerFn(this,function(){
   var rule={id:name.value.trim(),enabled:enabled.checked,mode:mode.value,bind:bind.value.trim(),port:Number(port.value),backendHost:backend.value.trim(),backendPort:Number(backendPort.value),healthPath:health.value.trim(),gatePolicy:gate.checked,certificates:certificates.value.split(/\r?\n/).map(function(line){return line.split(/[\s,]+/).filter(Boolean);}).filter(function(group){return group.length;})};
   if(!/^[a-z][a-z0-9_-]{0,31}$/.test(rule.id)||!Number.isInteger(rule.port)||rule.port<1||rule.port>65535||!Number.isInteger(rule.backendPort)||rule.backendPort<1||rule.backendPort>65535){notify(Error('请检查规则名称和端口'));return;}
   if(index===null)this.config.listeners.push(rule);else this.config.listeners[index]=rule;ui.hideModal();this.draw();
  })},'保存到待应用配置')]));
  ui.showModal(index===null?'添加代理规则':'编辑代理规则',nodes);
 },
 draw:function(){
  var self=this,data=this.data,disabled=flag(L.hasViewPermission()!==true);
  var enabled=E('input',{type:'checkbox',checked:flag(this.config.enabled),disabled:disabled,change:function(){self.config.enabled=this.checked;}});
  var table=E('table',{'class':'table cbi-section-table'},[E('tr',{'class':'tr table-titles'},['规则','类型','监听入口','后端目标','后端TCP','操作'].map(function(s){return E('th',{'class':'th'},s);}))]);
  this.config.listeners.forEach(function(rule,index){var state=data.rules.find(function(v){return v.id===rule.id;});
   var buttons=E('div',{},[E('button',{'type':'button','class':'cbi-button cbi-button-edit',disabled:disabled,click:function(){self.editor(index);}},'编辑'),' ',E('button',{'type':'button','class':'cbi-button cbi-button-remove',disabled:disabled,click:function(){self.config.listeners.splice(index,1);self.draw();}},'移除')]);
   table.appendChild(E('tr',{'class':'tr'},[rule.id+(rule.enabled?'':'（停用）'),rule.mode.toUpperCase()+(rule.gatePolicy?' · 道闸':''),endpoint(rule.bind,rule.port),endpoint(rule.backendHost,rule.backendPort),state?(state.backendReachable?'可连接':'未连接'):'待应用',buttons].map(function(s){return E('td',{'class':'td'},typeof s==='string'?s:[s]);})));
  });
  var nodes=[E('h2',{},'HAProxy 代理'),E('p',{},'管理多条HTTP、HTTPS反向代理与TCP转发。HTTPS使用ACME签发的本地证书并在续期后更新。TCP模式可透传TLS；后端自行管理证书。'),
   E('div',{'class':'cbi-section'},[field('代理总开关',enabled,'仅在点击“校验并应用”后生效；关闭并应用会停止本插件的代理服务。'),E('p',{},'运行状态：'+(data.running?'运行中':'未运行')+'；已应用版本：'+(data.activeRevision||'无')),E('p',{},'后端TCP可连接只表示端口响应，不代表应用登录、视频或业务操作已经验收。')]),table,
   E('div',{'class':'cbi-page-actions'},[E('button',{'type':'button','class':'cbi-button cbi-button-add',disabled:disabled,click:function(){self.editor(null);}},'添加规则'),' ',E('button',{'type':'button','class':'cbi-button cbi-button-apply',disabled:disabled,click:ui.createHandlerFn(this,this.save)},'校验并应用'),' ',E('button',{'type':'button','class':'cbi-button',click:ui.createHandlerFn(this,this.refresh)},'放弃修改并刷新'),' ',E('button',{'type':'button','class':'cbi-button cbi-button-action',disabled:disabled,click:ui.createHandlerFn(this,function(){return reload().then(function(r){if(r.error)throw Error(r.error);return self.refresh();}).catch(notify);})},'重新加载证书')]),
   E('p',{},'规则修改在“校验并应用”后生效。新装默认关闭，不接管固件已有的HAProxy配置。此插件不创建H3C端口映射、不修改系统防火墙，不支持UDP转发。')];
  (data.warnings||[]).forEach(function(w){nodes.push(E('p',{'class':'alert-message warning'},w));});
  nodes.push(E('h3',{},'已加载证书'),E('p',{},'每项是一张证书，不按宽带线路拆分；括号内是证书实际覆盖的 DNS 域名（SAN）。'));
  (data.certificates||[]).forEach(function(c){
   var names=Array.isArray(c.dnsNames)?c.dnsNames:[];
   var label=c.domain+(names.length&&!(names.length===1&&names[0]===c.domain)?'（覆盖：'+names.join('、')+'）':'');
   nodes.push(E('details',{},[E('summary',{},label),E('pre',{'style':'white-space:pre-wrap;overflow-wrap:anywhere'},c.details)]));
  });
  dom.content(this.root,nodes);
 },
 handleSaveApply:null,handleSave:null,handleReset:null
});
