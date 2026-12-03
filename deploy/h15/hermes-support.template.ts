/* Offline owner-scoped support; no network or free-form reports. */
const SUPPORT_ARTICLES = [
  {id:'device-offline', title:'Device offline', keywords:'device offline disconnected heartbeat устройство отключилось недоступно',
    cause:'The relay has no current device connection; the cause is not established by this article.',
    action:'Check list_devices and the existing device status. Use the approved reconnect procedure; do not pair a new identity automatically.',
    runbook:'docs/operations/h454-native-three-tool-runtime-recovery.md'},
  {id:'relay-connection', title:'Relay connection interrupted', keywords:'relay network connection wss reconnect сеть связь соединение',
    cause:'The connection to the relay may be unavailable or interrupted.',
    action:'Check relay and device status using existing read-only diagnostics; preserve credentials and use the approved recovery procedure.',
    runbook:'docs/operations/h454-pinned-wss-recovery.md'},
  {id:'authorization', title:'Authorization refused', keywords:'authorization authentication oauth credential revoked 401 403 авторизация доступ токен',
    cause:'A credential, grant or current authenticated session may be invalid or revoked.',
    action:'Check the exact authorization error and device grant. Do not expose credentials, bypass revocation or re-pair automatically.',
    runbook:'docs/operations/h454-pinned-wss-recovery.md'},
  {id:'directory', title:'Directory unavailable', keywords:'directory folder file path unavailable denied permission каталог папка путь файл',
    cause:'The requested path may be absent or outside the currently approved roots.',
    action:'Resolve the workspace and verify its approved root and permissions. Do not expand access or bypass path checks.',
    runbook:'docs/operations/h15-hermes-commander-routing.md'},
  {id:'resources', title:'Resource limit reached', keywords:'hermes_terminal_session_limit_reached_before_start resource limit memory cpu capacity pid ресурсы память лимит',
    cause:'A configured process, memory or other capacity limit may have been reached.',
    action:'Inspect approved resource diagnostics and stop launching new work until capacity is confirmed; do not raise limits without approval.',
    runbook:'docs/operations/h454-native-three-tool-runtime-recovery.md'},
  {id:'process-stalled', title:'Process appears stalled', keywords:'process hung stalled terminal session timeout процесс завис терминал',
    cause:'The process may still be running or its output may be delayed.',
    action:'Inspect the owned session and its output. Terminate only an identified permitted session; do not retry an uncertain operation.',
    runbook:'docs/operations/h454-native-three-tool-runtime-recovery.md'},
  {id:'version', title:'Agent version mismatch', keywords:'agent version incompatible upgrade update версия агент обновление',
    cause:'The paired agent and relay versions may not be compatible.',
    action:'Compare the observed agent version and approved release manifest. Do not install or roll back without the required approval.',
    runbook:'docs/operations/h454-native-three-tool-runtime-recovery.md'},
  {id:'mcp-schema', title:'MCP tool schema is stale', keywords:'mcp tool schema catalog stale missing инструмент схема каталог',
    cause:'The client may have cached an older tool catalog.',
    action:'Compare the current client tool catalog with the approved relay version, then refresh the existing connection if supported.',
    runbook:'docs/operations/h15-brc-workspaces-mcp.md'},
  {id:'unknown-result', title:'Operation result unknown', keywords:'operation result unknown timeout replay retry результат неизвестен повтор операция',
    cause:'The operation may have run even though its result was lost or could not be delivered.',
    action:'Do not retry automatically. Inspect the target and recent audit through approved read-only tools before deciding the next action.',
    runbook:'docs/operations/h15-hermes-commander-routing.md'},
  {id:'recoverable-device-busy', title:'Recoverable operation capacity unavailable',
    keywords:'operation_device_busy recoverable capacity device busy unknown limit операция устройство занято неизвестно лимит',
    cause:'A recoverable operation may still be running or have an unknown outcome; other causes are possible.',
    action:'Inspect list_remote_tool_calls and get_tool_result for the same operation ID. Do not retry an uncertain effect. Journal expiry does not prove that the process stopped.',
    runbook:'docs/operations/h15-hermes-commander-routing.md'},
  {id:'request-arguments-refused', title:'Tool arguments refused before dispatch',
    keywords:'hermes_tool_request_size_limit_exceeded_before_dispatch hermes_tool_request_invalid_before_dispatch arguments request size json аргументы запрос размер',
    cause:'The worker rejects an oversized or non-serializable argument object before dispatching that tool call.',
    action:'Check the exact result for the same operation ID and the active request limit. Correct the arguments; use a new operation ID only after confirming the prior result. Do not retry an unknown outcome.',
    runbook:'docs/operations/h15-hermes-commander-routing.md'},
] as const;
const SUPPORT_ID = /^[a-z][a-z0-9-]{0,63}$/;
export const SUPPORT_TOOLS = [
  {name:'review_device_call', description:'Review the scope of disconnecting a selected device and check whether its grant is currently paused. Use the existing authenticated admin page to Pause or Resume the device. This review is read-only.',
    inputSchema:{type:'object',properties:{operation:{type:'string',enum:['shutdown']},deviceId:{type:'string',minLength:1,maxLength:128}},required:['operation','deviceId'],additionalProperties:false},annotations:{readOnlyHint:true}},
  {name:'shutdown', description:'Guide the owner to pause a specific device in the existing authenticated admin page. Once paused, request closure of its verified relay connection and check again until no live connection is observed. Running work may continue; the computer is not shut down.',
    inputSchema:{type:'object',properties:{deviceId:{type:'string',minLength:1,maxLength:128}},required:['deviceId'],additionalProperties:false},annotations:{readOnlyHint:false,destructiveHint:true}},
  {name:'search_remote_support', description:'Search the built-in Hermes troubleshooting articles; no external support service is contacted.',
    inputSchema:{type:'object',properties:{query:{type:'string',minLength:1,maxLength:160}},required:['query'],additionalProperties:false}, annotations:{readOnlyHint:true}},
  {name:'read_remote_support_article', description:'Read a troubleshooting article and optionally an owned device’s relay snapshot. A connection is not proof of responsiveness; other causes are not diagnosed.',
    inputSchema:{type:'object',properties:{articleId:{type:'string',minLength:1,maxLength:64},deviceId:{type:'string',maxLength:128}},required:['articleId'],additionalProperties:false}, annotations:{readOnlyHint:true}},
  {name:'report_remote_support_outcome', description:'Record a bounded support outcome in the local relay audit without free text or external transmission.',
    inputSchema:{type:'object',properties:{articleId:{type:'string',minLength:1,maxLength:64}, outcome:{type:'string',enum:['resolved','unresolved','not_attempted']},deviceId:{type:'string',maxLength:128}},required:['articleId','outcome'],additionalProperties:false}},
];
type SupportAudit = {getDevice(id:string): {device_id?:string;user_id:string;name?:string;paused?:number|boolean;token_hash?:string}|undefined; audit(row: {ts:number;user_id:string;device_id:string|null;client:null;
  tool:string;args_hash:null;ok:number;ms:null;error:string|null}):void};
type DeviceObservation = {deviceId?:unknown; online?:unknown; paused?:unknown};
export function supportAction(name:string, args:unknown, store:SupportAudit, userId:string,
    devices:DeviceObservation[] = [],
    hub?:{get(id:string):{ownerId:string;socket:object;info?:{deviceId?:unknown}}|undefined}):Record<string,unknown> {
  if (!args || typeof args !== 'object' || Array.isArray(args)) return {status:'refused',reason:'invalid_arguments'};
  const input = args as Record<string,unknown>;
  const reviewingShutdown = name === 'review_device_call';
  if (name === 'shutdown' || reviewingShutdown) {
    const keys = reviewingShutdown ? ['deviceId','operation'] : ['deviceId'];
    if (Object.keys(input).some(key => !keys.includes(key)) ||
        (reviewingShutdown && input.operation !== 'shutdown') || typeof input.deviceId !== 'string' ||
        !/^[A-Za-z0-9_-]{1,128}$/.test(input.deviceId)) return {status:'refused',reason:'invalid_arguments'};
    const grant=store.getDevice(input.deviceId);
    if (!grant || grant.user_id !== userId || grant.device_id !== input.deviceId)
      return {status:'refused',reason:'device_unavailable'};
    if (grant.paused !== 0 && grant.paused !== 1 && grant.paused !== false && grant.paused !== true)
      return {status:'refused',reason:'device_state_unavailable'};
    const deviceName=typeof grant.name === 'string' && grant.name.length > 0 && grant.name.length <= 128 &&
      !/[\x00-\x1f\x7f]/.test(grant.name) ? grant.name : null;
    const guidance={deviceId:input.deviceId,deviceName,administration_route:'/admin',
      scope:'new_remote_calls_to_this_device',in_flight_calls:'may_continue',
      observed_at_ms:Date.now(),observation:'grant_snapshot_may_change',
      host_power:'unchanged',changed_by_tool:false,grant_changed_by_tool:false};
    if (reviewingShutdown) return {status:'ok',operation:'shutdown',...guidance,
      grant_state:grant.paused ? 'paused' : 'active',
      approval:grant.paused ? 'paused_grant_observed' : 'owner_pause_required',
      confirmation:'current_grant_state_not_proof_of_who_pressed_pause',
      action:grant.paused ? 'Call shutdown to recheck the grant and disconnect this device.'
        : 'In the existing authenticated admin page, select this device and choose Pause.'};
    if (!grant.paused) return {status:'owner_action_required',...guidance,
      action:'In the existing authenticated admin page, select this device and choose Pause. Then call shutdown again to check the grant.',
      approval:'not_observed'};
    let transport='unavailable', changed=false, audit='not_required';
    try {
      if (hub) {
        const live=hub.get(input.deviceId);
        if (!live) transport='no_live_socket_observed';
        else {
          const socket=live.socket as {hermesAuthTokenHash?:unknown;readyState?:unknown;terminate?:()=>void};
          const current=store.getDevice(input.deviceId);
          if (live.ownerId !== userId || live.info?.deviceId !== input.deviceId ||
              typeof grant.token_hash !== 'string' || socket.hermesAuthTokenHash !== grant.token_hash ||
              !current || current.device_id !== input.deviceId || current.user_id !== userId ||
              current.token_hash !== grant.token_hash || (current.paused !== 1 && current.paused !== true))
            transport='identity_or_grant_unverified';
          else if (socket.readyState === 3) transport='socket_closed_observed';
          else if (socket.readyState === 2) transport='disconnect_pending';
          else if ((socket.readyState === 0 || socket.readyState === 1) && typeof socket.terminate === 'function') {
            try {
              store.audit({ts:Date.now(),user_id:userId,device_id:input.deviceId,client:null,
                tool:'shutdown_request',args_hash:null,ok:1,ms:null,error:null});
              audit='intent_recorded';
            } catch { audit='unavailable'; }
            if (audit !== 'intent_recorded') transport='audit_unavailable';
            else {
              const verified=store.getDevice(input.deviceId), latest=hub.get(input.deviceId);
              if (!verified || verified.device_id !== input.deviceId || verified.user_id !== userId ||
                  verified.token_hash !== grant.token_hash || (verified.paused !== 1 && verified.paused !== true) ||
                  !latest || latest.ownerId !== userId || latest.info?.deviceId !== input.deviceId || latest.socket !== socket ||
                  socket.hermesAuthTokenHash !== verified.token_hash)
                transport='identity_or_grant_unverified';
              else {
                const stateAfterAudit:unknown=Reflect.get(socket,'readyState');
                if (stateAfterAudit === 3) transport='socket_closed_observed';
                else if (stateAfterAudit === 2) transport='disconnect_pending';
                else if (stateAfterAudit === 0 || stateAfterAudit === 1) {
                  socket.terminate(); changed=true; transport='disconnect_requested';
                } else transport='socket_state_unverified';
              }
            }
          } else transport='socket_state_unverified';
        }
      }
    } catch { transport='disconnect_request_failed'; }
    const disconnected=transport === 'no_live_socket_observed' || transport === 'socket_closed_observed';
    return {status:disconnected ? 'access_disabled' : 'disconnect_unconfirmed',...guidance,
      changed_by_tool:changed,transport,grant_state:'paused',audit,
      audit_scope:'disconnect_intent_only_not_confirmed_closure',
      confirmation:'current_grant_state_not_proof_of_who_pressed_pause',
      ...(disconnected ? {} : {action:transport === 'audit_unavailable'
        ? 'Restore local audit availability before requesting disconnection.'
        : transport === 'disconnect_request_failed'
          ? 'Inspect device and relay status before requesting another disconnect; do not retry an uncertain running operation.'
          : 'Call shutdown again to check whether the connection closed; do not retry an uncertain running operation.'}),
      recovery:'The owner can choose Resume for this device in the existing authenticated admin page.'};
  }
  if (name === 'search_remote_support') {
    if (Object.keys(input).some(k => k !== 'query') || typeof input.query !== 'string' ||
        input.query.length < 1 || input.query.length > 160) return {status:'refused',reason:'invalid_arguments'};
    const tokens = input.query.toLowerCase().match(/[\p{L}\p{N}_-]{2,64}/gu) ?? [];
    const words = [...new Set(tokens.flatMap(token => [token, ...token.split('_').filter(word => word.length >= 2)]))];
    const articles = SUPPORT_ARTICLES.map(article => ({article, score:words.filter(word =>
      `${article.id} ${article.title.toLowerCase()} ${article.keywords}`.includes(word)).length}))
      .filter(item => item.score > 0).sort((a,b) => b.score-a.score).slice(0,5)
      .map(item => ({articleId:item.article.id,title:item.article.title}));
    return {status:'ok',articles,diagnosis:'not_performed'};
  }
  if (typeof input.articleId !== 'string' || !SUPPORT_ID.test(input.articleId)) return {status:'refused',reason:'invalid_arguments'};
  const article = SUPPORT_ARTICLES.find(item => item.id === input.articleId);
  if (!article) return {status:'refused',reason:'article_unavailable'};
  if (name === 'read_remote_support_article') {
    if (Object.keys(input).some(k => !['articleId','deviceId'].includes(k)) ||
        (input.deviceId !== undefined && (typeof input.deviceId !== 'string' ||
          !/^[A-Za-z0-9_-]{1,128}$/.test(input.deviceId)))) return {status:'refused',reason:'invalid_arguments'};
    const result:Record<string,unknown> = {status:'ok',article:{articleId:article.id,title:article.title,
      cause:article.cause,action:article.action,runbook:article.runbook},diagnosis:'not_performed'};
    if (typeof input.deviceId === 'string') {
      const grant = store.getDevice(input.deviceId);
      if (!grant || grant.user_id !== userId) return {status:'refused',reason:'device_unavailable'};
      if (grant.paused !== 0 && grant.paused !== 1 && grant.paused !== false && grant.paused !== true)
        return {status:'refused',reason:'observation_unavailable'};
      const matches = devices.filter(device=>device.deviceId === input.deviceId);
      if (matches.length !== 1 || typeof matches[0].online !== 'boolean' ||
          typeof matches[0].paused !== 'boolean' || matches[0].paused !== !!grant.paused)
        return {status:'refused',reason:'observation_unavailable'};
      if (matches[0].online && !grant.paused) {
        const live=hub?.get(input.deviceId);
        const socket=live?.socket as {hermesAuthTokenHash?:string}|undefined;
        if (!live || live.ownerId !== userId || typeof grant.token_hash !== 'string' ||
            !socket || socket.hermesAuthTokenHash !== grant.token_hash)
          return {status:'refused',reason:'observation_unavailable'};
      }
      const state = grant.paused ? 'paused' : matches[0].online ? 'connected' : 'offline';
      result.observation = {deviceId:input.deviceId,state,observed_at_ms:Date.now(),
        cause:state === 'paused' ? 'device_grant_paused' : 'unknown',
        responsiveness:'NOT_VERIFIED'};
    }
    return result;
  }
  if (name !== 'report_remote_support_outcome' || Object.keys(input).some(k => !['articleId','outcome','deviceId'].includes(k)) ||
      !['resolved','unresolved','not_attempted'].includes(input.outcome as string) ||
      (input.deviceId !== undefined && (typeof input.deviceId !== 'string' || !/^[A-Za-z0-9_-]{1,128}$/.test(input.deviceId))))
    return {status:'refused',reason:'invalid_arguments'};
  const deviceId = (input.deviceId as string | undefined) ?? null;
  if (deviceId && store.getDevice(deviceId)?.user_id !== userId) return {status:'refused',reason:'device_unavailable'};
  store.audit({ts:Date.now(),user_id:userId,device_id:deviceId,client:null,tool:'support_outcome',
    args_hash:null,ok:1,ms:null,error:`SUPPORT_${article.id}_${input.outcome}`});
  return {status:'ok',recorded:'local_audit',external_transmission:false};
}
