const SUB_ALIAS={ipv6:'interfaces','port-vlan':'interfaces',usb:'multiwan',uplink:'multiwan','pon-alarms':'pon'};export async function renderView(ctx,subRoute){const active=SUB_ALIAS[subRoute]||subRoute;if(active==='multiwan'){const{renderMultiwanTab}=await import('./multiwan.js?v=443c1819');const tab=ctx.store?.getState?.()?.route?.initialTab;return renderMultiwanTab(ctx,tab==='routes'?'routes':subRoute);}
if(active==='interfaces'){const{renderInterfacesTab}=await import('./interfaces.js?v=443c1819');return renderInterfacesTab(ctx,subRoute==='port-vlan'?'devices':subRoute);}
if(active==='iptv'){const{renderIptvTab}=await import('./iptv.js?v=443c1819');return renderIptvTab(ctx);}
const{renderPonTab}=await import('./pon.js?v=443c1819');return renderPonTab(ctx,subRoute);}
