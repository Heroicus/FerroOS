const SUB_ALIAS={ipv6:'interfaces',usb:'multiwan'};export async function renderView(ctx,subRoute){const active=SUB_ALIAS[subRoute]||subRoute;if(active==='multiwan'){const{renderMultiwanTab}=await import('./multiwan.js?v=2aea367b');const tab=ctx.store?.getState?.()?.route?.initialTab;return renderMultiwanTab(ctx,tab==='routes'?'routes':subRoute);}
if(active==='interfaces'){const{renderInterfacesTab}=await import('./interfaces.js?v=2aea367b');return renderInterfacesTab(ctx,subRoute);}
if(active==='iptv'){const{renderIptvTab}=await import('./iptv.js?v=2aea367b');return renderIptvTab(ctx);}
const{renderPonTab}=await import('./pon.js?v=2aea367b');return renderPonTab(ctx);}
