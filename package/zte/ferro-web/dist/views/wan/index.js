const SUB_ALIAS={ipv6:'interfaces',usb:'multiwan'};export async function renderView(ctx,subRoute){const active=SUB_ALIAS[subRoute]||subRoute;if(active==='multiwan'){const{renderMultiwanTab}=await import('./multiwan.js?v=38125cf0');const tab=ctx.store?.getState?.()?.route?.initialTab;return renderMultiwanTab(ctx,tab==='routes'?'routes':subRoute);}
if(active==='interfaces'){const{renderInterfacesTab}=await import('./interfaces.js?v=38125cf0');return renderInterfacesTab(ctx,subRoute);}
if(active==='iptv'){const{renderIptvTab}=await import('./iptv.js?v=38125cf0');return renderIptvTab(ctx);}
const{renderPonTab}=await import('./pon.js?v=38125cf0');return renderPonTab(ctx);}
